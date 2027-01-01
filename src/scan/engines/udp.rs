//! Explicit, bounded UDP service discovery. Silence is never an open/closed assertion.
use super::{dtls, http3, industrial, inventory_protocols, tftp, zgrab2::EngineOutcome};
use crate::{
    error::ScannerError,
    scan::plan::{explicit_inventory_ports, inventory_ports},
    scan::{PortObservation, ScanObservation, ServiceObservation},
    types::{ServiceDetectionConfig, TargetParams},
    udp_probe::{Request, UdpService},
};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::{
    net::UdpSocket,
    time::{Duration, Instant, sleep, timeout_at},
};

pub(crate) const INVENTORY_SERVICES: [&str; 20] = [
    "dns_udp",
    "enip_udp",
    "bacnet",
    "ntp",
    "stun",
    "snmp",
    "coap",
    "rpcbind_udp",
    "sql_browser",
    "http3",
    "quic",
    "dtls",
    "tftp",
    "nbns",
    "sip",
    "memcached_udp",
    "ike",
    "ipmi",
    "cldap",
    "l2tp",
];

pub(crate) fn uses_tls(service: &str) -> bool {
    matches!(service, "http3" | "quic" | "dtls")
}

fn invalid(message: &str) -> ScannerError {
    ScannerError::Scan(message.into())
}

fn is_unicast(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
}

/// Version 2 uses a UDP-only profile, so transport is explicit even on custom ports.
pub(crate) fn targets(target: &TargetParams) -> Result<Vec<PortObservation>, ScannerError> {
    let mut ips = std::collections::BTreeSet::new();
    for part in target.ip.split([',', ' ', '\n']).filter(|s| !s.is_empty()) {
        let net: ipnet::IpNet = part
            .parse()
            .or_else(|_| part.parse::<IpAddr>().map(Into::into))
            .map_err(|_| invalid("invalid UDP target"))?;
        // Include subnet endpoints: these are explicit addresses, not an implicit broadcast request.
        let count = match net {
            ipnet::IpNet::V4(n) => 1u128 << (32 - n.prefix_len()),
            ipnet::IpNet::V6(n) => 1u128
                .checked_shl((128 - n.prefix_len()) as u32)
                .unwrap_or(u128::MAX),
        };
        if count > 256 || count + ips.len() as u128 > 256 {
            return Err(invalid(
                "UDP inventory supports at most 256 target addresses",
            ));
        }
        for ip in net.hosts() {
            if !is_unicast(ip) {
                return Err(invalid("UDP target must be unicast"));
            }
            ips.insert(ip);
        }
    }
    let ports = explicit_inventory_ports(&target.port)?;
    if ips.is_empty() {
        return Err(invalid("empty UDP targets"));
    }
    Ok(ips
        .into_iter()
        .flat_map(|ip| {
            ports.iter().map(move |port| PortObservation {
                ip: ip.to_string(),
                port: *port,
                protocol: "udp".into(),
                state: "unknown".into(),
                source: "udp_target".into(),
                observed_at: 0,
            })
        })
        .collect())
}
// Keep the input as disjoint address intervals and a bounded 16-bit port set.
pub(crate) struct TargetRange {
    addresses: Vec<(bool, u128, u128)>,
    ports: std::collections::BTreeSet<u16>,
}

impl TargetRange {
    pub(crate) fn new(target: &TargetParams) -> Result<Self, ScannerError> {
        let mut addresses = Vec::new();
        for part in target
            .ip
            .split([',', ' ', '\n'])
            .filter(|part| !part.is_empty())
        {
            let net: ipnet::IpNet = part
                .parse()
                .or_else(|_| part.parse::<IpAddr>().map(Into::into))
                .map_err(|_| invalid("invalid UDP target"))?;
            let first = net
                .hosts()
                .next()
                .ok_or_else(|| invalid("invalid UDP target"))?;
            let last = match net {
                ipnet::IpNet::V4(net) if net.prefix_len() < 31 => {
                    IpAddr::V4(std::net::Ipv4Addr::from_bits(net.broadcast().to_bits() - 1))
                }
                _ => net.broadcast(),
            };
            if !is_unicast(net.addr()) || !is_unicast(first) || !is_unicast(last) {
                return Err(invalid("UDP targets must be unicast"));
            }
            match (first, last) {
                (IpAddr::V4(first), IpAddr::V4(last)) => addresses.push((
                    false,
                    u128::from(first.to_bits()),
                    u128::from(last.to_bits()),
                )),
                (IpAddr::V6(first), IpAddr::V6(last)) => {
                    addresses.push((true, first.to_bits(), last.to_bits()))
                }
                _ => return Err(invalid("inconsistent UDP target address family")),
            }
        }
        if addresses.is_empty() {
            return Err(invalid("empty UDP targets"));
        }
        addresses.sort_unstable();
        let mut merged: Vec<(bool, u128, u128)> = Vec::new();
        for (ipv6, first, last) in addresses {
            if let Some((previous_family, _, previous_last)) = merged.last_mut()
                && *previous_family == ipv6
                && first <= previous_last.saturating_add(1)
            {
                *previous_last = (*previous_last).max(last);
            } else {
                merged.push((ipv6, first, last));
            }
        }
        Ok(Self {
            addresses: merged,
            ports: inventory_ports(&target.port)?,
        })
    }

    pub(crate) fn endpoint_count(&self) -> usize {
        let addresses = self
            .addresses
            .iter()
            .fold(0u128, |result, (_, first, last)| {
                result.saturating_add((last - first).saturating_add(1))
            });
        usize::try_from(addresses)
            .unwrap_or(usize::MAX)
            .saturating_mul(self.ports.len())
    }

    fn endpoints(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses.iter().flat_map(move |&(ipv6, first, last)| {
            (first..=last).flat_map(move |address| {
                let ip = if ipv6 {
                    IpAddr::V6(std::net::Ipv6Addr::from_bits(address))
                } else {
                    IpAddr::V4(std::net::Ipv4Addr::from_bits(address as u32))
                };
                self.ports
                    .iter()
                    .map(move |&port| SocketAddr::new(ip, port))
            })
        })
    }
}

pub(crate) async fn run_range(
    config: &ServiceDetectionConfig,
    target: &TargetParams,
    open_tcp: &[PortObservation],
    cancel: &AtomicBool,
    journal: Option<&mut crate::journal::ScanJournal<'_>>,
) -> Result<EngineOutcome, ScannerError> {
    let targets = TargetRange::new(target)?;
    let exclusions: std::collections::HashSet<_> = open_tcp
        .iter()
        .filter(|port| port.protocol == "tcp" && port.state == "open")
        .filter_map(|port| {
            port.ip
                .parse::<IpAddr>()
                .ok()
                .map(|ip| (ip.to_canonical(), port.port))
        })
        .collect();
    let endpoints = targets
        .endpoints()
        .take_while(|_| !cancel.load(Ordering::Relaxed))
        .filter(|endpoint| !exclusions.contains(&(endpoint.ip().to_canonical(), endpoint.port())))
        .map(Ok);
    run_endpoints(config, endpoints, cancel, journal).await
}

fn bacnet_response(p: &[u8]) -> Option<Value> {
    // BVLC Original-Unicast-NPDU only; no BBMD forwarded address attribution.
    if p.len() < 15
        || p[..2] != [0x81, 0x0a]
        || u16::from_be_bytes([p[2], p[3]]) as usize != p.len()
        || p[4..8] != [1, 0, 0x10, 0]
    {
        return None;
    }
    let mut at = 8;
    if *p.get(at)? != 0xc4 {
        return None;
    }
    at += 1;
    let object = u32::from_be_bytes(p.get(at..at + 4)?.try_into().ok()?);
    at += 4;
    if object >> 22 != 8 {
        return None;
    }
    fn unsigned(p: &[u8], at: &mut usize, tag: u8) -> Option<u32> {
        let h = *p.get(*at)?;
        *at += 1;
        let n = (h & 7) as usize;
        if h >> 4 != tag || h & 8 != 0 || !(1..=4).contains(&n) {
            return None;
        }
        let mut v = 0u32;
        for b in p.get(*at..*at + n)? {
            v = (v << 8) | *b as u32;
        }
        *at += n;
        Some(v)
    }
    let max_apdu = unsigned(p, &mut at, 2)?;
    let segmentation = unsigned(p, &mut at, 9)?;
    let vendor = unsigned(p, &mut at, 2)?;
    if at != p.len() || max_apdu < 50 || segmentation > 3 || vendor > 65535 {
        return None;
    }
    Some(
        json!({"device_instance":object&0x3fffff,"vendor_id":vendor,"max_apdu":max_apdu,"segmentation":segmentation,"correlation":"peer_and_receive_window","transaction_id_available":false}),
    )
}
async fn probe(
    address: SocketAddr,
    service: &str,
    deadline: Instant,
) -> std::io::Result<Option<Value>> {
    let socket = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(address).await?; // kernel filters response source IP and port
    let request = match service {
        "dns_udp" => Some(UdpService::Dns),
        "ntp" => Some(UdpService::Ntp),
        "stun" => Some(UdpService::Stun),
        _ => None,
    }
    .map(Request::new)
    .transpose()?;
    let inventory_request = inventory_protocols::Request::for_udp(service)?;
    let enip_request;
    let payload: &[u8] = match (&request, &inventory_request, service) {
        (Some(request), _, _) => &request.bytes,
        (_, Some(request), _) => &request.bytes,
        (_, _, "enip_udp") => {
            enip_request = industrial::enip_request()?;
            &enip_request
        }
        (_, _, "bacnet") => &[0x81, 0x0a, 0, 8, 1, 0, 0x10, 8],
        _ => return Ok(None),
    };
    socket.send(payload).await?;
    let mut bytes = [0u8; 8193];
    for _ in 0..32 {
        let n = match timeout_at(deadline, socket.recv(&mut bytes)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(None),
        };
        if n > 8192 {
            continue;
        }
        let response = &bytes[..n];
        let result = match (&request, &inventory_request, service) {
            (Some(request), _, _) => request.identify(response),
            (_, Some(request), _) => request.identify(response),
            (_, _, "enip_udp") => industrial::enip_response(payload, response),
            (_, _, "bacnet") => bacnet_response(response),
            _ => None,
        };
        if result.is_some() {
            return Ok(result);
        }
    }
    Ok(None)
}
pub(crate) async fn run(
    config: &ServiceDetectionConfig,
    ports: &[PortObservation],
    cancel: &AtomicBool,
    journal: Option<&mut crate::journal::ScanJournal<'_>>,
) -> Result<EngineOutcome, ScannerError> {
    if ports.iter().any(|port| port.protocol != "udp") {
        return Err(invalid("UDP inventory requires UDP endpoints"));
    }
    let endpoints = ports.iter().map(|port| {
        let ip = port.ip.parse().map_err(|_| invalid("invalid UDP IP"))?;
        Ok(SocketAddr::new(ip, port.port))
    });
    run_endpoints(config, endpoints, cancel, journal).await
}

async fn run_endpoints(
    config: &ServiceDetectionConfig,
    endpoints: impl Iterator<Item = Result<SocketAddr, ScannerError>>,
    cancel: &AtomicBool,
    mut journal: Option<&mut crate::journal::ScanJournal<'_>>,
) -> Result<EngineOutcome, ScannerError> {
    if config.required_services.is_empty()
        || config
            .required_services
            .iter()
            .any(|service| !INVENTORY_SERVICES.contains(&service.as_str()))
    {
        return Err(invalid("UDP inventory requires explicit UDP protocols"));
    }
    let quic_config = |service: &str, alpn| {
        config
            .required_services
            .iter()
            .any(|s| s == service)
            .then(|| http3::client_config(config, alpn).ok())
            .flatten()
    };
    let http3_client = quic_config("http3", http3::HTTP3_ALPN);
    let quic_client = quic_config("quic", http3::QUIC_ALPN);
    let dtls_client = config
        .required_services
        .iter()
        .any(|service| service == "dtls")
        .then(|| dtls::client_config(config).ok())
        .flatten();
    let start = Instant::now();
    let prior = journal.as_ref().map_or(0, |j| j.state.elapsed_ms);
    let deadline = start
        + Duration::from_millis(
            config
                .max_runtime_seconds
                .saturating_mul(1000)
                .saturating_sub(prior),
        );
    let first = journal.as_ref().map_or(0, |j| j.state.chunk);
    let mut result_bytes = 0usize;
    if let Some(journal) = &journal {
        for observation in &journal.state.observations {
            if matches!(observation, ScanObservation::Service(service) if service.protocol == "udp")
            {
                result_bytes = result_bytes.saturating_add(serde_json::to_vec(observation)?.len());
            }
        }
    }
    let mut results = Vec::new();
    for (index, endpoint) in endpoints.enumerate().skip(first) {
        if cancel.load(Ordering::Relaxed) {
            return Ok(EngineOutcome::Cancelled);
        }
        if Instant::now() >= deadline {
            return Ok(EngineOutcome::Partial(
                results,
                "udp_inventory_runtime_exceeded".into(),
            ));
        }
        if let Some(j) = journal.as_mut() {
            j.save(
                j.state.stage,
                index,
                prior + start.elapsed().as_millis() as u64,
                None,
            )?;
            j.start_block()?;
        }
        let target = endpoint?;
        let ip = target.ip();
        let port = target.port();
        if port == 0 || !is_unicast(ip) {
            return Err(invalid("invalid UDP endpoint"));
        }
        let mut part = Vec::new();
        for service in &config.required_services {
            if Instant::now() >= deadline {
                return Ok(EngineOutcome::Partial(
                    results,
                    "udp_inventory_runtime_exceeded".into(),
                ));
            }
            if service == "bacnet" && ip.is_ipv6() {
                // Automatic inventory includes BACnet/IP, whose classic
                // transport applies only to IPv4 endpoints.
                continue;
            }
            let end =
                deadline.min(Instant::now() + Duration::from_secs(config.target_timeout_seconds));
            let future = async {
                match service.as_str() {
                    "http3" | "quic" => {
                        let client = if service == "http3" {
                            &http3_client
                        } else {
                            &quic_client
                        };
                        match client {
                            Some(client) => {
                                http3::probe(
                                    target,
                                    client,
                                    config.probe_options.server_name.as_deref(),
                                    end,
                                )
                                .await
                            }
                            None => Ok(None),
                        }
                    }
                    "tftp" => tftp::probe(target, end).await,
                    "dtls" => match &dtls_client {
                        Some(client) => {
                            dtls::probe(
                                target,
                                client,
                                config.probe_options.server_name.as_deref(),
                                end,
                            )
                            .await
                        }
                        None => Ok(None),
                    },
                    _ => probe(target, service, end).await,
                }
            };
            tokio::pin!(future);
            let result = loop {
                tokio::select! { result=&mut future=>break result, _=sleep(Duration::from_millis(20))=>{if cancel.load(Ordering::Relaxed){return Ok(EngineOutcome::Cancelled);}}}
            };
            if Instant::now() >= deadline {
                if let Some(j) = journal.as_mut() {
                    j.save(
                        j.state.stage,
                        index,
                        prior + start.elapsed().as_millis() as u64,
                        None,
                    )?;
                }
                return Ok(EngineOutcome::Partial(
                    results,
                    "udp_inventory_runtime_exceeded".into(),
                ));
            }
            if let Ok(Some(result)) = result {
                let name = match service.as_str() {
                    "dns_udp" => "dns",
                    "enip_udp" => "enip",
                    "rpcbind_udp" => "rpcbind",
                    "memcached_udp" => "memcached",
                    name => name,
                };
                let result = super::zgrab2::bounded_detail(
                    &json!({"result":result,"truncated":false}),
                    config.max_result_bytes,
                );
                part.push(ScanObservation::Service(ServiceObservation{ip:ip.to_string(),port,protocol:"udp".into(),service:Some(name.into()),banner:None,source:"native_udp".into(),data:Some(json!({"schema_version":2,"confidence":100,"selected_probe":service,"evidence":[{"role":"application_handshake","module":service,"result":result["result"],"truncated":result["truncated"]}]})),observed_at:chrono::Utc::now().timestamp_millis()}));
            }
            // Keep the pause even when the next probe will target a different endpoint.
            let rate = config.server_rate_limit.clamp(1, 5);
            let end = (Instant::now() + Duration::from_secs_f64(1.0 / rate as f64)).min(deadline);
            while Instant::now() < end {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(EngineOutcome::Cancelled);
                }
                sleep(Duration::from_millis(20).min(end.saturating_duration_since(Instant::now())))
                    .await;
            }
            if !part.is_empty() {
                break;
            }
        }
        for observation in &part {
            result_bytes = result_bytes.saturating_add(serde_json::to_vec(observation)?.len());
        }
        if result_bytes > crate::modules::protocol::MAX_RESULTS {
            return Ok(EngineOutcome::Partial(
                results,
                "udp_inventory_result_capacity_exceeded".into(),
            ));
        }
        if let Some(j) = journal.as_mut() {
            j.save(
                j.state.stage,
                index + 1,
                prior + start.elapsed().as_millis() as u64,
                Some(&part),
            )?;
        }
        results.extend(part.into_iter().filter_map(|o| {
            if let ScanObservation::Service(s) = o {
                Some(s)
            } else {
                None
            }
        }));
    }
    if cancel.load(Ordering::Relaxed) {
        return Ok(EngineOutcome::Cancelled);
    }
    Ok(EngineOutcome::Completed(results))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn broad_target_ranges_only_materialize_requested_endpoints() {
        let target = TargetParams {
            ip: "2001:db8::/64,2001:db8::1/128".into(),
            port: "1-65535,53".into(),
            rate: 1,
            address_family: "ipv6".into(),
        };
        let targets = TargetRange::new(&target).unwrap();
        assert_eq!(targets.addresses.len(), 1);
        assert_eq!(targets.ports.len(), 65535);
        assert_eq!(targets.endpoint_count(), usize::MAX);
        assert_eq!(
            targets.endpoints().take(2).collect::<Vec<_>>(),
            [
                "[2001:db8::]:1".parse::<SocketAddr>().unwrap(),
                "[2001:db8::]:2".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn range_matches_legacy_order_and_deduplicates_overlapping_ipv4_hosts() {
        let target = TargetParams {
            ip: "192.0.2.2,192.0.2.0/29".into(),
            port: "443,52-53".into(),
            rate: 1,
            address_family: "ipv4".into(),
        };
        let legacy: Vec<_> = targets(&target)
            .unwrap()
            .into_iter()
            .map(|port| SocketAddr::new(port.ip.parse().unwrap(), port.port))
            .collect();
        let stream = TargetRange::new(&target).unwrap();
        assert_eq!(stream.endpoint_count(), legacy.len());
        assert_eq!(stream.endpoints().collect::<Vec<_>>(), legacy);
    }

    #[test]
    fn limits_and_transport_are_explicit() {
        let t = TargetParams {
            ip: "127.0.0.1".into(),
            port: "53,44818,47808".into(),
            rate: 1,
            address_family: "ipv4".into(),
        };
        let p = targets(&t).unwrap();
        assert_eq!(p.len(), 3);
        assert!(
            p.iter()
                .all(|p| p.protocol == "udp" && p.state == "unknown")
        );
        assert!(
            targets(&TargetParams {
                port: "1-65535".into(),
                ..t.clone()
            })
            .is_err()
        );
        assert!(
            targets(&TargetParams {
                ip: "::ffff:224.0.0.1".into(),
                address_family: "ipv6".into(),
                ..t.clone()
            })
            .is_err()
        );
        assert!(
            targets(&TargetParams {
                ip: "10.0.0.0/16".into(),
                ..t
            })
            .is_err()
        );
    }
    #[test]
    fn bacnet_rejects_forwarding_and_bad_object() {
        let mut p = vec![
            0x81, 0x0a, 0, 20, 1, 0, 0x10, 0, 0xc4, 2, 0, 0, 1, 0x22, 1, 0xe0, 0x91, 3, 0x21, 5,
        ];
        assert_eq!(bacnet_response(&p).unwrap()["device_instance"], 1);
        p[1] = 4;
        assert!(bacnet_response(&p).is_none());
        p[1] = 10;
        p[9] = 0;
        assert!(bacnet_response(&p).is_none());
    }
    #[tokio::test]
    async fn dns_matches_peer_and_transaction_and_silence_is_no_service() {
        for bad in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let peer = tokio::spawn(async move {
                let mut b = [0; 1024];
                let (n, from) = socket.recv_from(&mut b).await.unwrap();
                b[2] = 0x80;
                b[3] = 5;
                if bad {
                    b[0] ^= 1;
                }
                socket.send_to(&b[..n], from).await.unwrap();
            });
            let v = probe(addr, "dns_udp", Instant::now() + Duration::from_millis(100))
                .await
                .unwrap();
            assert_eq!(v.is_some(), !bad);
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn inventory_reports_ntp_and_stun_with_their_own_evidence() {
        for (service, host, family) in [("ntp", "127.0.0.1", "ipv4"), ("stun", "::1", "ipv6")] {
            let socket = UdpSocket::bind((host, 0)).await.unwrap();
            let ports = targets(&TargetParams {
                ip: host.into(),
                port: socket.local_addr().unwrap().port().to_string(),
                rate: 1,
                address_family: family.into(),
            })
            .unwrap();
            let peer = tokio::spawn(async move {
                let mut request = [0; 64];
                let (length, from) = socket.recv_from(&mut request).await.unwrap();
                let reply = if service == "ntp" {
                    assert_eq!(length, 48);
                    let mut reply = vec![0; 48];
                    reply[0] = 0x24;
                    reply[1] = 2;
                    reply[24..32].copy_from_slice(&request[40..48]);
                    reply
                } else {
                    assert_eq!(length, 20);
                    let mut reply = request[..length].to_vec();
                    reply[..4].copy_from_slice(&[1, 1, 0, 12]);
                    reply.extend_from_slice(&[0, 1, 0, 8, 0, 1, 0, 1, 192, 0, 2, 1]);
                    reply
                };
                socket.send_to(&reply, from).await.unwrap();
            });
            let config = ServiceDetectionConfig {
                required_services: vec![service.into()],
                server_rate_limit: 5,
                ..Default::default()
            };
            let EngineOutcome::Completed(observations) =
                run(&config, &ports, &AtomicBool::new(false), None)
                    .await
                    .unwrap()
            else {
                panic!("UDP inventory did not complete");
            };
            peer.await.unwrap();
            assert_eq!(observations.len(), 1);
            let observation = &observations[0];
            assert_eq!(observation.service.as_deref(), Some(service));
            assert_eq!(observation.protocol, "udp");
            let data = observation.data.as_ref().unwrap();
            assert_eq!(data["selected_probe"], service);
            assert_eq!(data["evidence"][0]["module"], service);
            assert!(!data.to_string().contains("192.0.2.1"));
        }
    }

    #[tokio::test]
    async fn udp_rpcbind_is_a_udp_service_at_the_selected_endpoint() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let ports = targets(&TargetParams {
            ip: address.ip().to_string(),
            port: address.port().to_string(),
            rate: 5,
            address_family: "ipv4".into(),
        })
        .unwrap();
        let config = ServiceDetectionConfig {
            required_services: vec!["rpcbind_udp".into()],
            target_timeout_seconds: 1,
            ..Default::default()
        };
        let fixture = async {
            let mut request = [0; 64];
            let (len, from) = peer.recv_from(&mut request).await.unwrap();
            assert_eq!(len, 40);
            let mut reply = [0; 24];
            reply[..4].copy_from_slice(&request[..4]);
            reply[7] = 1;
            peer.send_to(&reply, from).await.unwrap();
        };
        let cancel = AtomicBool::new(false);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(run(&config, &ports, &cancel, None), fixture)
        })
        .await
        .unwrap();
        let EngineOutcome::Completed(observations) = result.unwrap() else {
            panic!("UDP inventory did not complete");
        };
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].service.as_deref(), Some("rpcbind"));
        assert_eq!(observations[0].protocol, "udp");
        assert_eq!(
            observations[0].data.as_ref().unwrap()["selected_probe"],
            "rpcbind_udp"
        );
    }

    #[tokio::test]
    async fn inventory_stops_at_first_match_and_continues_to_next_endpoint() {
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ntp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns.local_addr().unwrap().port();
        let ntp_port = ntp.local_addr().unwrap().port();
        let target = TargetParams {
            ip: "127.0.0.1".into(),
            port: format!("{dns_port},{ntp_port}"),
            rate: 5,
            address_family: "ipv4".into(),
        };
        let mut ports = targets(&target).unwrap();
        ports.sort_by_key(|port| port.port != dns_port);
        let config = ServiceDetectionConfig {
            required_services: vec!["dns_udp".into(), "ntp".into(), "stun".into()],
            server_rate_limit: 5,
            target_timeout_seconds: 1,
            ..Default::default()
        };
        let cancel = AtomicBool::new(false);
        let (outcome, dns_replied, ntp_first_request) =
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    run(&config, &ports, &cancel, None),
                    async {
                        let mut request = [0; 64];
                        let (length, from) = dns.recv_from(&mut request).await.unwrap();
                        assert_eq!(length, 17);
                        request[2] = 0x80;
                        request[3] = 5;
                        let replied = Instant::now();
                        dns.send_to(&request[..length], from).await.unwrap();
                        replied
                    },
                    async {
                        let mut request = [0; 64];
                        let (length, _) = ntp.recv_from(&mut request).await.unwrap();
                        assert_eq!(length, 17);
                        let first_request = Instant::now();
                        let (length, from) = ntp.recv_from(&mut request).await.unwrap();
                        assert_eq!(length, 48);
                        let mut response = [0; 48];
                        response[0] = 0x24;
                        response[1] = 2;
                        response[24..32].copy_from_slice(&request[40..48]);
                        ntp.send_to(&response, from).await.unwrap();
                        first_request
                    },
                )
            })
            .await
            .expect("UDP inventory exceeded the test deadline");
        let EngineOutcome::Completed(observations) = outcome.unwrap() else {
            panic!("UDP inventory did not complete");
        };
        let observed: Vec<_> = observations
            .iter()
            .map(|observation| (observation.port, observation.service.as_deref()))
            .collect();
        assert_eq!(observed, [(dns_port, Some("dns")), (ntp_port, Some("ntp"))]);
        let mut unexpected = [0; 64];
        for socket in [&dns, &ntp] {
            assert_eq!(
                socket.try_recv_from(&mut unexpected).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "a matched endpoint received another probe"
            );
        }
        assert!(ntp_first_request.duration_since(dns_replied) >= Duration::from_millis(200));
    }

    #[tokio::test(start_paused = true)]
    async fn final_udp_timeout_exhausts_stage_without_committing_endpoint() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ports = targets(&TargetParams {
            ip: "127.0.0.1".into(),
            port: socket.local_addr().unwrap().port().to_string(),
            rate: 1,
            address_family: "ipv4".into(),
        })
        .unwrap();
        let config = ServiceDetectionConfig {
            required_services: vec!["dns_udp".into()],
            max_runtime_seconds: 1,
            target_timeout_seconds: 10,
            ..Default::default()
        };
        let path = std::env::temp_dir().join(format!("udp-stage-{}.sqlite3", uuid::Uuid::new_v4()));
        let store = crate::storage::StateStore::open(path.clone()).unwrap();
        let key = format!("{}|configuration", uuid::Uuid::new_v4());
        let mut journal = crate::journal::ScanJournal::open(&store, "origin", key.clone()).unwrap();
        let result = run(&config, &ports, &AtomicBool::new(false), Some(&mut journal))
            .await
            .unwrap();
        assert!(
            matches!(result,EngineOutcome::Partial(_,ref reason) if reason=="udp_inventory_runtime_exceeded")
        );
        let state = store.load_checkpoint("origin", &key).unwrap().unwrap();
        assert_eq!(state.chunk, 0);
        assert!(state.elapsed_ms >= 1000);
        assert!(state.observations.is_empty());
        drop(journal);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires live Docker/local service endpoints via NM_LIVE_SERVICE_* env vars"]
    async fn live_docker_tcp_and_udp_probes_confirm_real_services() {
        use crate::scan::detection::{ProbeAttempt, ProbeKind};
        let config = ServiceDetectionConfig::default();
        let deadline = Instant::now() + Duration::from_secs(15);

        // Live TCP services (e.g. nats:alpine, serjs/go-socks5-proxy, bluenviron/mediamtx)
        for (env_key, probe, expected_key) in [
            ("NM_LIVE_NATS_PORT", ProbeKind::Nats, "server_version"),
            ("NM_LIVE_SOCKS5_PORT", ProbeKind::Socks5, "auth_method"),
            ("NM_LIVE_RTSP_PORT", ProbeKind::Rtsp, "status_code"),
        ] {
            let port: u16 = std::env::var(env_key)
                .unwrap_or_else(|_| panic!("missing {env_key}"))
                .parse()
                .expect("valid port");
            let ev = super::super::native::probe(
                &ProbeAttempt {
                    ip: "127.0.0.1".into(),
                    port,
                    probe,
                    domain: None,
                },
                &config,
                deadline,
            )
            .await;
            eprintln!(
                "LIVE TCP CHECK {}: status={} detail={}",
                probe.name(),
                ev.status,
                ev.detail
            );
            assert_eq!(ev.status, "success", "TCP probe {} failed", probe.name());
            assert!(
                ev.detail["result"].get(expected_key).is_some(),
                "missing {expected_key} in {:?}",
                ev.detail
            );
        }

        // Live UDP services (e.g. memcached:alpine -U 11211, live NBNS, live SIP)
        for (env_key, service, expected_service, expected_key) in [
            (
                "NM_LIVE_MEMCACHED_UDP_PORT",
                "memcached_udp",
                "memcached",
                "server_version",
            ),
            ("NM_LIVE_NBNS_PORT", "nbns", "nbns", "rcode"),
            ("NM_LIVE_SIP_PORT", "sip", "sip", "status_code"),
        ] {
            let port: u16 = std::env::var(env_key)
                .unwrap_or_else(|_| panic!("missing {env_key}"))
                .parse()
                .expect("valid port");
            let udp_ports = targets(&TargetParams {
                ip: "127.0.0.1".into(),
                port: port.to_string(),
                rate: 1,
                address_family: "ipv4".into(),
            })
            .unwrap();
            let udp_cfg = ServiceDetectionConfig {
                required_services: vec![service.into()],
                max_runtime_seconds: 10,
                target_timeout_seconds: 5,
                server_rate_limit: 5,
                ..Default::default()
            };
            let outcome = run(&udp_cfg, &udp_ports, &AtomicBool::new(false), None)
                .await
                .unwrap();
            let EngineOutcome::Completed(observations) = outcome else {
                panic!("UDP {service} did not complete");
            };
            eprintln!("LIVE UDP CHECK {service}: observations={observations:?}");
            assert_eq!(observations.len(), 1, "UDP {service} did not match");
            assert_eq!(observations[0].service.as_deref(), Some(expected_service));
            assert!(
                observations[0]
                    .data
                    .as_ref()
                    .unwrap()
                    .pointer(&format!("/evidence/0/result/{expected_key}"))
                    .is_some(),
                "missing {expected_key} in {:?}",
                observations[0].data
            );
        }
    }
}
