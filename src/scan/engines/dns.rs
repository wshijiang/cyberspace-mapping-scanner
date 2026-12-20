use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};

static ECS_TX_ID: AtomicU16 = AtomicU16::new(1);

use hickory_resolver::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_resolver::proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolverConfig},
};
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::error::ScannerError;
use crate::scan::{DnsAnswer, DnsObservation, DnsQuestion};
use crate::types::{DnsConfig, DnsResolver, TargetParams};

const MAX_CONCURRENT_QUERIES: usize = 16;

pub(crate) struct DnsLookupResult {
    pub(crate) observations: Vec<DnsObservation>,
    pub(crate) resolved_ips: Vec<IpAddr>,
}

pub(crate) async fn run(
    config: &DnsConfig,
    target: &TargetParams,
    resolvers: &[DnsResolver],
    cancel_requested: &AtomicBool,
) -> Result<Option<DnsLookupResult>, ScannerError> {
    let resolver_configs = resolver_configs(resolvers)?;
    let mut seen_subnets = BTreeSet::new();
    let client_subnets: Vec<IpNet> = config
        .client_subnets
        .iter()
        .take(8)
        .filter_map(|raw| IpNet::from_str(raw.trim()).ok())
        .filter_map(normalize_ecs_subnet)
        .filter(|net| seen_subnets.insert(*net))
        .collect();
    let mut queries = tokio::task::JoinSet::new();
    let mut observations = Vec::new();
    for domain in target
        .ip
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        for resolver in &resolver_configs {
            for record_type in &config.record_types {
                if cancel_requested.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                let record_type = parse_record_type(record_type)?;
                let timeout_seconds = config.query_timeout_seconds;
                if !client_subnets.is_empty() && resolver.metadata.is_some() {
                    for &subnet in &client_subnets {
                        if cancel_requested.load(Ordering::Relaxed) {
                            queries.abort_all();
                            return Ok(None);
                        }
                        let resolver_metadata = resolver.metadata.clone().expect("checked is_some");
                        let domain = domain.to_owned();
                        queries.spawn(async move {
                            query_with_ecs(
                                &domain,
                                record_type,
                                timeout_seconds,
                                &resolver_metadata,
                                subnet,
                            )
                            .await
                        });
                        if queries.len() >= MAX_CONCURRENT_QUERIES {
                            collect_query(&mut queries, &mut observations).await?;
                        }
                    }
                } else {
                    let dns_resolver = resolver.resolver.clone();
                    let resolver_metadata = resolver.metadata.clone();
                    let domain = domain.to_owned();
                    queries.spawn(async move {
                        query(
                            &dns_resolver,
                            &domain,
                            record_type,
                            timeout_seconds,
                            resolver_metadata.as_ref(),
                        )
                        .await
                    });
                    if queries.len() >= MAX_CONCURRENT_QUERIES {
                        collect_query(&mut queries, &mut observations).await?;
                    }
                }
            }
        }
    }
    while !queries.is_empty() {
        if cancel_requested.load(Ordering::Relaxed) {
            queries.abort_all();
            return Ok(None);
        }
        collect_query(&mut queries, &mut observations).await?;
    }
    observations.sort_by(|left, right| {
        (
            left.question.name.as_str(),
            left.resolver_id.as_deref().unwrap_or("system"),
            left.client_subnet.as_deref().unwrap_or(""),
            left.question.record_type.as_str(),
        )
            .cmp(&(
                right.question.name.as_str(),
                right.resolver_id.as_deref().unwrap_or("system"),
                right.client_subnet.as_deref().unwrap_or(""),
                right.question.record_type.as_str(),
            ))
    });
    let resolved_ips = observations
        .iter()
        .flat_map(|observation| observation.answers.iter())
        .filter_map(|answer| {
            matches!(answer.record_type.as_str(), "A" | "AAAA")
                .then(|| answer.value.parse::<IpAddr>().ok())
                .flatten()
        })
        .collect::<BTreeSet<_>>();
    Ok(Some(DnsLookupResult {
        observations,
        resolved_ips: resolved_ips.into_iter().collect(),
    }))
}

async fn collect_query(
    queries: &mut tokio::task::JoinSet<DnsObservation>,
    observations: &mut Vec<DnsObservation>,
) -> Result<(), ScannerError> {
    let observation = queries
        .join_next()
        .await
        .ok_or_else(|| ScannerError::Scan("DNS query task set ended unexpectedly".into()))?
        .map_err(|error| ScannerError::Scan(format!("DNS query task failed: {error}")))?;
    observations.push(observation);
    Ok(())
}

struct ConfiguredResolver {
    resolver: TokioResolver,
    metadata: Option<DnsResolver>,
}

fn resolver_configs(resolvers: &[DnsResolver]) -> Result<Vec<ConfiguredResolver>, ScannerError> {
    if resolvers.is_empty() {
        let resolver = TokioResolver::builder_tokio()
            .and_then(|builder| builder.build())
            .map_err(|error| {
                ScannerError::Scan(format!("failed to create DNS system resolver: {error}"))
            })?;
        return Ok(vec![ConfiguredResolver {
            resolver,
            metadata: None,
        }]);
    }
    resolvers
        .iter()
        .cloned()
        .map(|metadata| {
            let ip = metadata.ip.parse::<IpAddr>().map_err(|error| {
                ScannerError::Scan(format!("invalid DNS resolver {}: {error}", metadata.ip))
            })?;
            let mut connection = match metadata.transport.as_str() {
                "udp" => ConnectionConfig::udp(),
                "tcp" => ConnectionConfig::tcp(),
                other => {
                    return Err(ScannerError::Scan(format!(
                        "unsupported DNS resolver transport '{other}'"
                    )));
                }
            };
            connection.port = metadata.port;
            let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
                ip,
                true,
                vec![connection],
            )]);
            Ok(ConfiguredResolver {
                resolver: TokioResolver::builder_with_config(config, Default::default())
                    .build()
                    .map_err(|error| {
                        ScannerError::Scan(format!("failed to create DNS resolver: {error}"))
                    })?,
                metadata: Some(metadata),
            })
        })
        .collect()
}

fn parse_record_type(value: &str) -> Result<RecordType, ScannerError> {
    let normalized = value.trim().to_ascii_uppercase();
    if !crate::types::is_supported_dns_record_type(&normalized) {
        return Err(ScannerError::Scan(format!(
            "unsupported configured DNS record type '{normalized}'"
        )));
    }
    normalized.parse::<RecordType>().map_err(|error| {
        ScannerError::Scan(format!(
            "failed to parse configured DNS record type '{normalized}': {error}"
        ))
    })
}

async fn query(
    resolver: &TokioResolver,
    domain: &str,
    record_type: RecordType,
    timeout_seconds: u64,
    resolver_metadata: Option<&DnsResolver>,
) -> DnsObservation {
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_seconds),
        resolver.lookup(domain, record_type),
    )
    .await;
    let elapsed = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let observed_at = chrono::Utc::now().timestamp_millis();
    let (response_code, answers) = match result {
        Ok(Ok(lookup)) => (
            "NOERROR".into(),
            lookup
                .answers()
                .iter()
                .map(|record| answer_from_rdata(record.record_type(), &record.data, record.ttl))
                .collect(),
        ),
        Ok(Err(error)) => (response_code(&error.to_string()), Vec::new()),
        Err(_) => ("TIMEOUT".into(), Vec::new()),
    };
    DnsObservation {
        observed_at,
        question: DnsQuestion {
            name: domain.into(),
            record_type: record_type.to_string(),
            class: "IN".into(),
        },
        response_code,
        authoritative: false,
        truncated: false,
        dnssec_authenticated: false,
        answers,
        authority: Vec::new(),
        additional: Vec::new(),
        resolver_ip: resolver_metadata.map(|item| item.ip.clone()),
        resolver_id: resolver_metadata
            .map(|item| item.id.clone())
            .or_else(|| Some("system".into())),
        resolver_label: resolver_metadata
            .map(|item| item.label.clone())
            .or_else(|| Some("系统 DNS".into())),
        resolver_port: resolver_metadata.map(|item| item.port),
        resolver_transport: Some(
            resolver_metadata.map_or_else(|| "system".into(), |item| item.transport.clone()),
        ),
        client_subnet: None,
        latency_ms: Some(elapsed),
    }
}

fn normalize_ecs_subnet(subnet: IpNet) -> Option<IpNet> {
    let max_prefix = if subnet.addr().is_ipv4() { 24 } else { 64 };
    let prefix = subnet.prefix_len().min(max_prefix);
    IpNet::new(subnet.addr(), prefix)
        .ok()
        .map(|net| net.trunc())
}

fn build_ecs_query_bytes(
    tx_id: u16,
    domain: &str,
    record_type: RecordType,
    subnet: IpNet,
) -> Result<Vec<u8>, String> {
    let trimmed = domain.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Err("DNS domain must not be empty".to_owned());
    }
    let fqdn = if trimmed.ends_with('.') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}.")
    };
    let name = Name::from_utf8(&fqdn).map_err(|e| format!("invalid DNS name '{domain}': {e}"))?;
    let mut msg = Message::new(tx_id, MessageType::Query, OpCode::Query);
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(name, record_type));

    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.options_mut()
        .insert(EdnsOption::Subnet(ClientSubnet::new(
            subnet.network(),
            subnet.prefix_len(),
            0,
        )));
    msg.set_edns(edns);
    msg.to_bytes()
        .map_err(|e| format!("failed to encode ECS DNS query: {e}"))
}

async fn exchange_udp(addr: SocketAddr, wire: &[u8]) -> Result<Vec<u8>, String> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("udp bind failed: {e}"))?;
    socket
        .connect(addr)
        .await
        .map_err(|e| format!("udp connect failed: {e}"))?;
    socket
        .send(wire)
        .await
        .map_err(|e| format!("udp send failed: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = socket
        .recv(&mut buf)
        .await
        .map_err(|e| format!("udp recv failed: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

async fn exchange_tcp(addr: SocketAddr, wire: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;
    let len = u16::try_from(wire.len()).map_err(|_| "DNS query too large".to_owned())?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| format!("tcp write len failed: {e}"))?;
    stream
        .write_all(wire)
        .await
        .map_err(|e| format!("tcp write body failed: {e}"))?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("tcp read len failed: {e}"))?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("tcp read body failed: {e}"))?;
    Ok(buf)
}

async fn query_with_ecs(
    domain: &str,
    record_type: RecordType,
    timeout_seconds: u64,
    resolver_metadata: &DnsResolver,
    subnet: IpNet,
) -> DnsObservation {
    let started = Instant::now();
    let tx_id = ECS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let io_future = async {
        let ip = resolver_metadata
            .ip
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid resolver ip: {e}"))?;
        let addr = SocketAddr::new(ip, resolver_metadata.port);
        let wire = build_ecs_query_bytes(tx_id, domain, record_type, subnet)?;
        let raw = if resolver_metadata.transport == "tcp" {
            exchange_tcp(addr, &wire).await?
        } else {
            let udp_raw = exchange_udp(addr, &wire).await?;
            let decoded = Message::from_bytes(&udp_raw)
                .map_err(|e| format!("failed to decode UDP DNS response: {e}"))?;
            if decoded.truncation {
                exchange_tcp(addr, &wire).await?
            } else {
                udp_raw
            }
        };
        let msg =
            Message::from_bytes(&raw).map_err(|e| format!("failed to decode DNS response: {e}"))?;
        if msg.id != tx_id {
            return Err("DNS response transaction id mismatch".to_owned());
        }
        Ok::<Message, String>(msg)
    };
    let result = tokio::time::timeout(Duration::from_secs(timeout_seconds), io_future).await;
    let elapsed = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let observed_at = chrono::Utc::now().timestamp_millis();
    let (response_code, authoritative, truncated, answers) = match result {
        Ok(Ok(msg)) => {
            let rcode = canonical_response_code(msg.response_code);
            let ans = msg
                .answers
                .iter()
                .filter(|record| {
                    crate::types::is_supported_dns_record_type(&record.record_type().to_string())
                })
                .map(|record| answer_from_rdata(record.record_type(), &record.data, record.ttl))
                .collect();
            (rcode, msg.authoritative, msg.truncation, ans)
        }
        Ok(Err(error)) => (response_code(&error), false, false, Vec::new()),
        Err(_) => ("TIMEOUT".into(), false, false, Vec::new()),
    };
    DnsObservation {
        observed_at,
        question: DnsQuestion {
            name: domain.into(),
            record_type: record_type.to_string(),
            class: "IN".into(),
        },
        response_code,
        authoritative,
        truncated,
        dnssec_authenticated: false,
        answers,
        authority: Vec::new(),
        additional: Vec::new(),
        resolver_ip: Some(resolver_metadata.ip.clone()),
        resolver_id: Some(resolver_metadata.id.clone()),
        resolver_label: Some(resolver_metadata.label.clone()),
        resolver_port: Some(resolver_metadata.port),
        resolver_transport: Some(resolver_metadata.transport.clone()),
        client_subnet: Some(subnet.to_string()),
        latency_ms: Some(elapsed),
    }
}

fn answer_from_rdata(record_type: RecordType, data: &RData, ttl: u32) -> DnsAnswer {
    let mut answer = DnsAnswer {
        record_type: record_type.to_string(),
        value: data.to_string(),
        ttl,
        priority: None,
        weight: None,
        port: None,
    };
    match data {
        RData::A(value) => answer.value = value.0.to_string(),
        RData::AAAA(value) => answer.value = value.0.to_string(),
        RData::CNAME(value) => answer.value = value.0.to_string(),
        RData::NS(value) => answer.value = value.0.to_string(),
        RData::PTR(value) => answer.value = value.0.to_string(),
        RData::MX(value) => {
            answer.value = value.exchange.to_string();
            answer.priority = Some(value.preference);
        }
        RData::SRV(value) => {
            answer.value = value.target.to_string();
            answer.priority = Some(value.priority);
            answer.weight = Some(value.weight);
            answer.port = Some(value.port);
        }
        _ => {}
    }
    answer
}

fn canonical_response_code(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR",
        ResponseCode::NXDomain => "NXDOMAIN",
        ResponseCode::ServFail => "SERVFAIL",
        ResponseCode::Refused => "REFUSED",
        ResponseCode::FormErr => "FORMERR",
        ResponseCode::NotImp => "NOTIMP",
        _ => "SERVFAIL",
    }
    .into()
}

fn response_code(error: &str) -> String {
    let error = error.to_ascii_uppercase();
    if error.contains("NXDOMAIN") || error.contains("NONEXISTENT") {
        "NXDOMAIN".into()
    } else if error.contains("NO RECORDS") {
        "NOERROR".into()
    } else {
        "SERVFAIL".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::{
        Name,
        rdata::{MX, SRV},
    };

    #[test]
    fn accepts_all_supported_record_types() {
        for value in crate::types::DNS_RECORD_TYPES {
            assert_eq!(parse_record_type(value).unwrap().to_string(), value);
        }
        assert!(parse_record_type("ANY").is_err());
    }

    #[test]
    fn error_responses_are_never_reported_as_successful_answers() {
        assert_eq!(response_code("NXDOMAIN"), "NXDOMAIN");
        assert_eq!(response_code("connection failed"), "SERVFAIL");
    }

    #[test]
    fn extracts_structured_mx_and_srv_fields() {
        let mx = answer_from_rdata(
            RecordType::MX,
            &RData::MX(MX::new(10, Name::from_ascii("mail.example.com.").unwrap())),
            300,
        );
        assert_eq!(mx.value, "mail.example.com.");
        assert_eq!(mx.priority, Some(10));

        let srv = answer_from_rdata(
            RecordType::SRV,
            &RData::SRV(SRV::new(
                20,
                5,
                443,
                Name::from_ascii("service.example.com.").unwrap(),
            )),
            60,
        );
        assert_eq!(srv.value, "service.example.com.");
        assert_eq!(srv.priority, Some(20));
        assert_eq!(srv.weight, Some(5));
        assert_eq!(srv.port, Some(443));
    }

    #[tokio::test]
    async fn custom_udp_and_tcp_resolvers_preserve_transport_port_metadata_and_ttl() {
        use hickory_resolver::proto::{
            op::{Message, MessageType, OpCode},
            rr::{Record, rdata::A},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::{TcpListener, UdpSocket},
        };
        fn response(bytes: &[u8]) -> Vec<u8> {
            let request = Message::from_vec(bytes).unwrap();
            let mut response = Message::new(request.id, MessageType::Response, OpCode::Query);
            response.metadata.recursion_available = true;
            response.queries = request.queries;
            response.add_answer(Record::from_rdata(
                Name::from_ascii("probe.test.").unwrap(),
                321,
                RData::A(A("192.0.2.20".parse().unwrap())),
            ));
            response.to_vec().unwrap()
        }
        for transport in ["udp", "tcp"] {
            let (port, server) = if transport == "udp" {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = socket.local_addr().unwrap().port();
                let server = tokio::spawn(async move {
                    let mut bytes = [0; 8192];
                    let (n, peer) = socket.recv_from(&mut bytes).await.unwrap();
                    socket.send_to(&response(&bytes[..n]), peer).await.unwrap();
                });
                (port, server)
            } else {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let n = stream.read_u16().await.unwrap();
                    let mut bytes = vec![0; n as usize];
                    stream.read_exact(&mut bytes).await.unwrap();
                    let reply = response(&bytes);
                    stream.write_u16(reply.len() as u16).await.unwrap();
                    stream.write_all(&reply).await.unwrap();
                });
                (port, server)
            };
            let metadata = DnsResolver {
                id: "local".into(),
                label: "Local fixture".into(),
                ip: "127.0.0.1".into(),
                port,
                transport: transport.into(),
            };
            let resolvers = resolver_configs(std::slice::from_ref(&metadata)).unwrap();
            let result = query(
                &resolvers[0].resolver,
                "probe.test.",
                RecordType::A,
                2,
                Some(&metadata),
            )
            .await;
            assert_eq!(result.response_code, "NOERROR");
            assert_eq!(result.answers.len(), 1);
            assert_eq!(result.answers[0].value, "192.0.2.20");
            assert_eq!(result.answers[0].ttl, 321);
            assert_eq!(result.resolver_port, Some(port));
            assert_eq!(result.resolver_transport.as_deref(), Some(transport));
            assert_eq!(result.resolver_id.as_deref(), Some("local"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn ecs_normalizes_and_deduplicates_wire_and_observation_subnets() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let metadata = DnsResolver {
            id: "local".into(),
            label: "Local fixture".into(),
            ip: "127.0.0.1".into(),
            port: socket.local_addr().unwrap().port(),
            transport: "udp".into(),
        };
        let server = tokio::spawn(async move {
            let mut seen = BTreeSet::new();
            let mut buf = [0; 2048];
            for _ in 0..2 {
                let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
                let request = Message::from_bytes(&buf[..len]).unwrap();
                let edns = request.edns.as_ref().unwrap();
                let subnet = edns
                    .options()
                    .as_ref()
                    .iter()
                    .find_map(|(_, option)| match option {
                        EdnsOption::Subnet(subnet) => Some((subnet.addr(), subnet.source_prefix())),
                        _ => None,
                    })
                    .unwrap();
                seen.insert(IpNet::new(subnet.0, subnet.1).unwrap().to_string());
                let mut response = Message::new(request.id, MessageType::Response, OpCode::Query);
                response.queries = request.queries;
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
            seen
        });
        let config = DnsConfig {
            record_types: vec!["A".into()],
            query_timeout_seconds: 2,
            client_subnets: [
                "192.0.2.123/32",
                "192.0.2.240/28",
                "2001:db8:abcd:1234::a/128",
                "2001:db8:abcd:1234::b/96",
            ]
            .map(String::from)
            .to_vec(),
            ..DnsConfig::default()
        };
        let target = TargetParams {
            ip: "probe.example".into(),
            port: String::new(),
            rate: 1,
            address_family: "ipv4".into(),
        };
        let result = run(&config, &target, &[metadata], &AtomicBool::new(false))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.observations.len(), 2);
        let reported: BTreeSet<String> = result
            .observations
            .into_iter()
            .map(|entry| {
                assert_eq!(entry.response_code, "NOERROR");
                entry.client_subnet.unwrap()
            })
            .collect();
        let sent = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sent,
            BTreeSet::from(["192.0.2.0/24".into(), "2001:db8:abcd:1234::/64".into()])
        );
        assert_eq!(reported, sent);
    }

    #[test]
    fn builds_and_decodes_rfc7871_ecs_queries_for_v4_and_v6() {
        let v4_net: IpNet = "114.114.114.0/24".parse().unwrap();
        let v4_wire = build_ecs_query_bytes(0x1234, "cdn.example.com", RecordType::A, v4_net)
            .expect("encode v4 ecs");
        let v4_msg = Message::from_bytes(&v4_wire).expect("decode v4 ecs");
        assert_eq!(v4_msg.id, 0x1234);
        assert!(v4_msg.recursion_desired);
        let edns = v4_msg.edns.as_ref().expect("edns present");
        let has_subnet = edns
            .options()
            .as_ref()
            .iter()
            .any(|(_, opt)| matches!(opt, EdnsOption::Subnet(cs) if cs.source_prefix() == 24));
        assert!(has_subnet, "expected RFC 7871 ClientSubnet option");

        let v6_net: IpNet = "2001:db8:abcd::/48".parse().unwrap();
        let v6_wire = build_ecs_query_bytes(0x5678, "cdn.example.com", RecordType::AAAA, v6_net)
            .expect("encode v6 ecs");
        let v6_msg = Message::from_bytes(&v6_wire).expect("decode v6 ecs");
        assert_eq!(v6_msg.id, 0x5678);
        let edns6 = v6_msg.edns.as_ref().expect("edns6 present");
        assert!(
            edns6.options().as_ref().iter().any(|(_, opt)| {
                matches!(opt, EdnsOption::Subnet(cs) if cs.source_prefix() == 48)
            })
        );

        assert_eq!(canonical_response_code(ResponseCode::NoError), "NOERROR");
        assert_eq!(canonical_response_code(ResponseCode::NXDomain), "NXDOMAIN");
        assert_eq!(canonical_response_code(ResponseCode::ServFail), "SERVFAIL");
        assert_eq!(canonical_response_code(ResponseCode::FormErr), "FORMERR");
        assert_eq!(canonical_response_code(ResponseCode::Refused), "REFUSED");
        assert_eq!(canonical_response_code(ResponseCode::NotImp), "NOTIMP");
        assert_eq!(canonical_response_code(ResponseCode::BADVERS), "SERVFAIL");

        // Empty and special-character domain inputs must fail cleanly instead of panicking.
        for bad in [
            "",
            "   ",
            "\0.example.com",
            "a\nb.example.com",
            "bad space.example.com",
            "..",
        ] {
            let _ = build_ecs_query_bytes(1, bad, RecordType::A, v4_net);
        }
        assert!(build_ecs_query_bytes(1, "", RecordType::A, v4_net).is_err());
        assert!(build_ecs_query_bytes(1, "   ", RecordType::A, v4_net).is_err());
        assert!(build_ecs_query_bytes(1, "a..example.com", RecordType::A, v4_net).is_err());
    }
}
