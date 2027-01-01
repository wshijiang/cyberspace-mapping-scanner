use crate::scan::{PortObservation, ServiceObservation};
use crate::types::{ServiceDetectionConfig, ServiceDetectionStrategy};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ProbeKind {
    Ftp,
    Ftps,
    Ssh,
    Telnet,
    Smtp,
    Smtps,
    Http,
    Pop3,
    Pop3s,
    Imap,
    Imaps,
    Https,
    Smb,
    Tls,
    Mqtt,
    Mqtts,
    Mysql,
    Rdp,
    Postgres,
    Redis,
    Memcached,
    Mongodb,
    Banner,
    Dns,
    Vnc,
    Dot,
    Doh,
    Modbus,
    Enip,
    S7,
    Opcua,
    Ldap,
    Ldaps,
    Amqp,
    Amqps,
    Mssql,
    Rpcbind,
    ElasticsearchTransport,
    Nats,
    Socks5,
    Rtsp,
    Kafka,
    Cassandra,
    ClickhouseNative,
    Rsync,
    Zookeeper,
    OracleTns,
    Kerberos,
    Pptp,
    Iec104,
}

pub(crate) const FALLBACK_WAVE_SIZE: usize = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeEngine {
    External,
    Modbus,
    Native,
}

impl ProbeKind {
    pub(crate) const AUTOMATIC_PROBE_COUNT: usize = Self::ALL.len();

    pub(crate) const INVENTORY_ONLY: [Self; 19] = [
        Self::Ldap,
        Self::Ldaps,
        Self::Amqp,
        Self::Amqps,
        Self::Mssql,
        Self::Rpcbind,
        Self::ElasticsearchTransport,
        Self::Nats,
        Self::Socks5,
        Self::Rtsp,
        Self::Kafka,
        Self::Cassandra,
        Self::ClickhouseNative,
        Self::Rsync,
        Self::Zookeeper,
        Self::OracleTns,
        Self::Kerberos,
        Self::Pptp,
        Self::Iec104,
    ];

    pub(crate) const ALL: [Self; 50] = [
        Self::Modbus,
        Self::Enip,
        Self::S7,
        Self::Opcua,
        Self::Dns,
        Self::Vnc,
        Self::Dot,
        Self::Doh,
        Self::Banner,
        Self::Tls,
        Self::Http,
        Self::Https,
        Self::Ssh,
        Self::Ftp,
        Self::Telnet,
        Self::Smtp,
        Self::Pop3,
        Self::Imap,
        Self::Redis,
        Self::Mysql,
        Self::Postgres,
        Self::Mongodb,
        Self::Mqtt,
        Self::Mqtts,
        Self::Smb,
        Self::Rdp,
        Self::Memcached,
        Self::Smtps,
        Self::Ftps,
        Self::Pop3s,
        Self::Imaps,
        Self::Mssql,
        Self::Rpcbind,
        Self::Ldap,
        Self::Ldaps,
        Self::Amqp,
        Self::Amqps,
        Self::ElasticsearchTransport,
        Self::Nats,
        Self::Socks5,
        Self::Rtsp,
        Self::Kafka,
        Self::Cassandra,
        Self::ClickhouseNative,
        Self::Rsync,
        Self::Zookeeper,
        Self::OracleTns,
        Self::Kerberos,
        Self::Pptp,
        Self::Iec104,
    ];

    const ADAPTIVE_FALLBACK: [Self; 37] = [
        // Wave 1 (External/zgrab2): high-hit-rate databases, caches, remote binary protocols.
        Self::Redis,
        Self::Mysql,
        Self::Postgres,
        Self::Mongodb,
        Self::Smb,
        Self::Rdp,
        Self::Memcached,
        // Wave 2 (Native): high-hit-rate DB/RPC/broker/proxy protocols.
        Self::Mssql,
        Self::OracleTns,
        Self::Rpcbind,
        Self::ElasticsearchTransport,
        Self::Kafka,
        Self::Cassandra,
        Self::ClickhouseNative,
        Self::Zookeeper,
        Self::Nats,
        Self::Socks5,
        Self::Rtsp,
        // Wave 3 (External/zgrab2): text/mail/remote protocols.
        Self::Ssh,
        Self::Ftp,
        Self::Telnet,
        Self::Smtp,
        Self::Pop3,
        Self::Imap,
        // Wave 4 (Native): directory, VPN, broker, DNS, VNC, Rsync, and industrial protocols.
        Self::Mqtt,
        Self::Dns,
        Self::Ldap,
        Self::Kerberos,
        Self::Pptp,
        Self::Amqp,
        Self::Vnc,
        Self::Rsync,
        Self::Enip,
        Self::S7,
        Self::Opcua,
        Self::Iec104,
        // Wave 5 (Modbus): isolated paced process.
        Self::Modbus,
    ];

    const ADAPTIVE_TLS_FALLBACK: [Self; 10] = [
        // Wave 1 (Native TLS)
        Self::Mqtts,
        Self::Dot,
        Self::Doh,
        Self::Ldaps,
        Self::Amqps,
        Self::ElasticsearchTransport,
        // Wave 2 (External TLS)
        Self::Smtps,
        Self::Imaps,
        Self::Pop3s,
        Self::Ftps,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ftp => "ftp",
            Self::Ftps => "ftps",
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::Smtp => "smtp",
            Self::Smtps => "smtps",
            Self::Http => "http",
            Self::Pop3 => "pop3",
            Self::Pop3s => "pop3s",
            Self::Imap => "imap",
            Self::Imaps => "imaps",
            Self::Https => "https",
            Self::Smb => "smb",
            Self::Tls => "tls",
            Self::Mqtt => "mqtt",
            Self::Mqtts => "mqtts",
            Self::Mysql => "mysql",
            Self::Rdp => "rdp",
            Self::Postgres => "postgres",
            Self::Redis => "redis",
            Self::Memcached => "memcached",
            Self::Mongodb => "mongodb",
            Self::Banner => "banner",
            Self::Modbus => "modbus",
            Self::Enip => "enip",
            Self::S7 => "s7",
            Self::Opcua => "opcua",
            Self::Dns => "dns",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Vnc => "vnc",
            Self::Ldap => "ldap",
            Self::Ldaps => "ldaps",
            Self::Amqp => "amqp",
            Self::Amqps => "amqps",
            Self::Mssql => "mssql",
            Self::Rpcbind => "rpcbind",
            Self::ElasticsearchTransport => "elasticsearch_transport",
            Self::Nats => "nats",
            Self::Socks5 => "socks5",
            Self::Rtsp => "rtsp",
            Self::Kafka => "kafka",
            Self::Cassandra => "cassandra",
            Self::ClickhouseNative => "clickhouse_native",
            Self::Rsync => "rsync",
            Self::Zookeeper => "zookeeper",
            Self::OracleTns => "oracle_tns",
            Self::Kerberos => "kerberos",
            Self::Pptp => "pptp",
            Self::Iec104 => "iec104",
        }
    }

    pub(crate) fn section(self) -> &'static str {
        match self {
            Self::Https => "http",
            Self::Ftps => "ftp",
            Self::Smtps => "smtp",
            Self::Pop3s => "pop3",
            Self::Imaps => "imap",
            value => value.name(),
        }
    }

    pub(crate) fn default_port(self) -> u16 {
        match self {
            Self::Modbus => 502,
            Self::Enip => 44818,
            Self::S7 => 102,
            Self::Opcua => 4840,
            Self::Dns => 53,
            Self::Dot => 853,
            Self::Doh => 443,
            Self::Vnc => 5900,
            Self::Ftp => 21,
            Self::Ftps => 990,
            Self::Ssh => 22,
            Self::Telnet => 23,
            Self::Smtp => 25,
            Self::Smtps => 465,
            Self::Http | Self::Banner => 80,
            Self::Pop3 => 110,
            Self::Pop3s => 995,
            Self::Imap => 143,
            Self::Imaps => 993,
            Self::Https | Self::Tls => 443,
            Self::Smb => 445,
            Self::Mqtt => 1883,
            Self::Mqtts => 8883,
            Self::Mysql => 3306,
            Self::Rdp => 3389,
            Self::Postgres => 5432,
            Self::Redis => 6379,
            Self::Memcached => 11211,
            Self::Mongodb => 27017,
            Self::Ldap => 389,
            Self::Ldaps => 636,
            Self::Amqp => 5672,
            Self::Amqps => 5671,
            Self::Mssql => 1433,
            Self::Rpcbind => 111,
            Self::ElasticsearchTransport => 9300,
            Self::Nats => 4222,
            Self::Socks5 => 1080,
            Self::Rtsp => 554,
            Self::Kafka => 9092,
            Self::Cassandra => 9042,
            Self::ClickhouseNative => 9000,
            Self::Rsync => 873,
            Self::Zookeeper => 2181,
            Self::OracleTns => 1521,
            Self::Kerberos => 88,
            Self::Pptp => 1723,
            Self::Iec104 => 2404,
        }
    }

    pub(crate) fn extra_config(self) -> &'static str {
        match self {
            Self::Banner => "hex=true\n",
            Self::Http => "endpoint=\"/\"\nmax-redirects=0\n",
            Self::Https => "use-https=true\nendpoint=\"/\"\nmax-redirects=0\n",
            Self::Ftps => "implicit-tls=true\n",
            Self::Smtps => "smtps=true\n",
            Self::Pop3s => "pop3s=true\n",
            Self::Imaps => "imaps=true\n",
            _ => "",
        }
    }

    pub(crate) fn is_native(self) -> bool {
        matches!(
            self,
            Self::Dns
                | Self::Vnc
                | Self::Dot
                | Self::Doh
                | Self::Enip
                | Self::S7
                | Self::Opcua
                | Self::Mqtt
                | Self::Mqtts
                | Self::Ldap
                | Self::Ldaps
                | Self::Amqp
                | Self::Amqps
                | Self::Mssql
                | Self::Rpcbind
                | Self::ElasticsearchTransport
                | Self::Nats
                | Self::Socks5
                | Self::Rtsp
                | Self::Kafka
                | Self::Cassandra
                | Self::ClickhouseNative
                | Self::Rsync
                | Self::Zookeeper
                | Self::OracleTns
                | Self::Kerberos
                | Self::Pptp
                | Self::Iec104
        )
    }

    pub(crate) fn is_implicit_tls(self) -> bool {
        matches!(
            self,
            Self::Https
                | Self::Tls
                | Self::Mqtts
                | Self::Smtps
                | Self::Imaps
                | Self::Pop3s
                | Self::Ftps
                | Self::Dot
                | Self::Doh
                | Self::Ldaps
                | Self::Amqps
        )
    }

    fn is_pure_server_first(self) -> bool {
        matches!(self, Self::Vnc | Self::Nats | Self::Rsync)
    }

    fn engine(self) -> ProbeEngine {
        if self == Self::Modbus {
            ProbeEngine::Modbus
        } else if self.is_native() {
            ProbeEngine::Native
        } else {
            ProbeEngine::External
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|probe| probe.name() == name)
    }

    fn service(self) -> Option<&'static str> {
        (self != Self::Banner).then(|| self.name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ProbeAttempt {
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) probe: ProbeKind,
    pub(crate) domain: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ProbeEvidence {
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) domain: Option<String>,
    pub(crate) module: String,
    pub(crate) status: String,
    pub(crate) banner: Option<String>,
    pub(crate) detail: Value,
}

fn probe_domain(probe: ProbeKind, config: &ServiceDetectionConfig) -> Option<String> {
    if matches!(
        probe,
        ProbeKind::Http
            | ProbeKind::Https
            | ProbeKind::Tls
            | ProbeKind::Ftps
            | ProbeKind::Smtps
            | ProbeKind::Pop3s
            | ProbeKind::Imaps
            | ProbeKind::Dot
            | ProbeKind::Doh
            | ProbeKind::Mqtts
            | ProbeKind::Ldaps
            | ProbeKind::Amqps
            | ProbeKind::ElasticsearchTransport
    ) {
        config.probe_options.server_name.clone()
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    service: String,
    score: u8,
    evidence_index: usize,
    reason: &'static str,
}

fn tcp_probe_allowed(config: &ServiceDetectionConfig, probe: ProbeKind) -> bool {
    config.allowed_tcp_services.is_empty()
        || config
            .allowed_tcp_services
            .iter()
            .any(|name| name == probe.name())
}

pub(crate) fn initial_attempts(
    open_ports: &[PortObservation],
    config: &ServiceDetectionConfig,
) -> Vec<ProbeAttempt> {
    let endpoints = unique_tcp_endpoints(open_ports);
    let mut attempts = Vec::new();
    for (ip, port) in endpoints {
        let allowed = |probe: &ProbeKind| tcp_probe_allowed(config, *probe);
        let probes: Vec<_> = if !config.required_services.is_empty() {
            config
                .required_services
                .iter()
                .filter_map(|name| ProbeKind::from_name(name))
                .collect()
        } else {
            let budget = config.max_probes_per_endpoint;
            match config.strategy {
                ServiceDetectionStrategy::Standard => port_probes(port, usize::MAX)
                    .into_iter()
                    .filter(allowed)
                    .take(budget)
                    .collect(),
                ServiceDetectionStrategy::Adaptive => {
                    let mut probes = port_probes(port, usize::MAX);
                    if let Some(probe) = match port {
                        389 => Some(ProbeKind::Ldap),
                        636 => Some(ProbeKind::Ldaps),
                        5672 => Some(ProbeKind::Amqp),
                        5671 => Some(ProbeKind::Amqps),
                        _ => None,
                    } {
                        probes.insert(0, probe);
                    }
                    for probe in [
                        ProbeKind::Banner,
                        ProbeKind::Tls,
                        ProbeKind::Http,
                        ProbeKind::Https,
                    ] {
                        push_unique(&mut probes, probe);
                    }
                    probes.retain(allowed);
                    if probes.is_empty()
                        && !config.allowed_tcp_services.is_empty()
                        && let Some(probe) = ProbeKind::ALL.into_iter().find(allowed)
                    {
                        probes.push(probe);
                    }
                    probes
                }
                ServiceDetectionStrategy::Exhaustive => {
                    ProbeKind::ALL.into_iter().filter(allowed).collect()
                }
            }
        };
        attempts.extend(probes.into_iter().map(|probe| ProbeAttempt {
            ip: ip.clone(),
            port,
            probe,
            domain: probe_domain(probe, config),
        }));
    }
    attempts
}

pub(crate) fn fallback_attempts(
    open_ports: &[PortObservation],
    completed: &[ProbeAttempt],
    evidence: &[ProbeEvidence],
    config: &ServiceDetectionConfig,
) -> Vec<ProbeAttempt> {
    if !config.automatic_adaptive() {
        return Vec::new();
    }

    // Summarize once instead of scanning the entire batch for each endpoint.
    // Borrow keys and retain transport-level evidence to prune impossible
    // cross-transport fallback probes without sacrificing recall.
    #[derive(Default)]
    struct EndpointEvidence {
        transport_reached: bool,
        https_succeeded: bool,
        tls_attempted: bool,
        tls_succeeded: bool,
        tls_saw_server_hello: bool,
        banner_timed_out_empty: bool,
        trailing_connect_failures: usize,
    }
    let mut endpoint_evidence: HashMap<(&str, u16), EndpointEvidence> = HashMap::new();
    for item in evidence {
        let summary = endpoint_evidence.entry((&item.ip, item.port)).or_default();
        let is_connect_failure = matches!(
            item.status.as_str(),
            "connection-refused" | "connection-timeout" | "blocklisted-target" | "invalid-inputs"
        );
        summary.transport_reached |= !is_connect_failure;
        if is_connect_failure {
            summary.trailing_connect_failures += 1;
        } else {
            summary.trailing_connect_failures = 0;
        }
        summary.https_succeeded |= item.module == "https" && item.status == "success";
        if item.module == "tls" {
            summary.tls_attempted = true;
            summary.tls_succeeded |= item.status == "success";
            summary.tls_saw_server_hello |= item
                .detail
                .pointer("/result/handshake_log/server_hello")
                .is_some();
        }
        if item.module == "banner" && item.status == "io-timeout" && item.banner.is_none() {
            summary.banner_timed_out_empty = true;
        }
    }
    let confident = confident_endpoints(evidence, config);
    let completed: HashSet<_> = completed.iter().cloned().collect();
    let mut attempts = Vec::new();
    for (ip, port) in unique_tcp_endpoints(open_ports) {
        // When every initial probe failed at the TCP connect stage, or the
        // latest probes repeatedly failed to establish TCP, further probes
        // cannot succeed either.
        let summary = endpoint_evidence.get(&(ip.as_str(), port));
        if summary.is_some_and(|summary| {
            !summary.transport_reached || summary.trailing_connect_failures >= 4
        }) {
            continue;
        }
        // HTTPS is also DoH's transport. Refine it before treating the endpoint
        // as terminal, including HTTPS discovered on a nonstandard port.
        let refine_https = summary.is_some_and(|summary| summary.https_succeeded)
            && tcp_probe_allowed(config, ProbeKind::Doh)
            && !completed.contains(&ProbeAttempt {
                ip: ip.clone(),
                port,
                probe: ProbeKind::Doh,
                domain: probe_domain(ProbeKind::Doh, config),
            });
        if confident.contains(&(ip.clone(), port)) && !refine_https {
            continue;
        }
        if refine_https {
            attempts.push(ProbeAttempt {
                ip: ip.clone(),
                port,
                probe: ProbeKind::Doh,
                domain: probe_domain(ProbeKind::Doh, config),
            });
            continue;
        }
        // Banner already covers server-first text protocols well, so spend
        // fallback waves on engine-grouped binary/client-first protocols first.
        let tls_succeeded = summary.is_some_and(|summary| summary.tls_succeeded);
        let tls_definitively_absent = summary.is_some_and(|summary| {
            summary.tls_attempted && !summary.tls_succeeded && !summary.tls_saw_server_hello
        });
        let banner_timed_out_empty = summary.is_some_and(|summary| summary.banner_timed_out_empty);
        let preferred: &[ProbeKind] = if tls_succeeded {
            &ProbeKind::ADAPTIVE_TLS_FALLBACK
        } else {
            &ProbeKind::ADAPTIVE_FALLBACK
        };
        let mut seen = HashSet::new();
        let eligible = preferred
            .iter()
            .copied()
            .chain(ProbeKind::ALL)
            .filter(|probe| seen.insert(*probe))
            .filter(|probe| tcp_probe_allowed(config, *probe))
            .filter(|probe| {
                if tls_succeeded {
                    probe.is_implicit_tls() || *probe == ProbeKind::ElasticsearchTransport
                } else if tls_definitively_absent && probe.is_implicit_tls() {
                    false
                } else {
                    !(banner_timed_out_empty && probe.is_pure_server_first())
                }
            })
            .map(|probe| ProbeAttempt {
                ip: ip.clone(),
                port,
                probe,
                domain: probe_domain(probe, config),
            })
            .filter(|attempt| !completed.contains(attempt));

        let mut wave_engine = None;
        let mut emitted = 0usize;
        for attempt in eligible {
            let engine = attempt.probe.engine();
            match wave_engine {
                None => {
                    wave_engine = Some(engine);
                    attempts.push(attempt);
                    emitted = 1;
                    if engine == ProbeEngine::Modbus || emitted >= FALLBACK_WAVE_SIZE {
                        break;
                    }
                }
                Some(selected_engine) if engine == selected_engine => {
                    attempts.push(attempt);
                    emitted += 1;
                    if emitted >= FALLBACK_WAVE_SIZE {
                        break;
                    }
                }
                Some(_) => continue,
            }
        }
    }
    attempts
}

pub(crate) fn aggregate(
    evidence: &[ProbeEvidence],
    config: &ServiceDetectionConfig,
) -> Vec<ServiceObservation> {
    let mut grouped: BTreeMap<(String, u16), Vec<&ProbeEvidence>> = BTreeMap::new();
    for item in evidence {
        grouped
            .entry((item.ip.clone(), item.port))
            .or_default()
            .push(item);
    }

    grouped
        .into_iter()
        .map(|((ip, port), evidence)| {
            let candidates = candidates_for(&evidence, config.strategy);
            let selected = select_candidate(&candidates, config.confidence_threshold);
            let selected_evidence = selected.map(|candidate| evidence[candidate.evidence_index]);
            let banner = selected_evidence
                .and_then(|item| item.banner.clone())
                .or_else(|| {
                    evidence
                        .iter()
                        .find(|item| item.module == ProbeKind::Banner.name())
                        .and_then(|item| item.banner.clone())
                });
            let mut retained_evidence = selected_evidence
                .map(|item| vec![retained_handshake(item)])
                .unwrap_or_default();
            if selected_evidence.is_none()
                && let Some(item) = evidence.iter().find(|e| {
                    e.module == ProbeKind::Banner.name()
                        && e.status == "success"
                        && (e.banner.as_deref().is_some_and(|b| !b.is_empty())
                            || e.detail
                                .pointer("/result/banner_hex")
                                .and_then(Value::as_str)
                                .is_some_and(|h| !h.is_empty()))
                })
            {
                retained_evidence.push(retained_handshake(item));
            }
            if selected_evidence.is_none() && let Some(item)=evidence.iter().find(|e| matches!(e.module.as_str(),"dot"|"doh") && e.status=="tls-error") {
                retained_evidence.push(json!({"role":"probe_diagnostic","module":"diagnostic","result":{"probe":item.module,"status":item.status,"error_code":"tls_validation_or_handshake_failed"},"truncated":false}));
            }
            // Product inference consumes protocol-owned evidence independently of
            // the winning service name. Keep at most one successful observation
            // per supplementary protocol, without changing probe planning.
            let mut supplementary_bytes = 0usize;
            let mut product_evidence_truncated = false;
            for module in ["tls", "http", "https"] {
                // Conflicting application handshakes must not acquire a product
                // identity from an arbitrarily retained successful probe.
                if selected_evidence.is_none() {
                    continue;
                }
                if module == "tls" && retained_evidence.iter().any(|item| item.pointer("/result/tls/handshake_log").is_some()) {
                    continue;
                }
                if retained_evidence.iter().any(|item| item["module"] == module) {
                    continue;
                }
                if let Some(item) = evidence.iter().find(|item| item.module == module && item.status == "success") {
                    let retained = retained_handshake(item);
                    let bytes = serde_json::to_vec(&retained).map_or(usize::MAX, |value| value.len());
                    if supplementary_bytes.saturating_add(bytes) <= config.max_result_bytes.saturating_mul(2) {
                        supplementary_bytes += bytes;
                        retained_evidence.push(retained);
                    } else {
                        product_evidence_truncated = true;
                    }
                }
            }
            if !retained_evidence.iter().any(|item| item["module"] == "tls")
                && let Some(tls) = evidence.iter().find_map(|item| failed_tls_certificate(item))
            {
                retained_evidence.push(tls);
            }
            let data = json!({
                "schema_version": 2,
                "confidence": selected.map(|candidate| candidate.score).unwrap_or(0),
                "selected_probe": selected_evidence.map(|item| item.module.as_str()),
                "attempt_count": evidence.len(),
                "product_evidence_truncated": product_evidence_truncated,
                "selection_reason": selected.map(|candidate| candidate.reason),
                "evidence": retained_evidence,
            });
            ServiceObservation {
                ip,
                port,
                protocol: "tcp".into(),
                service: selected.map(|candidate| candidate.service.clone()),
                banner,
                source: if selected_evidence
                    .is_some_and(|item| ProbeKind::from_name(&item.module).is_some_and(ProbeKind::is_native))
                    || evidence
                        .iter()
                        .all(|item| ProbeKind::from_name(&item.module).is_some_and(ProbeKind::is_native))
                {
                    "native"
                } else if selected_evidence.is_none()
                    && evidence
                        .iter()
                        .any(|item| ProbeKind::from_name(&item.module).is_some_and(ProbeKind::is_native))
                {
                    "service_detection"
                } else {
                    "zgrab2"
                }
                .into(),
                data: Some(data),
                observed_at: chrono::Utc::now().timestamp_millis(),
            }
        })
        .collect()
}

fn retained_handshake(item: &ProbeEvidence) -> Value {
    let role = match ProbeKind::from_name(&item.module) {
        Some(ProbeKind::Tls) => "transport_security",
        Some(ProbeKind::Banner) => "banner",
        _ => "application_handshake",
    };
    let result = item
        .detail
        .get("result")
        .cloned()
        .unwrap_or_else(|| item.detail.clone());
    let truncated = item.detail.get("truncated").and_then(Value::as_bool) == Some(true)
        || (matches!(item.module.as_str(), "http" | "https")
            && result
                .pointer("/response/body_truncated")
                .and_then(Value::as_bool)
                == Some(true));
    json!({
        "role": role,
        "module": item.module,
        "status": item.status,
        "result": result,
        "truncated": truncated,
    })
}

fn failed_tls_certificate(item: &ProbeEvidence) -> Option<Value> {
    if item.module != ProbeKind::Tls.name() || item.status == "success" {
        return None;
    }
    let result = &item.detail["result"];
    let handshake = &result["handshake_log"];
    let certificate = handshake.pointer("/server_certificates/certificate")?;
    let parsed = certificate.get("parsed")?;
    let hash = parsed["fingerprint_sha256"].as_str()?;
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    // A peer can send its certificate before rejecting the handshake.
    // Keep the public observation without any client key exchange or secrets.
    Some(json!({
        "role": "transport_security",
        "module": item.module,
        "status": item.status,
        "truncated": item.detail["truncated"] == true,
        "result": {
            "handshake_completed_successfully": false,
            "handshake_log": {
                "server_hello": {
                    "version": handshake["server_hello"]["version"],
                    "cipher_suite": handshake["server_hello"]["cipher_suite"]
                },
                "server_certificates": {"certificate": {
                    "raw": certificate["raw"].as_str(),
                    "parsed": parsed
                }}
            }
        }
    }))
}

fn unique_tcp_endpoints(open_ports: &[PortObservation]) -> Vec<(String, u16)> {
    let mut seen = HashSet::new();
    open_ports
        .iter()
        .filter(|item| item.protocol == "tcp")
        .filter(|item| seen.insert((item.ip.clone(), item.port)))
        .map(|item| (item.ip.clone(), item.port))
        .collect()
}

fn push_unique(probes: &mut Vec<ProbeKind>, probe: ProbeKind) {
    if !probes.contains(&probe) {
        probes.push(probe);
    }
}

fn primary_probe(port: u16) -> ProbeKind {
    match port {
        502 => ProbeKind::Modbus,
        44818 => ProbeKind::Enip,
        102 => ProbeKind::S7,
        111 => ProbeKind::Rpcbind,
        4840 => ProbeKind::Opcua,
        53 => ProbeKind::Dns,
        5900..=5909 => ProbeKind::Vnc,
        21 => ProbeKind::Ftp,
        22 => ProbeKind::Ssh,
        23 => ProbeKind::Telnet,
        25 | 587 => ProbeKind::Smtp,
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => ProbeKind::Http,
        110 => ProbeKind::Pop3,
        143 => ProbeKind::Imap,
        443 | 4443 | 8443 | 9443 => ProbeKind::Https,
        445 => ProbeKind::Smb,
        465 => ProbeKind::Smtps,
        853 => ProbeKind::Dot,
        636 | 989 => ProbeKind::Tls,
        990 => ProbeKind::Ftps,
        993 => ProbeKind::Imaps,
        995 => ProbeKind::Pop3s,
        1433 => ProbeKind::Mssql,
        1883 => ProbeKind::Mqtt,
        8883 => ProbeKind::Mqtts,
        3306 => ProbeKind::Mysql,
        3389 => ProbeKind::Rdp,
        5432 => ProbeKind::Postgres,
        6379 => ProbeKind::Redis,
        11211 => ProbeKind::Memcached,
        27017 => ProbeKind::Mongodb,
        9300 => ProbeKind::ElasticsearchTransport,
        4222 => ProbeKind::Nats,
        1080 => ProbeKind::Socks5,
        554 | 8554 => ProbeKind::Rtsp,
        9092 => ProbeKind::Kafka,
        9042 => ProbeKind::Cassandra,
        9000 => ProbeKind::ClickhouseNative,
        873 => ProbeKind::Rsync,
        2181 => ProbeKind::Zookeeper,
        1521 => ProbeKind::OracleTns,
        88 => ProbeKind::Kerberos,
        1723 => ProbeKind::Pptp,
        2404 => ProbeKind::Iec104,
        _ => ProbeKind::Banner,
    }
}

fn port_probes(port: u16, budget: usize) -> Vec<ProbeKind> {
    let primary = primary_probe(port);
    let mut probes = vec![primary];
    if primary == ProbeKind::Https {
        probes.push(ProbeKind::Doh);
    }
    probes.truncate(budget);
    probes
}

pub(super) fn confident_endpoints(
    evidence: &[ProbeEvidence],
    config: &ServiceDetectionConfig,
) -> HashSet<(String, u16)> {
    let mut grouped: HashMap<(String, u16), Vec<&ProbeEvidence>> = HashMap::new();
    for item in evidence {
        grouped
            .entry((item.ip.clone(), item.port))
            .or_default()
            .push(item);
    }
    grouped
        .into_iter()
        .filter_map(|(endpoint, evidence)| {
            let candidates = candidates_for(&evidence, config.strategy);
            let selected = select_candidate(&candidates, config.confidence_threshold)?;
            if selected.service == ProbeKind::Tls.name() {
                None
            } else {
                Some(endpoint)
            }
        })
        .collect()
}

// New zgrab2 can fail during TLS/NTLM after a valid RDP negotiation.
// Preserve that identification without treating arbitrary failed probes as matches.
fn rdp_negotiated_before_error(item: &ProbeEvidence) -> bool {
    item.module == "rdp"
        && matches!(
            item.status.as_str(),
            "handshake-error"
                | "protocol-error"
                | "application-error"
                | "connection-closed"
                | "connection-timeout"
                | "io-timeout"
                | "unknown-error"
        )
        && matches!(
            item.detail
                .pointer("/result/selected_protocol")
                .and_then(Value::as_str),
            Some("ssl" | "hybrid" | "hybrid_ex")
        )
        && item
            .detail
            .pointer("/result/negotiation_flags")
            .is_some_and(Value::is_object)
}

fn candidates_for(
    evidence: &[&ProbeEvidence],
    strategy: ServiceDetectionStrategy,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for (index, item) in evidence.iter().enumerate() {
        if item.status != "success" && !rdp_negotiated_before_error(item) {
            continue;
        }
        let probe = ProbeKind::from_name(&item.module);
        if let Some(service) = probe.and_then(ProbeKind::service) {
            let base_score: u8 = if probe == Some(ProbeKind::Tls) {
                85
            } else {
                100
            };
            let score = if probe == Some(primary_probe(item.port)) {
                base_score.saturating_add(3).min(100)
            } else {
                base_score
            };
            candidates.push(Candidate {
                service: service.into(),
                score,
                evidence_index: index,
                reason: "protocol_handshake",
            });
        }
        if strategy != ServiceDetectionStrategy::Standard
            && probe == Some(ProbeKind::Banner)
            && let Some((service, score)) = item.banner.as_deref().and_then(classify_banner)
        {
            candidates.push(Candidate {
                service: service.into(),
                score,
                evidence_index: index,
                reason: "banner_signature",
            });
        }
    }
    // A confirmed application outranks its own HTTP/TLS wrapper, not unrelated apps.
    if candidates.iter().any(|c| c.service == "doh") {
        candidates.retain(|c| !matches!(c.service.as_str(), "https" | "http" | "tls"));
    }
    if candidates.iter().any(|c| c.service == "dot") {
        candidates.retain(|c| c.service != "tls");
    }
    // An endpoint can speak both HTTP and HTTPS. Prefer the confirmed encrypted
    // web handshake, but leave unrelated equal-strength candidates ambiguous.
    if candidates
        .iter()
        .any(|c| c.service == "https" && c.reason == "protocol_handshake")
    {
        candidates.retain(|c| !(c.service == "http" && c.reason == "protocol_handshake"));
    }
    candidates.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.service.cmp(&right.service))
    });
    let mut seen_services = HashSet::new();
    candidates.retain(|candidate| seen_services.insert(candidate.service.clone()));
    candidates
}

fn select_candidate(candidates: &[Candidate], threshold: u8) -> Option<&Candidate> {
    let selected = candidates
        .first()
        .filter(|candidate| candidate.score >= threshold)?;
    if candidates.get(1).is_some_and(|runner_up| {
        runner_up.score == selected.score && runner_up.service != selected.service
    }) {
        return None;
    }
    Some(selected)
}

fn classify_banner(banner: &str) -> Option<(&'static str, u8)> {
    let trimmed = banner.trim();
    let lower = trimmed.to_ascii_lowercase();
    if ["RFB 003.003\n", "RFB 003.007\n", "RFB 003.008\n"]
        .iter()
        .any(|greeting| banner.starts_with(greeting))
    {
        Some(("vnc", 99))
    } else if trimmed.starts_with("SSH-") {
        Some(("ssh", 99))
    } else if trimmed.starts_with("HTTP/") {
        Some(("http", 98))
    } else if trimmed.starts_with("220") && lower.contains("smtp") {
        Some(("smtp", 95))
    } else if trimmed.starts_with("220") && lower.contains("ftp") {
        Some(("ftp", 95))
    } else if trimmed.starts_with("+OK") && lower.contains("pop") {
        Some(("pop3", 95))
    } else if trimmed.starts_with("* OK") && lower.contains("imap") {
        Some(("imap", 95))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(port: u16) -> PortObservation {
        PortObservation {
            ip: "192.0.2.1".into(),
            port,
            protocol: "tcp".into(),
            state: "open".into(),
            source: "masscan".into(),
            observed_at: 1,
        }
    }

    fn evidence(module: &str, port: u16, status: &str, banner: Option<&str>) -> ProbeEvidence {
        ProbeEvidence {
            ip: "192.0.2.1".into(),
            port,
            domain: None,
            module: module.into(),
            status: status.into(),
            banner: banner.map(str::to_owned),
            detail: json!({
                "status": status,
                "result": {"banner": banner},
            }),
        }
    }

    #[test]
    fn tcp_service_filter_keeps_adaptive_order_without_probe_cap() {
        let config = ServiceDetectionConfig {
            allowed_tcp_services: vec!["https".into(), "http".into()],
            max_probes_per_endpoint: 1,
            ..Default::default()
        };
        let attempts = initial_attempts(&[port(443), port(9999)], &config);
        assert_eq!(
            attempts
                .iter()
                .map(|item| (item.port, item.probe))
                .collect::<Vec<_>>(),
            [
                (443, ProbeKind::Https),
                (443, ProbeKind::Http),
                (9999, ProbeKind::Http),
                (9999, ProbeKind::Https),
            ]
        );
    }

    #[test]
    fn rdp_negotiation_survives_later_fingerprint_failure() {
        let mut item = evidence("rdp", 13389, "handshake-error", None);
        item.detail = json!({"result":{"selected_protocol":"hybrid","negotiation_flags":{}}});
        let result = aggregate(&[item.clone()], &ServiceDetectionConfig::default());
        assert_eq!(result[0].service.as_deref(), Some("rdp"));
        assert_eq!(result[0].source, "zgrab2");
        assert_eq!(
            result[0].data.as_ref().unwrap()["evidence"][0]["status"],
            "handshake-error"
        );
        for selected in ["standard_rdp", "unknown(0x80)", ""] {
            item.detail["result"]["selected_protocol"] = json!(selected);
            assert!(
                aggregate(&[item.clone()], &ServiceDetectionConfig::default())[0]
                    .service
                    .is_none()
            );
        }
        item.detail = json!({"result":{}});
        assert!(
            aggregate(&[item], &ServiceDetectionConfig::default())[0]
                .service
                .is_none()
        );
    }

    #[test]
    fn retains_public_leaf_from_failed_tls_without_identifying_a_service() {
        let mut attempt = evidence("tls", 18444, "unknown-error", None);
        let hash = "a".repeat(64);
        attempt.detail = json!({"result": {"handshake_log": {
            "server_hello": {"version": {"name":"TLSv1.2"}, "session_id": "session-data"},
            "server_certificates": {"certificate": {"parsed": {"fingerprint_sha256": hash}}},
            "client_key_exchange": {"ecdh_params": {"client_private": "key-material"}}
        }}});
        let result = aggregate(&[attempt.clone()], &ServiceDetectionConfig::default());
        assert!(result[0].service.is_none());
        let retained = &result[0].data.as_ref().unwrap()["evidence"][0];
        assert_eq!(retained["status"], "unknown-error");
        assert_eq!(
            retained["result"]["handshake_completed_successfully"],
            false
        );
        assert_eq!(
            retained.pointer(
                "/result/handshake_log/server_certificates/certificate/parsed/fingerprint_sha256"
            ),
            Some(&json!(hash))
        );
        let output = retained.to_string();
        assert!(!output.contains("key-material"));
        assert!(!output.contains("session-data"));

        attempt.detail["result"]["handshake_log"]["server_certificates"] = Value::Null;
        let result = aggregate(&[attempt], &ServiceDetectionConfig::default());
        assert_eq!(result[0].data.as_ref().unwrap()["evidence"], json!([]));
    }

    #[test]
    fn failed_mtls_keeps_product_certificate_fields_without_claiming_an_application() {
        let mut attempt = evidence("tls", 18444, "handshake-error", None);
        let leaf = json!({"fingerprint_sha256":"d".repeat(64), "subject_dn":"CN=multiplayer", "issuer_dn":"CN=operators",
            "signature":{"self_signed":false,"signature_algorithm":{"name":"ECDSA-SHA256"}}});
        attempt.detail = json!({"result":{"handshake_log":{
            "server_certificates":{"certificate":{"parsed":leaf}},
            "client_key_exchange":{"private_key":"not-public"}
        }}});
        let output = aggregate(&[attempt], &ServiceDetectionConfig::default());
        assert!(output[0].service.is_none());
        let retained = &output[0].data.as_ref().unwrap()["evidence"][0];
        assert_eq!(retained["status"], "handshake-error");
        assert_eq!(
            retained["result"]["handshake_log"]["server_certificates"]["certificate"]["parsed"],
            leaf
        );
        assert_eq!(
            retained["result"]["handshake_completed_successfully"],
            false
        );
        assert!(!retained.to_string().contains("not-public"));
    }

    #[test]
    fn standard_strategy_keeps_single_port_mapped_probe() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Standard,
            ..Default::default()
        };
        let attempts = initial_attempts(&[port(22), port(9000), port(19000)], &config);
        assert_eq!(attempts.len(), 3);
        assert_eq!(attempts[0].probe, ProbeKind::Ssh);
        assert_eq!(attempts[1].probe, ProbeKind::ClickhouseNative);
        assert_eq!(attempts[2].probe, ProbeKind::Banner);
    }

    #[test]
    fn standard_strategy_uses_application_probes_for_implicit_tls_ports() {
        let attempts = initial_attempts(
            &[port(465), port(990), port(993), port(995), port(8883)],
            &ServiceDetectionConfig {
                strategy: ServiceDetectionStrategy::Standard,
                ..Default::default()
            },
        );
        assert_eq!(
            attempts
                .iter()
                .map(|attempt| attempt.probe)
                .collect::<Vec<_>>(),
            vec![
                ProbeKind::Smtps,
                ProbeKind::Ftps,
                ProbeKind::Imaps,
                ProbeKind::Pop3s,
                ProbeKind::Mqtts,
            ]
        );
    }

    #[test]
    #[ignore = "manual CPU benchmark; no network traffic"]
    fn benchmark_fallback_planning() {
        let config = ServiceDetectionConfig::default();
        for count in [512, 4096] {
            let ports: Vec<_> = (0..count)
                .map(|n| {
                    let mut p = port(9000);
                    p.ip = format!("192.0.{}.{}", n / 256, n % 256);
                    p
                })
                .collect();
            let initial = initial_attempts(&ports, &config);
            let evidence: Vec<_> = initial
                .iter()
                .map(|a| ProbeEvidence {
                    ip: a.ip.clone(),
                    port: a.port,
                    domain: a.domain.clone(),
                    module: a.probe.name().into(),
                    status: "protocol-error".into(),
                    banner: None,
                    detail: Value::Null,
                })
                .collect();
            let mut samples = Vec::new();
            for _ in 0..11 {
                let start = std::time::Instant::now();
                let result =
                    std::hint::black_box(fallback_attempts(&ports, &initial, &evidence, &config));
                assert_eq!(result.len(), count * FALLBACK_WAVE_SIZE);
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
            }
            samples.sort_by(f64::total_cmp);
            println!(
                "FALLBACK_BENCH endpoints={count} median_ms={:.3}",
                samples[5]
            );
        }
    }

    #[test]
    fn adaptive_strategy_schedules_initial_and_fallback_probes_without_probe_cap() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            max_probes_per_endpoint: 1,
            ..ServiceDetectionConfig::default()
        };
        let initial = initial_attempts(&[port(19000)], &config);
        assert_eq!(initial.len(), 4);
        let fallback = fallback_attempts(&[port(19000)], &initial, &[], &config);
        assert_eq!(fallback.len(), FALLBACK_WAVE_SIZE);
        assert!(fallback.iter().all(|attempt| !initial.contains(attempt)));
        assert_eq!(
            fallback.iter().map(|a| a.probe).collect::<Vec<_>>(),
            vec![
                ProbeKind::Redis,
                ProbeKind::Mysql,
                ProbeKind::Postgres,
                ProbeKind::Mongodb,
                ProbeKind::Smb,
                ProbeKind::Rdp,
                ProbeKind::Memcached,
            ]
        );
        let mut attempted = initial;
        attempted.extend(fallback);
        let second_wave = fallback_attempts(&[port(19000)], &attempted, &[], &config);
        assert_eq!(second_wave.len(), FALLBACK_WAVE_SIZE);
        assert!(second_wave.iter().all(|a| a.probe.is_native()));
        assert!(second_wave.iter().all(|a| !attempted.contains(a)));
    }

    #[test]
    fn automatic_detection_covers_every_module_on_its_standard_port_without_selection() {
        let config = ServiceDetectionConfig {
            max_probes_per_endpoint: 1,
            ..ServiceDetectionConfig::default()
        };
        assert!(config.required_services.is_empty());
        for probe in ProbeKind::ALL {
            let attempts = initial_attempts(&[port(probe.default_port())], &config);
            assert!(
                attempts.iter().any(|a| a.probe == probe),
                "missing {}",
                probe.name()
            );
        }
    }

    #[test]
    fn adaptive_detection_can_try_every_protocol_once_on_a_custom_port() {
        let config = ServiceDetectionConfig {
            max_probes_per_endpoint: 1,
            ..ServiceDetectionConfig::default()
        };
        let endpoints = [port(11433)];
        let mut attempted = initial_attempts(&endpoints, &config);
        let mut waves = 0usize;
        loop {
            let next = fallback_attempts(&endpoints, &attempted, &[], &config);
            if next.is_empty() {
                break;
            }
            waves += 1;
            assert!(!next.is_empty() && next.len() <= FALLBACK_WAVE_SIZE);
            let engine = next[0].probe.engine();
            assert!(next.iter().all(|item| item.probe.engine() == engine));
            assert!(next.iter().all(|item| !attempted.contains(item)));
            attempted.extend(next);
        }
        assert!(waves <= 8, "expected <= 8 fallback waves, got {waves}");
        assert_eq!(attempted.len(), ProbeKind::ALL.len());
        assert_eq!(
            attempted
                .into_iter()
                .map(|item| item.probe)
                .collect::<HashSet<_>>(),
            HashSet::from(ProbeKind::ALL)
        );
    }

    #[test]
    fn automatic_https_on_nonstandard_port_is_refined_to_doh_without_probe_cap() {
        let ports = [port(10443)];
        let config = ServiceDetectionConfig {
            max_probes_per_endpoint: 1,
            ..ServiceDetectionConfig::default()
        };
        let initial = initial_attempts(&ports, &config);
        let mut evidence = vec![evidence("https", 10443, "success", None)];
        let fallback = fallback_attempts(&ports, &initial, &evidence, &config);
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].probe, ProbeKind::Doh);
        evidence.push(super::tests::evidence("doh", 10443, "success", None));
        assert_eq!(
            aggregate(&evidence, &config)[0].service.as_deref(),
            Some("doh")
        );
        let mut completed = initial;
        completed.extend(fallback);
        assert!(fallback_attempts(&ports, &completed, &evidence, &config).is_empty());
    }

    #[test]
    fn banner_signature_identifies_ssh_on_nonstandard_port() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let results = aggregate(
            &[evidence(
                "banner",
                2222,
                "success",
                Some("SSH-2.0-OpenSSH_9.6"),
            )],
            &config,
        );
        assert_eq!(results[0].service.as_deref(), Some("ssh"));
        assert_eq!(results[0].data.as_ref().unwrap()["confidence"], 99);
    }

    #[test]
    fn automatic_banner_identifies_vnc_without_accepting_partial_or_unknown_greetings() {
        let config = ServiceDetectionConfig::default();
        for (banner, expected) in [
            ("RFB 003.008\n", Some("vnc")),
            ("RFB 003.008", None),
            ("RFB 999.999\n", None),
        ] {
            let result = aggregate(
                &[evidence("banner", 15900, "success", Some(banner))],
                &config,
            );
            assert_eq!(result[0].service.as_deref(), expected);
        }
    }

    #[test]
    fn application_protocol_wins_over_tls_wrapper() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let results = aggregate(
            &[
                evidence("tls", 10443, "success", None),
                evidence("https", 10443, "success", Some("HTTP/1.1 200 OK")),
            ],
            &config,
        );
        assert_eq!(results[0].service.as_deref(), Some("https"));
        let retained = results[0].data.as_ref().unwrap()["evidence"]
            .as_array()
            .unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0]["role"], "application_handshake");
        assert_eq!(retained[1]["role"], "transport_security");
    }

    #[test]
    fn successful_https_wins_over_http_on_the_same_endpoint() {
        let config = ServiceDetectionConfig::default();
        for port in [80, 443, 10443] {
            for reverse in [false, true] {
                let mut probes = vec![
                    evidence("http", port, "success", Some("HTTP/1.1 302 Found")),
                    evidence("https", port, "success", Some("HTTP/1.1 200 OK")),
                    evidence("tls", port, "success", None),
                ];
                if reverse {
                    probes.reverse();
                }
                let result = &aggregate(&probes, &config)[0];
                assert_eq!(result.service.as_deref(), Some("https"));
                assert_eq!(result.data.as_ref().unwrap()["confidence"], 100);
                assert_eq!(result.data.as_ref().unwrap()["selected_probe"], "https");
                assert_eq!(result.data.as_ref().unwrap()["attempt_count"], 3);
                let retained = result.data.as_ref().unwrap()["evidence"]
                    .as_array()
                    .unwrap();
                assert_eq!(retained.len(), 3);
                assert_eq!(retained[0]["module"], "https");
                assert_eq!(retained[1]["module"], "tls");
                assert_eq!(retained[2]["module"], "http");
            }
        }
    }

    #[test]
    fn http_and_tls_success_alone_does_not_claim_https() {
        let config = ServiceDetectionConfig::default();
        for (probes, expected) in [
            (
                vec![
                    evidence("http", 443, "success", None),
                    evidence("tls", 443, "success", None),
                    evidence("https", 443, "protocol-error", None),
                ],
                Some("http"),
            ),
            (vec![evidence("https", 443, "success", None)], Some("https")),
            (vec![evidence("tls", 443, "success", None)], Some("tls")),
        ] {
            assert_eq!(aggregate(&probes, &config)[0].service.as_deref(), expected);
        }
    }

    #[test]
    fn https_preference_respects_the_confidence_threshold() {
        let config = ServiceDetectionConfig {
            confidence_threshold: 100,
            ..ServiceDetectionConfig::default()
        };
        let probes = [
            evidence("http", 443, "success", None),
            evidence("https", 443, "success", None),
        ];
        assert_eq!(
            aggregate(&probes, &config)[0].service.as_deref(),
            Some("https")
        );
        assert!(
            aggregate(&[evidence("tls", 443, "success", None)], &config)[0]
                .service
                .is_none()
        );
    }

    #[test]
    fn https_preference_preserves_unrelated_conflicts_and_doh_priority() {
        let config = ServiceDetectionConfig::default();
        let mut probes = vec![
            evidence("http", 443, "success", None),
            evidence("https", 443, "success", None),
            evidence("modbus", 443, "success", None),
        ];
        assert!(aggregate(&probes, &config)[0].service.is_none());
        probes.pop();
        probes.push(evidence("doh", 443, "success", None));
        assert_eq!(
            aggregate(&probes, &config)[0].service.as_deref(),
            Some("doh")
        );
        probes.push(evidence("mysql", 443, "success", None));
        assert!(aggregate(&probes, &config)[0].service.is_none());
    }

    #[test]
    fn http_https_selection_is_shared_by_fallback_and_aggregation() {
        let config = ServiceDetectionConfig::default();
        for port_number in [443, 10443] {
            let ports = [port(port_number)];
            let mut completed = initial_attempts(&ports, &config);
            let mut probes = vec![
                evidence("http", port_number, "success", None),
                evidence("https", port_number, "success", None),
            ];
            let fallback = fallback_attempts(&ports, &completed, &probes, &config);
            if port_number == 10443 {
                assert_eq!(fallback.len(), 1);
                assert_eq!(fallback[0].probe, ProbeKind::Doh);
                completed.extend(fallback);
                probes.push(evidence("doh", port_number, "protocol-error", None));
            } else {
                assert!(fallback.is_empty());
            }
            assert_eq!(
                aggregate(&probes, &config)[0].service.as_deref(),
                Some("https")
            );
            assert!(fallback_attempts(&ports, &completed, &probes, &config).is_empty());
        }
    }

    #[test]
    fn product_evidence_budget_does_not_replace_the_selected_protocol() {
        let config = ServiceDetectionConfig {
            max_result_bytes: 128,
            ..Default::default()
        };
        let mut supplementary = evidence("http", 443, "success", Some("HTTP/1.1 302 Found"));
        supplementary.detail["result"]["response"]["body"] = json!("x".repeat(1024));
        let output = aggregate(
            &[
                evidence("https", 443, "success", Some("HTTP/1.1 200 OK")),
                supplementary,
            ],
            &config,
        );
        assert_eq!(output[0].service.as_deref(), Some("https"));
        let data = output[0].data.as_ref().unwrap();
        assert_eq!(data["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(data["selected_probe"], "https");
        assert_eq!(data["product_evidence_truncated"], true);
    }

    #[test]
    fn implicit_tls_application_keeps_one_self_contained_handshake() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let mut smtps = evidence("smtps", 465, "success", Some("220 mail.example"));
        smtps.detail["result"]["tls"] = json!({"handshake_log": {}});
        let results = aggregate(&[smtps, evidence("tls", 465, "success", None)], &config);
        assert_eq!(results[0].service.as_deref(), Some("smtps"));
        let retained = results[0].data.as_ref().unwrap()["evidence"]
            .as_array()
            .unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0]["module"], "smtps");
        assert!(retained[0]["result"]["tls"].is_object());
    }

    #[test]
    fn smtp_starttls_keeps_the_negotiated_tls_handshake() {
        let config = ServiceDetectionConfig::default();
        let mut smtp = evidence("smtp", 587, "success", Some("220 mail.example ESMTP"));
        smtp.detail["result"]["starttls"] = json!("220 Ready to start TLS");
        smtp.detail["result"]["tls"] = json!({
            "handshake_log": {
                "server_certificates": {
                    "certificate": {"parsed": {"subject_dn": "CN=mail.example"}}
                }
            }
        });

        let results = aggregate(&[smtp], &config);
        assert_eq!(results[0].service.as_deref(), Some("smtp"));
        let retained = results[0].data.as_ref().unwrap()["evidence"]
            .as_array()
            .unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0]["module"], "smtp");
        assert_eq!(
            retained[0]["result"]["tls"]["handshake_log"]["server_certificates"]["certificate"]["parsed"]
                ["subject_dn"],
            "CN=mail.example"
        );
    }

    #[test]
    fn failed_probes_are_aggregated_without_claiming_a_service() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let results = aggregate(
            &[
                evidence("http", 9000, "protocol-error", None),
                evidence("tls", 9000, "connection-timeout", None),
            ],
            &config,
        );
        assert!(results[0].service.is_none());
        assert_eq!(results[0].data.as_ref().unwrap()["attempt_count"], 2);
        assert!(
            results[0].data.as_ref().unwrap()["evidence"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn equal_strength_conflicting_handshakes_remain_unidentified() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let results = aggregate(
            &[
                evidence("http", 9000, "success", Some("HTTP/1.1 200 OK")),
                evidence("mysql", 9000, "success", None),
            ],
            &config,
        );
        assert!(results[0].service.is_none());
        assert_eq!(results[0].data.as_ref().unwrap()["confidence"], 0);
        assert!(
            results[0].data.as_ref().unwrap()["evidence"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn duplicate_evidence_for_one_service_keeps_the_strongest_candidate() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let results = aggregate(
            &[
                evidence("banner", 2222, "success", Some("SSH-2.0-OpenSSH_9.6")),
                evidence("ssh", 2222, "success", Some("SSH-2.0-OpenSSH_9.6")),
            ],
            &config,
        );
        assert_eq!(results[0].service.as_deref(), Some("ssh"));
        assert_eq!(results[0].data.as_ref().unwrap()["confidence"], 100);
        assert_eq!(
            results[0].data.as_ref().unwrap()["evidence"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            results[0].data.as_ref().unwrap()["evidence"][0]["module"],
            "ssh"
        );
    }

    #[test]
    fn confident_first_round_result_skips_fallback() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            max_probes_per_endpoint: 8,
            ..ServiceDetectionConfig::default()
        };
        let ports = [port(2222)];
        let initial = initial_attempts(&ports, &config);
        let evidence = [evidence(
            "banner",
            2222,
            "success",
            Some("SSH-2.0-OpenSSH_9.6"),
        )];
        assert!(fallback_attempts(&ports, &initial, &evidence, &config).is_empty());
    }

    #[test]
    fn endpoints_that_never_reached_tcp_skip_the_fallback_round() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            max_probes_per_endpoint: 8,
            ..ServiceDetectionConfig::default()
        };
        let ports = [port(9000), port(9001)];
        let initial = initial_attempts(&ports, &config);
        // 9000: every probe fails before TCP is established. 9001: the banner
        // probe reaches an application that speaks an unknown protocol.
        let evidence: Vec<_> = initial
            .iter()
            .map(|attempt| {
                let status = if attempt.port == 9000 {
                    "connection-timeout"
                } else if attempt.probe == ProbeKind::Banner {
                    "protocol-error"
                } else {
                    "connection-refused"
                };
                evidence(attempt.probe.name(), attempt.port, status, None)
            })
            .collect();
        let fallback = fallback_attempts(&ports, &initial, &evidence, &config);
        assert!(!fallback.is_empty());
        assert!(fallback.iter().all(|attempt| attempt.port == 9001));
    }

    #[test]
    fn fallback_survives_only_when_a_probe_reached_the_transport() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            max_probes_per_endpoint: 8,
            ..ServiceDetectionConfig::default()
        };
        let ports = [port(9000)];
        let initial = initial_attempts(&ports, &config);
        for status in [
            "connection-closed",
            "io-timeout",
            "protocol-error",
            "handshake-error",
            "unknown-error",
            // Ambiguous: may be a post-connect reset, so keep the fallback.
            "connection-error",
        ] {
            let evidence: Vec<_> = initial
                .iter()
                .map(|attempt| evidence(attempt.probe.name(), attempt.port, status, None))
                .collect();
            assert!(
                !fallback_attempts(&ports, &initial, &evidence, &config).is_empty(),
                "{status} may have reached the transport and keeps its fallback"
            );
        }
        for status in [
            "connection-refused",
            "connection-timeout",
            "blocklisted-target",
            "invalid-inputs",
        ] {
            let evidence: Vec<_> = initial
                .iter()
                .map(|attempt| evidence(attempt.probe.name(), attempt.port, status, None))
                .collect();
            assert!(
                fallback_attempts(&ports, &initial, &evidence, &config).is_empty(),
                "{status} never established TCP and skips the fallback"
            );
        }
    }

    #[test]
    fn tls_on_nonstandard_port_prioritizes_secure_application_fallbacks() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            max_probes_per_endpoint: 7,
            ..ServiceDetectionConfig::default()
        };
        let ports = [port(10465)];
        let mut attempted = initial_attempts(&ports, &config);
        let evidence = [evidence("tls", 10465, "success", None)];
        let mut fallback_probes = Vec::new();
        let mut waves = 0usize;
        loop {
            let next = fallback_attempts(&ports, &attempted, &evidence, &config);
            if next.is_empty() {
                break;
            }
            waves += 1;
            fallback_probes.extend(next.iter().map(|a| a.probe));
            attempted.extend(next);
        }
        assert_eq!(waves, 2, "TLS fallback should complete in 2 engine waves");
        assert_eq!(fallback_probes[0], ProbeKind::Mqtts);
        assert!(fallback_probes.contains(&ProbeKind::Smtps));
        assert!(fallback_probes.contains(&ProbeKind::Ldaps));
        assert!(fallback_probes.contains(&ProbeKind::Amqps));
        assert!(
            fallback_probes
                .iter()
                .all(|p| p.is_implicit_tls() || *p == ProbeKind::ElasticsearchTransport),
            "TLS endpoint must not waste probes on plaintext protocols: {fallback_probes:?}"
        );
    }

    #[test]
    fn confirmed_non_tls_and_silent_banner_prune_impossible_probes() {
        let config = ServiceDetectionConfig::default();
        let ports = [port(19000)];
        let mut attempted = initial_attempts(&ports, &config);
        let initial_ev = vec![
            evidence("banner", 19000, "io-timeout", None),
            evidence("tls", 19000, "protocol-error", None),
            evidence("http", 19000, "io-timeout", None),
            evidence("https", 19000, "protocol-error", None),
        ];
        let mut all_fallback = Vec::new();
        let mut waves = 0usize;
        loop {
            let next = fallback_attempts(&ports, &attempted, &initial_ev, &config);
            if next.is_empty() {
                break;
            }
            waves += 1;
            all_fallback.extend(next.iter().map(|a| a.probe));
            attempted.extend(next);
        }
        assert!(
            waves <= 6,
            "plaintext fallback should finish in <= 6 waves, got {waves}"
        );
        assert!(all_fallback.iter().all(|p| !p.is_implicit_tls()));
        assert!(!all_fallback.contains(&ProbeKind::Vnc));
        assert!(!all_fallback.contains(&ProbeKind::Nats));
        assert!(!all_fallback.contains(&ProbeKind::Rsync));
        assert!(all_fallback.contains(&ProbeKind::Kafka));
        assert!(all_fallback.contains(&ProbeKind::Cassandra));
        assert!(all_fallback.contains(&ProbeKind::ClickhouseNative));
        assert!(all_fallback.contains(&ProbeKind::Zookeeper));
        assert!(all_fallback.contains(&ProbeKind::OracleTns));
        assert!(all_fallback.contains(&ProbeKind::Kerberos));
        assert!(all_fallback.contains(&ProbeKind::Pptp));
        assert!(all_fallback.contains(&ProbeKind::Iec104));
        assert!(all_fallback.contains(&ProbeKind::Redis));
        assert!(all_fallback.contains(&ProbeKind::Modbus));
    }

    #[test]
    fn repeated_connect_failures_stop_further_fallback() {
        let config = ServiceDetectionConfig::default();
        let ports = [port(19001)];
        let initial = initial_attempts(&ports, &config);
        let ev = vec![
            evidence("banner", 19001, "io-timeout", None),
            evidence("redis", 19001, "connection-refused", None),
            evidence("mysql", 19001, "connection-refused", None),
            evidence("postgres", 19001, "connection-timeout", None),
            evidence("mongodb", 19001, "connection-refused", None),
        ];
        assert!(fallback_attempts(&ports, &initial, &ev, &config).is_empty());
    }

    #[test]
    fn tls_on_known_generic_tls_port_keeps_application_fallback() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Adaptive,
            ..ServiceDetectionConfig::default()
        };
        let ports = [port(636)];
        let initial = initial_attempts(&ports, &config);
        let evidence = [evidence("tls", 636, "success", None)];
        let next = fallback_attempts(&ports, &initial, &evidence, &config);
        assert!(!next.is_empty());
        assert_eq!(next[0].probe, ProbeKind::Mqtts);
    }

    #[test]
    fn exhaustive_strategy_schedules_every_probe_once() {
        let config = ServiceDetectionConfig {
            strategy: ServiceDetectionStrategy::Exhaustive,
            max_probes_per_endpoint: 1,
            ..ServiceDetectionConfig::default()
        };
        let attempts = initial_attempts(&[port(9000), port(9000)], &config);
        let expected = ProbeKind::ALL.len();
        assert_eq!(attempts.len(), expected);
        assert_eq!(
            attempts
                .iter()
                .map(|attempt| attempt.probe)
                .collect::<HashSet<_>>()
                .len(),
            expected
        );
    }
}
