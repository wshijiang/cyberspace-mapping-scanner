use super::detection::ProbeKind;
use super::engines::udp::{INVENTORY_SERVICES, uses_tls};
use crate::error::ScannerError;
use crate::types::{DnsConfig, NucleiConfig, ServiceDetectionConfig};

pub(crate) const SCAN_PLAN_VERSION: u16 = 1;
const TRANSPORT_PLAN_VERSION: u16 = 3;
pub(crate) const UDP_RANGE_PLAN_VERSION: u16 = 4;
pub(crate) const DOMAIN_PROBE_PLAN_VERSION: u16 = 5;
const MAX_DOMAIN_PROBE_TARGETS: usize = 500;
const MAX_DOMAIN_PROBE_PORTS: usize = 32;
const LEGACY_TCP_SERVICES: [&str; 10] = [
    "dns", "vnc", "dot", "doh", "modbus", "enip", "s7", "opcua", "mqtt", "mqtts",
];

pub(crate) fn explicit_inventory_ports(
    expression: &str,
) -> Result<std::collections::BTreeSet<u16>, ScannerError> {
    let ports = inventory_ports(expression)?;
    if ports.len() > 32 {
        return Err(ScannerError::Scan(
            "inventory requires 1 to 32 explicit ports".into(),
        ));
    }
    Ok(ports)
}

pub(crate) fn inventory_ports(
    expression: &str,
) -> Result<std::collections::BTreeSet<u16>, ScannerError> {
    let invalid = || ScannerError::Scan("inventory requires valid explicit ports".into());
    let mut ranges = Vec::new();
    for part in expression.split(',') {
        let part = part.trim();
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let first: u16 = first.trim().parse().map_err(|_| invalid())?;
        let last: u16 = last.trim().parse().map_err(|_| invalid())?;
        if first == 0 || last < first {
            return Err(invalid());
        }
        ranges.push((first, last));
    }
    ranges.sort_unstable();
    let mut ports = std::collections::BTreeSet::new();
    let mut end = 0u32;
    for (first, last) in ranges {
        ports.extend((u32::from(first).max(end + 1)..=u32::from(last)).map(|port| port as u16));
        end = end.max(u32::from(last));
    }
    Ok(ports)
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub(crate) struct ScanPlan {
    #[serde(default)]
    pub(crate) service_probe_options: crate::types::ServiceProbeOptions,
    #[serde(default)]
    pub(crate) required_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) tcp_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) udp_inventory: Option<UdpInventory>,
    /// Task-level web content enrichment override (currently the on/off switch).
    /// Absent on older servers and older plans: the runtime configuration decides.
    #[serde(default)]
    pub(crate) web_content: Option<WebContentOverride>,
    /// Optional EDNS Client Subnets (<= 8 CIDRs) for multi-view DNS CDN probing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) dns_client_subnets: Vec<String>,
    /// Explicit `(domain, ip, ports, schemes)` bindings for `domain_probe` plans.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) domain_probe_targets: Vec<DomainProbeTarget>,
    pub(crate) version: u16,
    pub(crate) profile: String,
    pub(crate) stages: Vec<ScanStageSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct DomainProbeTarget {
    pub(crate) domain: String,
    pub(crate) ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) fallback_ips: Vec<String>,
    pub(crate) ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) schemes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cname_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub(crate) struct UdpInventory {
    pub(crate) ports: String,
    #[serde(default = "skip_open_tcp")]
    pub(crate) skip_open_tcp: bool,
}

fn skip_open_tcp() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct WebContentOverride {
    #[serde(default)]
    pub(crate) enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub(crate) struct ScanStageSpec {
    #[serde(rename = "type")]
    pub(crate) kind: ScanStageKind,
    pub(crate) required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ScanStageKind {
    PortDiscovery,
    ServiceDetection,
    DnsLookup,
    VulnerabilityDetection,
    DomainProbe,
}

impl ScanStageKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::PortDiscovery => "port_discovery",
            Self::ServiceDetection => "service_detection",
            Self::DnsLookup => "dns_lookup",
            Self::VulnerabilityDetection => "vulnerability_detection",
            Self::DomainProbe => "domain_probe",
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct ScanCapabilities {
    pub(crate) plan_versions: Vec<u16>,
    pub(crate) profiles: Vec<&'static str>,
    pub(crate) stages: Vec<&'static str>,
    pub(crate) explicit_dns_resolvers: bool,
    pub(crate) http_sni_host: bool,
    pub(crate) supports_sharding: bool,
    pub(crate) supports_masscan_resume: bool,
    pub(crate) max_service_probes: usize,
    pub(crate) max_supported_service_probes: usize,
    pub(crate) service_protocols: Vec<&'static str>,
    pub(crate) c2_active_probes: Vec<&'static str>,
}

impl ScanCapabilities {
    pub(crate) fn from_config(
        service: &ServiceDetectionConfig,
        dns: &DnsConfig,
        nuclei: &NucleiConfig,
    ) -> Self {
        let mut profiles = vec!["legacy", "port_only"];
        let mut stages = vec!["port_discovery"];
        if service.enabled {
            profiles.extend(["service_inventory", "udp_inventory", "domain_probe"]);
            stages.extend(["service_detection", "domain_probe"]);
        }
        if dns.enabled {
            profiles.extend(["dns_records", "dns_cdn_probe", "dns_ports", "dns_full"]);
            stages.push("dns_lookup");
        }
        if nuclei.enabled {
            profiles.push("vulnerability_scan");
            if service.enabled {
                profiles.push("full_scan");
            }
            stages.push("vulnerability_detection");
        }
        Self {
            plan_versions: vec![
                SCAN_PLAN_VERSION,
                2,
                TRANSPORT_PLAN_VERSION,
                UDP_RANGE_PLAN_VERSION,
                DOMAIN_PROBE_PLAN_VERSION,
            ],
            profiles,
            stages,
            explicit_dns_resolvers: dns.enabled,
            http_sni_host: service.enabled,
            supports_sharding: true,
            supports_masscan_resume: true,
            max_supported_service_probes: super::MAX_SERVICE_PROBES,
            max_service_probes: if service.enabled {
                service.max_probes_per_endpoint
            } else {
                0
            },
            service_protocols: if service.enabled {
                LEGACY_TCP_SERVICES
                    .into_iter()
                    .chain(INVENTORY_SERVICES)
                    .chain(ProbeKind::INVENTORY_ONLY.map(ProbeKind::name))
                    .collect()
            } else {
                vec![]
            },
            c2_active_probes: if service.enabled {
                crate::types::SUPPORTED_C2_PROBES.to_vec()
            } else {
                vec![]
            },
        }
    }
}

impl ScanPlan {
    pub(crate) fn has_inventory_only_tcp_services(&self) -> bool {
        let protocols = ProbeKind::INVENTORY_ONLY.map(ProbeKind::name);
        self.required_services
            .iter()
            .any(|service| protocols.contains(&service.as_str()))
    }

    pub(crate) fn legacy(service: &ServiceDetectionConfig) -> Self {
        let mut stages = vec![ScanStageSpec {
            kind: ScanStageKind::PortDiscovery,
            required: true,
        }];
        if service.enabled {
            stages.push(ScanStageSpec {
                kind: ScanStageKind::ServiceDetection,
                required: service.required,
            });
        }
        Self {
            service_probe_options: Default::default(),
            required_services: Vec::new(),
            tcp_services: Vec::new(),
            udp_inventory: None,
            web_content: None,
            dns_client_subnets: Vec::new(),
            domain_probe_targets: Vec::new(),
            version: SCAN_PLAN_VERSION,
            profile: "legacy".into(),
            stages,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ScannerError> {
        self.service_probe_options
            .validate()
            .map_err(ScannerError::Scan)?;
        if self.profile == "domain_probe" {
            if self.version != DOMAIN_PROBE_PLAN_VERSION
                || self.stages.as_slice()
                    != [ScanStageSpec {
                        kind: ScanStageKind::DomainProbe,
                        required: true,
                    }]
                || self.domain_probe_targets.is_empty()
                || self.domain_probe_targets.len() > MAX_DOMAIN_PROBE_TARGETS
            {
                return Err(ScannerError::Scan("invalid domain_probe scan plan".into()));
            }
            for target in &self.domain_probe_targets {
                if !crate::types::is_valid_domain_probe_name(&target.domain)
                    || target.ip.parse::<std::net::IpAddr>().is_err()
                    || target.fallback_ips.len() > 8
                    || target
                        .fallback_ips
                        .iter()
                        .any(|ip| ip.parse::<std::net::IpAddr>().is_err())
                    || target.ports.is_empty()
                    || target.ports.len() > MAX_DOMAIN_PROBE_PORTS
                    || target.ports.contains(&0)
                    || target
                        .sni
                        .as_deref()
                        .is_some_and(|sni| !crate::types::is_valid_domain_probe_name(sni))
                {
                    return Err(ScannerError::Scan(
                        "domain_probe plan contains an invalid target".into(),
                    ));
                }
            }
            return Ok(());
        }
        if !self.domain_probe_targets.is_empty()
            || self
                .stages
                .iter()
                .any(|s| s.kind == ScanStageKind::DomainProbe)
        {
            return Err(ScannerError::Scan(
                "domain_probe targets require the domain_probe profile".into(),
            ));
        }
        if self.version == TRANSPORT_PLAN_VERSION
            || (self.version == UDP_RANGE_PLAN_VERSION
                && matches!(self.profile.as_str(), "service_inventory" | "full_scan"))
        {
            let valid_stages = match self.profile.as_str() {
                "service_inventory" => matches!(
                    self.stages.as_slice(),
                    [
                        ScanStageSpec {
                            kind: ScanStageKind::PortDiscovery,
                            required: true
                        },
                        ScanStageSpec {
                            kind: ScanStageKind::ServiceDetection,
                            required: true
                        },
                    ]
                ),
                "full_scan" => matches!(
                    self.stages.as_slice(),
                    [
                        ScanStageSpec {
                            kind: ScanStageKind::PortDiscovery,
                            required: true
                        },
                        ScanStageSpec {
                            kind: ScanStageKind::ServiceDetection,
                            required: true
                        },
                        ScanStageSpec {
                            kind: ScanStageKind::VulnerabilityDetection,
                            required: true
                        },
                    ]
                ),
                _ => false,
            };
            if !matches!(self.profile.as_str(), "service_inventory" | "full_scan")
                || !valid_stages
                || (self.version == UDP_RANGE_PLAN_VERSION && self.udp_inventory.is_none())
                || (self.udp_inventory.is_none() && self.tcp_services.is_empty())
                || self
                    .tcp_services
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != self.tcp_services.len()
                || self
                    .tcp_services
                    .iter()
                    .any(|name| !ProbeKind::ALL.iter().any(|probe| probe.name() == name))
                || self
                    .required_services
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != self.required_services.len()
                || self
                    .required_services
                    .iter()
                    .any(|name| !INVENTORY_SERVICES.contains(&name.as_str()))
                || (self.udp_inventory.is_some() == self.required_services.is_empty())
            {
                return Err(ScannerError::Scan(
                    "invalid transport inventory plan".into(),
                ));
            }
            if let Some(udp) = &self.udp_inventory {
                if self.version == UDP_RANGE_PLAN_VERSION {
                    inventory_ports(&udp.ports)?;
                } else {
                    explicit_inventory_ports(&udp.ports)?;
                }
            }
            return Ok(());
        }
        if self.udp_inventory.is_some() || !self.tcp_services.is_empty() {
            return Err(ScannerError::Scan(
                "transport inventory requires plan version 3".into(),
            ));
        }
        if self.profile == "udp_inventory" {
            let udp_tls = self
                .required_services
                .iter()
                .any(|service| uses_tls(service));
            let mut options = self.service_probe_options.clone();
            if udp_tls {
                options.server_name = None;
                options.tls_ca_pem = None;
            }
            if !matches!(self.version, 2 | UDP_RANGE_PLAN_VERSION)
                || self.stages.len() != 1
                || self.stages[0].kind != ScanStageKind::ServiceDetection
                || !self.stages[0].required
                || self.required_services.is_empty()
                || self.required_services.len() > INVENTORY_SERVICES.len()
                || self
                    .required_services
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != self.required_services.len()
                || self
                    .required_services
                    .iter()
                    .any(|service| !INVENTORY_SERVICES.contains(&service.as_str()))
                || options != crate::types::ServiceProbeOptions::default()
            {
                return Err(ScannerError::Scan("invalid UDP inventory plan".into()));
            }
            return Ok(());
        }
        let inventory_only = ProbeKind::INVENTORY_ONLY.map(ProbeKind::name);
        if self
            .required_services
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != self.required_services.len()
            || self.required_services.iter().any(|service| {
                let service = service.as_str();
                !(LEGACY_TCP_SERVICES.contains(&service)
                    || (matches!(self.profile.as_str(), "service_inventory" | "full_scan")
                        && inventory_only.contains(&service)))
            })
            || (!self.required_services.is_empty()
                && !self
                    .stages
                    .iter()
                    .any(|s| s.kind == ScanStageKind::ServiceDetection))
        {
            return Err(ScannerError::Scan(
                "unsupported required service protocols".into(),
            ));
        }
        if self.version != SCAN_PLAN_VERSION {
            return Err(ScannerError::Scan(format!(
                "unsupported scan plan version {}; expected {}",
                self.version, SCAN_PLAN_VERSION
            )));
        }
        if !matches!(
            self.profile.as_str(),
            "legacy"
                | "port_only"
                | "service_inventory"
                | "vulnerability_scan"
                | "full_scan"
                | "dns_records"
                | "dns_cdn_probe"
                | "dns_ports"
                | "dns_full"
        ) {
            return Err(ScannerError::Scan(format!(
                "unsupported scan profile '{}'",
                self.profile
            )));
        }
        let port_discovery_count = self
            .stages
            .iter()
            .filter(|stage| stage.kind == ScanStageKind::PortDiscovery)
            .count();
        let service_detection_count = self
            .stages
            .iter()
            .filter(|stage| stage.kind == ScanStageKind::ServiceDetection)
            .count();
        let dns_lookup_count = self
            .stages
            .iter()
            .filter(|stage| stage.kind == ScanStageKind::DnsLookup)
            .count();
        let vulnerability_count = self
            .stages
            .iter()
            .filter(|stage| stage.kind == ScanStageKind::VulnerabilityDetection)
            .count();
        if self.stages.is_empty()
            || (matches!(
                self.profile.as_str(),
                "dns_records" | "dns_cdn_probe" | "dns_ports" | "dns_full"
            ) && (dns_lookup_count != 1
                || port_discovery_count
                    != usize::from(!matches!(
                        self.profile.as_str(),
                        "dns_records" | "dns_cdn_probe"
                    ))
                || service_detection_count != 0
                || vulnerability_count != 0))
            || (!matches!(
                self.profile.as_str(),
                "dns_records" | "dns_cdn_probe" | "dns_ports" | "dns_full"
            ) && (self.stages[0].kind != ScanStageKind::PortDiscovery
                || port_discovery_count != 1
                || service_detection_count > 1
                || dns_lookup_count != 0
                || vulnerability_count > 1))
        {
            return Err(ScannerError::Scan(
                "scan plan has unsupported stage ordering or duplication".into(),
            ));
        }
        match self.profile.as_str() {
            "port_only" if self.stages.len() != 1 => {
                return Err(ScannerError::Scan(
                    "port_only profile may contain only port_discovery".into(),
                ));
            }
            "service_inventory"
                if self.stages.len() != 2
                    || self.stages[1].kind != ScanStageKind::ServiceDetection
                    || !self.stages[1].required =>
            {
                return Err(ScannerError::Scan(
                    "service_inventory profile requires port_discovery followed by required service_detection".into(),
                ));
            }
            "vulnerability_scan"
                if self.stages.len() != 3
                    || self.stages[0].kind != ScanStageKind::PortDiscovery
                    || self.stages[1].kind != ScanStageKind::ServiceDetection
                    || self.stages[1].required
                    || self.stages[2].kind != ScanStageKind::VulnerabilityDetection
                    || !self.stages[2].required =>
            {
                return Err(ScannerError::Scan(
                    "vulnerability_scan requires port discovery, optional service detection, and required vulnerability detection".into(),
                ));
            }
            "full_scan"
                if self.stages.len() != 3
                    || self.stages[0].kind != ScanStageKind::PortDiscovery
                    || self.stages[1].kind != ScanStageKind::ServiceDetection
                    || !self.stages[1].required
                    || self.stages[2].kind != ScanStageKind::VulnerabilityDetection
                    || !self.stages[2].required =>
            {
                return Err(ScannerError::Scan(
                    "full_scan requires port discovery, required service detection, and required vulnerability detection".into(),
                ));
            }
            "dns_records" | "dns_cdn_probe"
                if self.stages.len() != 1 || self.stages[0].kind != ScanStageKind::DnsLookup =>
            {
                return Err(ScannerError::Scan(format!(
                    "{} profile requires only dns_lookup",
                    self.profile
                )));
            }
            "dns_cdn_probe" if self.dns_client_subnets.len() > 8 => {
                return Err(ScannerError::Scan(
                    "dns_cdn_probe allows at most 8 dns_client_subnets".into(),
                ));
            }
            "dns_ports" | "dns_full"
                if self.stages.len() != 2
                    || self.stages[0].kind != ScanStageKind::DnsLookup
                    || self.stages[1].kind != ScanStageKind::PortDiscovery =>
            {
                return Err(ScannerError::Scan(
                    "DNS port profiles require dns_lookup followed by port_discovery".into(),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_supported_linear_plan() {
        let plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 1,
            "profile": "port_only",
            "stages": [{"type": "port_discovery", "required": true}]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
    }

    #[test]
    fn validates_dns_only_plan() {
        let plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 1,
            "profile": "dns_records",
            "stages": [{"type": "dns_lookup", "required": true}]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
    }

    #[test]
    fn validates_dns_then_port_plans() {
        for profile in ["dns_ports", "dns_full"] {
            let plan: ScanPlan = serde_json::from_value(serde_json::json!({
                "version": 1,
                "profile": profile,
                "stages": [
                    {"type": "dns_lookup", "required": true},
                    {"type": "port_discovery", "required": true}
                ]
            }))
            .unwrap();
            assert!(plan.validate().is_ok());
        }
    }

    #[test]
    fn mixed_inventory_requires_version_three_and_defaults_to_skipping_open_tcp() {
        let mut plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 3,
            "profile": "service_inventory",
            "tcp_services": ["ssh"],
            "required_services": ["dns_udp"],
            "udp_inventory": {"ports": "53"},
            "stages": [
                {"type": "port_discovery", "required": true},
                {"type": "service_detection", "required": true}
            ]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
        assert!(plan.udp_inventory.as_ref().unwrap().skip_open_tcp);
        plan.version = 1;
        assert!(plan.validate().is_err());
        plan.version = 3;
        plan.required_services.clear();
        assert!(plan.validate().is_err());
    }

    #[test]
    fn validates_opted_in_udp_inventory_protocols() {
        let mut plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 2,
            "profile": "udp_inventory",
            "required_services": INVENTORY_SERVICES,
            "service_probe_options": {"server_name":"probe.test"},
            "stages": [{"type": "service_detection", "required": true}]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
        plan.required_services.retain(|service| !uses_tls(service));
        assert!(plan.validate().is_err());
    }

    #[test]
    fn extended_tcp_probes_only_accept_service_inventory_plans() {
        let mut plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 1,
            "profile": "service_inventory",
            "required_services": ["ldap", "ldaps", "amqp", "amqps", "mssql", "rpcbind"],
            "stages": [
                {"type": "port_discovery", "required": true},
                {"type": "service_detection", "required": true}
            ]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
        plan.profile = "vulnerability_scan".into();
        assert!(plan.validate().is_err());
        assert!(explicit_inventory_ports("389,636,5671-5672").is_ok());
        assert!(explicit_inventory_ports("1-11000").is_err());
    }

    #[test]
    fn rejects_out_of_order_or_future_plans() {
        let mut plan = ScanPlan {
            tcp_services: Vec::new(),
            udp_inventory: None,
            service_probe_options: Default::default(),
            required_services: Vec::new(),
            web_content: None,
            dns_client_subnets: Vec::new(),
            domain_probe_targets: Vec::new(),
            version: 2,
            profile: "port_only".into(),
            stages: vec![],
        };
        assert!(plan.validate().is_err());
        plan.version = 1;
        assert!(plan.validate().is_err());

        plan.profile = "port_only".into();
        plan.stages = vec![
            ScanStageSpec {
                kind: ScanStageKind::PortDiscovery,
                required: true,
            },
            ScanStageSpec {
                kind: ScanStageKind::ServiceDetection,
                required: false,
            },
        ];
        assert!(plan.validate().is_err());
    }

    #[test]
    fn capabilities_follow_local_engine_configuration() {
        let default_capabilities = ScanCapabilities::from_config(
            &ServiceDetectionConfig::default(),
            &DnsConfig::default(),
            &NucleiConfig::default(),
        );
        assert!(default_capabilities.profiles.contains(&"port_only"));
        assert!(default_capabilities.profiles.contains(&"dns_records"));
        assert!(!default_capabilities.profiles.contains(&"service_inventory"));
        assert!(default_capabilities.explicit_dns_resolvers);

        let service = ServiceDetectionConfig {
            enabled: true,
            ..ServiceDetectionConfig::default()
        };
        let inventory = ScanCapabilities::from_config(
            &service,
            &DnsConfig::default(),
            &NucleiConfig::default(),
        );
        assert!(inventory.profiles.contains(&"service_inventory"));
        assert!(inventory.service_protocols.contains(&"ntp"));
        assert!(inventory.service_protocols.contains(&"stun"));

        let dns = DnsConfig {
            enabled: true,
            ..DnsConfig::default()
        };
        let dns_capabilities = ScanCapabilities::from_config(
            &ServiceDetectionConfig::default(),
            &dns,
            &NucleiConfig::default(),
        );
        assert!(dns_capabilities.profiles.contains(&"dns_records"));
        assert!(dns_capabilities.profiles.contains(&"dns_ports"));
        assert!(dns_capabilities.profiles.contains(&"dns_full"));

        let nuclei = NucleiConfig {
            enabled: true,
            ..NucleiConfig::default()
        };
        let vulnerability_capabilities = ScanCapabilities::from_config(
            &ServiceDetectionConfig::default(),
            &DnsConfig::default(),
            &nuclei,
        );
        assert!(
            vulnerability_capabilities
                .profiles
                .contains(&"vulnerability_scan")
        );
        assert!(
            vulnerability_capabilities
                .stages
                .contains(&"vulnerability_detection")
        );
        assert!(!vulnerability_capabilities.profiles.contains(&"full_scan"));

        let full_capabilities =
            ScanCapabilities::from_config(&service, &DnsConfig::default(), &nuclei);
        assert!(full_capabilities.profiles.contains(&"full_scan"));
        assert!(full_capabilities.profiles.contains(&"vulnerability_scan"));
        assert!(full_capabilities.profiles.contains(&"service_inventory"));
    }

    #[test]
    fn validates_full_scan_and_mixed_transport_full_scan_plans() {
        let mut plan: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 1,
            "profile": "full_scan",
            "stages": [
                {"type": "port_discovery", "required": true},
                {"type": "service_detection", "required": true},
                {"type": "vulnerability_detection", "required": true}
            ]
        }))
        .unwrap();
        assert!(plan.validate().is_ok());
        plan.stages[1].required = false;
        assert!(plan.validate().is_err());

        let mixed: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 4,
            "profile": "full_scan",
            "tcp_services": ["http", "https"],
            "required_services": ["dns_udp"],
            "udp_inventory": {"ports": "53", "skip_open_tcp": true},
            "stages": [
                {"type": "port_discovery", "required": true},
                {"type": "service_detection", "required": true},
                {"type": "vulnerability_detection", "required": true}
            ]
        }))
        .unwrap();
        assert!(mixed.validate().is_ok());
    }

    #[test]
    fn validates_domain_probe_v5_plan_and_capabilities() {
        let service = ServiceDetectionConfig {
            enabled: true,
            ..ServiceDetectionConfig::default()
        };
        let caps = ScanCapabilities::from_config(
            &service,
            &DnsConfig::default(),
            &NucleiConfig::default(),
        );
        assert!(caps.profiles.contains(&"domain_probe"));
        assert!(caps.stages.contains(&"domain_probe"));
        assert!(caps.plan_versions.contains(&DOMAIN_PROBE_PLAN_VERSION));
        assert!(caps.http_sni_host);

        let valid: ScanPlan = serde_json::from_value(serde_json::json!({
            "version": 5,
            "profile": "domain_probe",
            "domain_probe_targets": [{
                "domain": "app.example.com",
                "ip": "203.0.113.10",
                "fallback_ips": ["203.0.113.11"],
                "ports": [80, 443],
                "schemes": ["http", "https"],
                "sni": "app.example.com"
            }],
            "stages": [{"type": "domain_probe", "required": true}]
        }))
        .unwrap();
        assert!(valid.validate().is_ok());

        let mut invalid = valid.clone();
        invalid.domain_probe_targets.clear();
        assert!(invalid.validate().is_err());

        let mut wrong_version = valid.clone();
        wrong_version.version = 1;
        assert!(wrong_version.validate().is_err());

        for bad in [
            " app.example.com",
            "app.example.com ",
            "app.example.com\n",
            "app.example.com\r",
            "app.example.com\0",
        ] {
            let mut bad_domain = valid.clone();
            bad_domain.domain_probe_targets[0].domain = bad.into();
            assert!(
                bad_domain.validate().is_err(),
                "domain {bad:?} must be rejected"
            );

            let mut bad_sni = valid.clone();
            bad_sni.domain_probe_targets[0].sni = Some(bad.into());
            assert!(bad_sni.validate().is_err(), "sni {bad:?} must be rejected");
        }
    }
}
