use serde_json::Value;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ScanObservation {
    Port(PortObservation),
    Service(ServiceObservation),
    Dns(DnsObservation),
    Vulnerability(VulnerabilityObservation),
    DomainEndpoint(DomainEndpointObservation),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct DomainEndpointObservation {
    pub(crate) domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sni: Option<String>,
    pub(crate) scheme: String,
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http_status_code: Option<u16>,
    pub(crate) banner: Option<String>,
    pub(crate) source: String,
    pub(crate) data: Option<Value>,
    pub(crate) observed_at: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct VulnerabilityObservation {
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) template_id: String,
    pub(crate) name: String,
    pub(crate) severity: String,
    pub(crate) matcher_name: Option<String>,
    pub(crate) matched_at: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) remediation: Option<String>,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    pub(crate) references: Vec<String>,
    #[serde(default)]
    pub(crate) classification: Option<Value>,
    #[serde(default)]
    pub(crate) extracted_results: Vec<String>,
    pub(crate) source: String,
    pub(crate) observed_at: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PortObservation {
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) state: String,
    pub(crate) source: String,
    pub(crate) observed_at: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServiceObservation {
    pub(crate) ip: String,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) service: Option<String>,
    pub(crate) banner: Option<String>,
    pub(crate) source: String,
    pub(crate) data: Option<Value>,
    pub(crate) observed_at: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct DnsObservation {
    pub(crate) observed_at: i64,
    pub(crate) question: DnsQuestion,
    pub(crate) response_code: String,
    #[serde(default)]
    pub(crate) authoritative: bool,
    #[serde(default)]
    pub(crate) truncated: bool,
    #[serde(default)]
    pub(crate) dnssec_authenticated: bool,
    #[serde(default)]
    pub(crate) answers: Vec<DnsAnswer>,
    #[serde(default)]
    pub(crate) authority: Vec<DnsAnswer>,
    #[serde(default)]
    pub(crate) additional: Vec<DnsAnswer>,
    pub(crate) resolver_ip: Option<String>,
    #[serde(default)]
    pub(crate) resolver_id: Option<String>,
    #[serde(default)]
    pub(crate) resolver_label: Option<String>,
    #[serde(default)]
    pub(crate) resolver_port: Option<u16>,
    pub(crate) resolver_transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) client_subnet: Option<String>,
    pub(crate) latency_ms: Option<u32>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct DnsQuestion {
    pub(crate) name: String,
    #[serde(rename = "type")]
    pub(crate) record_type: String,
    #[serde(default = "default_dns_class")]
    pub(crate) class: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct DnsAnswer {
    #[serde(rename = "type")]
    pub(crate) record_type: String,
    pub(crate) value: String,
    pub(crate) ttl: u32,
    pub(crate) priority: Option<u16>,
    pub(crate) weight: Option<u16>,
    pub(crate) port: Option<u16>,
}

fn default_dns_class() -> String {
    "IN".into()
}

impl ScanObservation {
    pub(crate) fn identity(&self) -> String {
        match self {
            Self::Port(item) => format!("port|{}|{}|{}", item.ip, item.port, item.protocol),
            Self::Service(item) => format!(
                "service|{}|{}|{}|{}|{}",
                item.ip,
                item.port,
                item.protocol,
                item.service.as_deref().unwrap_or(""),
                item.source
            ),
            Self::Dns(item) => format!(
                "dns|{}|{}|{}|{}|{}",
                item.question.name,
                item.question.record_type,
                item.resolver_id.as_deref().unwrap_or("system"),
                item.response_code,
                item.observed_at
            ),
            Self::Vulnerability(item) => format!(
                "vulnerability|{}|{}|{}|{}|{}",
                item.ip,
                item.port,
                item.template_id,
                item.matcher_name.as_deref().unwrap_or(""),
                item.matched_at
            ),
            Self::DomainEndpoint(item) => {
                let sni = item
                    .sni
                    .as_deref()
                    .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase())
                    .unwrap_or_default();
                format!(
                    "domain_endpoint|{}|{}|{}|{}|{}|{}",
                    item.domain, sni, item.scheme, item.port, item.ip, item.source
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_endpoint_identity_distinguishes_sni_overrides_and_normalizes_sni() {
        let base = DomainEndpointObservation {
            domain: "app.example.com".into(),
            sni: Some("a.example.com".into()),
            scheme: "https".into(),
            ip: "203.0.113.10".into(),
            port: 443,
            protocol: "tcp".into(),
            service: Some("https".into()),
            http_status_code: Some(200),
            banner: None,
            source: "domain_probe".into(),
            data: None,
            observed_at: 1,
        };
        let same_sni_different_case = DomainEndpointObservation {
            sni: Some("A.Example.COM.".into()),
            ..base.clone()
        };
        let other_sni = DomainEndpointObservation {
            sni: Some("b.example.com".into()),
            ..base.clone()
        };
        assert_eq!(
            ScanObservation::DomainEndpoint(base.clone()).identity(),
            ScanObservation::DomainEndpoint(same_sni_different_case).identity()
        );
        assert_ne!(
            ScanObservation::DomainEndpoint(base).identity(),
            ScanObservation::DomainEndpoint(other_sni).identity()
        );
    }
}
