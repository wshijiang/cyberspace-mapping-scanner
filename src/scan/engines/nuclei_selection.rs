//! Select Nuclei templates per endpoint by identified service, passive web
//! product evidence, and explicit port fallback; never run an unrestricted scan.
use crate::scan::{PortObservation, ServiceObservation};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_BODY_INSPECT_BYTES: usize = 64 * 1024;
const MAX_WEB_TAGS_PER_ENDPOINT: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Selection {
    /// Confirmed or standard-port HTTP(S) target with no passively matched
    /// product tag; uses Nuclei's Wappalyzer-only automatic scan (`-as`) with
    /// explicit severity filtering (no blind full-catalogue detection sweep).
    WebAuto,
    /// HTTP(S) target narrowed directly to a passively identified product or
    /// dedicated web-application port tag.
    WebTag(&'static str),
    /// Non-web TCP service narrowed to its protocol tag.
    Service(&'static str),
    /// Standard-port UDP service narrowed to its protocol tag.
    UdpService(&'static str),
    /// Implicit-TLS / generic TLS service narrowed to SSL/TLS templates.
    Tls,
}

impl Selection {
    pub(super) fn args(&self) -> Vec<&str> {
        match self {
            Self::WebAuto => vec!["-as", "-pt", "http"],
            Self::WebTag(tag) => vec!["-tags", tag, "-pt", "http"],
            Self::Service(tag) => vec!["-tags", tag, "-pt", "tcp,javascript", "-nh"],
            Self::UdpService(tag) => vec!["-tags", tag, "-pt", "javascript", "-nh"],
            Self::Tls => vec!["-tags", "ssl,tls", "-pt", "ssl", "-nh"],
        }
    }
}

enum ResolvedTarget {
    Web {
        scheme: &'static str,
        tags: Vec<&'static str>,
    },
    NonWeb(Selection),
}

fn tcp_service_selection(service: &str) -> Option<(Option<&'static str>, Option<Selection>)> {
    Some(match service {
        "http" | "http-alt" => (Some("http"), None),
        "https" | "https-alt" | "doh" => (Some("https"), None),
        "tls" | "ssl" | "dot" => (None, Some(Selection::Tls)),
        // Do not send plaintext application templates to implicit TLS services.
        "smtps" | "imaps" | "pop3s" | "ftps" | "mqtts" | "ldaps" | "amqps" => {
            (None, Some(Selection::Tls))
        }
        "ssh" => (None, Some(Selection::Service("ssh"))),
        "ftp" => (None, Some(Selection::Service("ftp"))),
        "smtp" => (None, Some(Selection::Service("smtp"))),
        "pop3" => (None, Some(Selection::Service("pop3"))),
        "imap" => (None, Some(Selection::Service("imap"))),
        "mysql" => (None, Some(Selection::Service("mysql"))),
        "postgres" | "postgresql" => (None, Some(Selection::Service("postgresql"))),
        "redis" => (None, Some(Selection::Service("redis"))),
        "mongodb" | "mongo" => (None, Some(Selection::Service("mongodb"))),
        "mssql" => (None, Some(Selection::Service("mssql"))),
        "smb" => (None, Some(Selection::Service("smb"))),
        "rdp" => (None, Some(Selection::Service("rdp"))),
        "vnc" => (None, Some(Selection::Service("vnc"))),
        "mqtt" => (None, Some(Selection::Service("mqtt"))),
        "telnet" => (None, Some(Selection::Service("telnet"))),
        "memcached" => (None, Some(Selection::Service("memcached"))),
        "ldap" => (None, Some(Selection::Service("ldap"))),
        "amqp" => (None, Some(Selection::Service("amqp"))),
        "rpcbind" => (None, Some(Selection::Service("rpcbind"))),
        _ => return None,
    })
}

/// Upstream UDP JavaScript templates bind to their canonical service port, so
/// only match UDP services when the discovered open port matches that port.
fn udp_service_selection(service: &str, port: u16) -> Option<Selection> {
    match (service, port) {
        ("tftp", 69) => Some(Selection::UdpService("tftp")),
        ("ntp", 123) => Some(Selection::UdpService("ntp")),
        ("snmp", 161) => Some(Selection::UdpService("snmp")),
        ("coap", 5683) => Some(Selection::UdpService("coap")),
        _ => None,
    }
}

fn udp_port_service(port: u16) -> Option<&'static str> {
    Some(match port {
        69 => "tftp",
        123 => "ntp",
        161 => "snmp",
        5683 => "coap",
        _ => return None,
    })
}

/// Dedicated HTTP-application ports that strongly indicate a specific product.
/// Generic shared web ports (8080, 3000, 9000, etc.) are intentionally omitted.
fn dedicated_web_port(port: u16) -> Option<(&'static str, &'static str)> {
    Some(match port {
        2375 => ("http", "docker"),
        2376 => ("https", "docker"),
        2379 => ("http", "etcd"),
        5601 => ("http", "kibana"),
        6443 => ("https", "kubernetes"),
        7001 => ("http", "weblogic"),
        7002 => ("https", "weblogic"),
        8161 => ("http", "activemq"),
        8200 => ("http", "vault"),
        8500 => ("http", "consul"),
        8848 => ("http", "nacos"),
        8983 => ("http", "solr"),
        9200 => ("http", "elasticsearch"),
        15672 => ("http", "rabbitmq"),
        _ => return None,
    })
}

fn tcp_port_fallback(port: u16) -> Option<ResolvedTarget> {
    if let Some((scheme, tag)) = dedicated_web_port(port) {
        return Some(ResolvedTarget::Web {
            scheme,
            tags: vec![tag],
        });
    }
    match port {
        80 => Some(ResolvedTarget::Web {
            scheme: "http",
            tags: Vec::new(),
        }),
        443 => Some(ResolvedTarget::Web {
            scheme: "https",
            tags: Vec::new(),
        }),
        21 => Some(ResolvedTarget::NonWeb(Selection::Service("ftp"))),
        22 => Some(ResolvedTarget::NonWeb(Selection::Service("ssh"))),
        23 => Some(ResolvedTarget::NonWeb(Selection::Service("telnet"))),
        25 | 587 => Some(ResolvedTarget::NonWeb(Selection::Service("smtp"))),
        110 => Some(ResolvedTarget::NonWeb(Selection::Service("pop3"))),
        111 => Some(ResolvedTarget::NonWeb(Selection::Service("rpcbind"))),
        143 => Some(ResolvedTarget::NonWeb(Selection::Service("imap"))),
        389 => Some(ResolvedTarget::NonWeb(Selection::Service("ldap"))),
        445 => Some(ResolvedTarget::NonWeb(Selection::Service("smb"))),
        465 | 636 | 853 | 990 | 993 | 995 | 5671 | 8883 => {
            Some(ResolvedTarget::NonWeb(Selection::Tls))
        }
        1433 => Some(ResolvedTarget::NonWeb(Selection::Service("mssql"))),
        1883 => Some(ResolvedTarget::NonWeb(Selection::Service("mqtt"))),
        3306 => Some(ResolvedTarget::NonWeb(Selection::Service("mysql"))),
        3389 => Some(ResolvedTarget::NonWeb(Selection::Service("rdp"))),
        5432 => Some(ResolvedTarget::NonWeb(Selection::Service("postgresql"))),
        5672 => Some(ResolvedTarget::NonWeb(Selection::Service("amqp"))),
        5900..=5909 => Some(ResolvedTarget::NonWeb(Selection::Service("vnc"))),
        6379 => Some(ResolvedTarget::NonWeb(Selection::Service("redis"))),
        11211 => Some(ResolvedTarget::NonWeb(Selection::Service("memcached"))),
        27017 => Some(ResolvedTarget::NonWeb(Selection::Service("mongodb"))),
        // Ambiguous ports (8080, 9000, 3000, etc.) require positive service evidence.
        _ => None,
    }
}

pub(super) fn build_batches(
    ports: &[PortObservation],
    services: &[ServiceObservation],
    port_fallback: bool,
) -> BTreeMap<Selection, Vec<String>> {
    let mut service_map: HashMap<(&str, u16, &str), &ServiceObservation> = HashMap::new();
    for item in services {
        let key = (item.ip.as_str(), item.port, item.protocol.as_str());
        service_map
            .entry(key)
            .and_modify(|existing| {
                let better_service = existing.service.is_none() && item.service.is_some();
                let better_data = existing.service == item.service
                    && existing.data.is_none()
                    && item.data.is_some();
                if better_service || better_data {
                    *existing = item;
                }
            })
            .or_insert(item);
    }

    let mut batches: BTreeMap<Selection, BTreeSet<String>> = BTreeMap::new();
    for endpoint in ports.iter().filter(|p| p.state == "open") {
        let detected_obs = service_map
            .get(&(
                endpoint.ip.as_str(),
                endpoint.port,
                endpoint.protocol.as_str(),
            ))
            .copied();
        let detected_service = detected_obs.and_then(|obs| obs.service.as_deref());

        let host = if endpoint.ip.contains(':') {
            format!("[{}]", endpoint.ip)
        } else {
            endpoint.ip.clone()
        };

        if endpoint.protocol == "udp" {
            let service = detected_service.or_else(|| {
                port_fallback
                    .then(|| udp_port_service(endpoint.port))
                    .flatten()
            });
            let Some(selection) =
                service.and_then(|s| udp_service_selection(&s.to_ascii_lowercase(), endpoint.port))
            else {
                tracing::info!(
                    ip = %endpoint.ip,
                    port = endpoint.port,
                    reason = "unsupported_transport",
                    "nuclei endpoint skipped"
                );
                continue;
            };
            let target = format!("{host}:{}", endpoint.port);
            tracing::debug!(
                %target,
                ?selection,
                basis = if detected_service.is_some() { "service" } else { "port_fallback" },
                "selected nuclei batch"
            );
            batches.entry(selection).or_default().insert(target);
            continue;
        }

        if endpoint.protocol != "tcp" {
            tracing::info!(
                ip = %endpoint.ip,
                port = endpoint.port,
                reason = "unsupported_transport",
                "nuclei endpoint skipped"
            );
            continue;
        }

        let resolved = if let Some(service) = detected_service {
            match tcp_service_selection(&service.to_ascii_lowercase()) {
                Some((Some(scheme), None)) => {
                    let tags = extract_web_tags(detected_obs, endpoint.port);
                    Some(ResolvedTarget::Web { scheme, tags })
                }
                Some((None, Some(selection))) => Some(ResolvedTarget::NonWeb(selection)),
                _ => None,
            }
        } else if port_fallback {
            tcp_port_fallback(endpoint.port)
        } else {
            None
        };

        let Some(resolved) = resolved else {
            tracing::info!(
                ip = %endpoint.ip,
                port = endpoint.port,
                reason = "no_template_selection",
                "nuclei endpoint skipped (not assessed)"
            );
            continue;
        };

        let basis = if detected_service.is_some() {
            "service"
        } else {
            "port_fallback"
        };

        match resolved {
            ResolvedTarget::Web { scheme, tags } => {
                let target = format!("{scheme}://{host}:{}", endpoint.port);
                if tags.is_empty() {
                    tracing::debug!(
                        %target,
                        selection = ?Selection::WebAuto,
                        basis,
                        "selected nuclei batch"
                    );
                    batches
                        .entry(Selection::WebAuto)
                        .or_default()
                        .insert(target);
                } else {
                    for tag in tags {
                        let selection = Selection::WebTag(tag);
                        tracing::debug!(%target, ?selection, basis, "selected nuclei batch");
                        batches.entry(selection).or_default().insert(target.clone());
                    }
                }
            }
            ResolvedTarget::NonWeb(selection) => {
                let target = format!("{host}:{}", endpoint.port);
                tracing::debug!(%target, ?selection, basis, "selected nuclei batch");
                batches.entry(selection).or_default().insert(target);
            }
        }
    }

    batches
        .into_iter()
        .map(|(selection, targets)| (selection, targets.into_iter().collect()))
        .collect()
}

fn extract_web_tags(obs: Option<&ServiceObservation>, port: u16) -> Vec<&'static str> {
    let mut tags: BTreeSet<&'static str> = BTreeSet::new();

    if let Some((_, port_tag)) = dedicated_web_port(port) {
        tags.insert(port_tag);
    }

    let Some(obs) = obs else {
        return tags.into_iter().take(MAX_WEB_TAGS_PER_ENDPOINT).collect();
    };

    if let Some(banner) = obs.banner.as_deref() {
        inspect_banner_text(banner, &mut tags);
    }

    if let Some(evidence) = obs
        .data
        .as_ref()
        .and_then(|data| data.get("evidence"))
        .and_then(Value::as_array)
    {
        for item in evidence {
            let module = item.get("module").and_then(Value::as_str).unwrap_or("");
            match module {
                "http" | "https" | "doh" => {
                    if let Some(headers) = item
                        .pointer("/result/response/headers")
                        .and_then(Value::as_object)
                    {
                        inspect_headers_object(headers, &mut tags);
                    }
                    if let Some(body) = item
                        .pointer("/result/response/body")
                        .and_then(Value::as_str)
                    {
                        inspect_body(body, &mut tags);
                    }
                }
                "web_assets" => {
                    if let Some(url) = item.pointer("/result/landing/url").and_then(Value::as_str) {
                        inspect_url_or_path(url, &mut tags);
                    }
                    if let Some(body) = item.pointer("/result/landing/body").and_then(Value::as_str)
                    {
                        inspect_body(body, &mut tags);
                    }
                    if let Some(js_files) =
                        item.pointer("/result/js_files").and_then(Value::as_array)
                    {
                        for file in js_files {
                            if let Some(path) = file
                                .get("path")
                                .or_else(|| file.get("url"))
                                .and_then(Value::as_str)
                            {
                                inspect_url_or_path(path, &mut tags);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    tags.into_iter().take(MAX_WEB_TAGS_PER_ENDPOINT).collect()
}

fn inspect_banner_text(banner: &str, tags: &mut BTreeSet<&'static str>) {
    for line in banner.lines().take(64) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let normalized = normalize_header_name(name.trim());
        inspect_header(&normalized, value.trim(), tags);
    }
}

fn inspect_headers_object(
    headers: &serde_json::Map<String, Value>,
    tags: &mut BTreeSet<&'static str>,
) {
    for (raw_name, value) in headers {
        if raw_name.eq_ignore_ascii_case("unknown") {
            if let Some(items) = value.as_array() {
                for entry in items {
                    let Some(key) = entry.get("key").and_then(Value::as_str) else {
                        continue;
                    };
                    let normalized = normalize_header_name(key);
                    if let Some(values) = entry.get("value") {
                        inspect_header_value(&normalized, values, tags);
                    }
                }
            }
            continue;
        }
        let normalized = normalize_header_name(raw_name);
        inspect_header_value(&normalized, value, tags);
    }
}

fn inspect_header_value(name: &str, value: &Value, tags: &mut BTreeSet<&'static str>) {
    if let Some(text) = value.as_str() {
        inspect_header(name, text, tags);
    } else if let Some(items) = value.as_array() {
        for item in items.iter().take(16) {
            if let Some(text) = item.as_str() {
                inspect_header(name, text, tags);
            }
        }
    }
}

fn normalize_header_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

fn inspect_header(name: &str, raw_value: &str, tags: &mut BTreeSet<&'static str>) {
    // Product-specific header name signals.
    match name {
        "x-jenkins" | "x-hudson" => {
            tags.insert("jenkins");
            return;
        }
        "kbn-name" | "kbn-version" => {
            tags.insert("kibana");
            return;
        }
        "x-elastic-product" => {
            let lower = raw_value.to_ascii_lowercase();
            if lower.contains("kibana") {
                tags.insert("kibana");
            } else {
                tags.insert("elasticsearch");
            }
            return;
        }
        "x-ausername" | "x-asen" => {
            tags.insert("jira");
            return;
        }
        "x-pingback" => {
            if raw_value.to_ascii_lowercase().contains("xmlrpc.php") {
                tags.insert("wordpress");
            }
            return;
        }
        _ => {}
    }

    for (prefix, tag) in [
        ("x-gitlab-", "gitlab"),
        ("x-grafana-", "grafana"),
        ("x-confluence-", "confluence"),
        ("x-jira-", "jira"),
        ("x-sonarqube-", "sonarqube"),
        ("x-harbor-", "harbor"),
        ("x-minio-", "minio"),
        ("x-consul-", "consul"),
        ("x-vault-", "vault"),
        ("x-kong-", "kong"),
        ("x-drupal-", "drupal"),
        ("x-magento-", "magento"),
        ("x-nextcloud-", "nextcloud"),
        ("x-owncloud-", "owncloud"),
        ("x-gitea-", "gitea"),
        ("x-rancher-", "rancher"),
        ("x-artifactory-", "artifactory"),
        ("x-nexus-", "nexus"),
    ] {
        if name.starts_with(prefix) {
            tags.insert(tag);
            return;
        }
    }

    let lower = raw_value.to_ascii_lowercase();
    match name {
        "server" => match_server_header(&lower, tags),
        "x-powered-by" => match_powered_by_header(&lower, tags),
        "x-generator" => match_generator_header(&lower, tags),
        "www-authenticate" => match_www_authenticate(&lower, tags),
        "set-cookie" => match_cookie_name(raw_value, tags),
        "location" => inspect_url_or_path(raw_value, tags),
        _ => {}
    }
}

fn match_server_header(value: &str, tags: &mut BTreeSet<&'static str>) {
    if value.contains("openresty") {
        tags.insert("openresty");
        tags.insert("nginx");
    } else if value.contains("tengine") {
        tags.insert("tengine");
        tags.insert("nginx");
    } else if value.contains("nginx") {
        tags.insert("nginx");
    }
    if value.contains("apache-coyote") || value.contains("tomcat") {
        tags.insert("tomcat");
    } else if value.contains("apache") {
        tags.insert("apache");
    }
    if value.contains("microsoft-iis") || value.starts_with("iis/") || value == "iis" {
        tags.insert("iis");
    }
    if value.contains("wildfly") {
        tags.insert("wildfly");
        tags.insert("jboss");
    } else if value.contains("jboss") {
        tags.insert("jboss");
    }
    if value.contains("bigip") || value.contains("big-ip") {
        tags.insert("bigip");
        tags.insert("f5");
    }
    for (needle, tag) in [
        ("jetty", "jetty"),
        ("lighttpd", "lighttpd"),
        ("litespeed", "litespeed"),
        ("caddy", "caddy"),
        ("envoy", "envoy"),
        ("haproxy", "haproxy"),
        ("varnish", "varnish"),
        ("traefik", "traefik"),
        ("kong", "kong"),
        ("apisix", "apisix"),
        ("gunicorn", "gunicorn"),
        ("werkzeug", "werkzeug"),
        ("tornado", "tornado"),
        ("weblogic", "weblogic"),
        ("glassfish", "glassfish"),
        ("resin", "resin"),
        ("minio", "minio"),
        ("couchdb", "couchdb"),
        ("influxdb", "influxdb"),
        ("nexus", "nexus"),
        ("artifactory", "artifactory"),
        ("hikvision", "hikvision"),
        ("dnvrs-webs", "hikvision"),
        ("app-webs", "hikvision"),
        ("dahua", "dahua"),
        ("mikrotik", "mikrotik"),
        ("routeros", "mikrotik"),
        ("synology", "synology"),
        ("webmin", "webmin"),
        ("miniserv", "webmin"),
        ("cisco", "cisco"),
        ("forti", "fortinet"),
        ("sonicwall", "sonicwall"),
        ("panos", "panos"),
        ("palo alto", "panos"),
        ("citrix", "citrix"),
        ("netscaler", "citrix"),
        ("vmware", "vmware"),
        ("zimbra", "zimbra"),
        ("plesk", "plesk"),
        ("cpanel", "cpanel"),
        ("sangfor", "sangfor"),
        ("ruijie", "ruijie"),
        ("h3c", "h3c"),
        ("huawei", "huawei"),
        ("openwrt", "openwrt"),
        ("ubiquiti", "ubiquiti"),
        ("ubnt", "ubiquiti"),
    ] {
        if value.contains(needle) {
            tags.insert(tag);
        }
    }
}

fn match_powered_by_header(value: &str, tags: &mut BTreeSet<&'static str>) {
    if value.contains("wildfly") {
        tags.insert("wildfly");
        tags.insert("jboss");
    }
    if value.contains("spring") {
        tags.insert("springboot");
        tags.insert("spring");
    }
    for (needle, tag) in [
        ("php", "php"),
        ("asp.net", "aspnet"),
        ("aspnet", "aspnet"),
        ("express", "express"),
        ("next.js", "nextjs"),
        ("nextjs", "nextjs"),
        ("laravel", "laravel"),
        ("thinkphp", "thinkphp"),
        ("jboss", "jboss"),
        ("struts", "struts"),
        ("rails", "rails"),
        ("phusion passenger", "rails"),
        ("django", "django"),
        ("flask", "flask"),
        ("plesk", "plesk"),
        ("wordpress", "wordpress"),
        ("drupal", "drupal"),
        ("joomla", "joomla"),
        ("magento", "magento"),
        ("prestashop", "prestashop"),
        ("typo3", "typo3"),
        ("ghost", "ghost"),
        ("resin", "resin"),
        ("weblogic", "weblogic"),
        ("glassfish", "glassfish"),
    ] {
        if value.contains(needle) {
            tags.insert(tag);
        }
    }
}

fn match_generator_header(value: &str, tags: &mut BTreeSet<&'static str>) {
    for (needle, tag) in [
        ("wordpress", "wordpress"),
        ("drupal", "drupal"),
        ("joomla", "joomla"),
        ("ghost", "ghost"),
        ("typo3", "typo3"),
        ("dokuwiki", "dokuwiki"),
        ("moodle", "moodle"),
        ("discourse", "discourse"),
    ] {
        if value.contains(needle) {
            tags.insert(tag);
        }
    }
}

fn match_www_authenticate(value: &str, tags: &mut BTreeSet<&'static str>) {
    for (needle, tag) in [
        ("tomcat", "tomcat"),
        ("jenkins", "jenkins"),
        ("grafana", "grafana"),
        ("elasticsearch", "elasticsearch"),
        ("kibana", "kibana"),
        ("rabbitmq", "rabbitmq"),
        ("activemq", "activemq"),
        ("nexus", "nexus"),
        ("artifactory", "artifactory"),
        ("harbor", "harbor"),
        ("minio", "minio"),
        ("prometheus", "prometheus"),
        ("weblogic", "weblogic"),
        ("jboss", "jboss"),
        ("zabbix", "zabbix"),
        ("sonarqube", "sonarqube"),
        ("airflow", "airflow"),
        ("consul", "consul"),
        ("vault", "vault"),
        ("hikvision", "hikvision"),
        ("dahua", "dahua"),
        ("mikrotik", "mikrotik"),
        ("routeros", "mikrotik"),
    ] {
        if value.contains(needle) {
            tags.insert(tag);
        }
    }
}

/// Inspect cookie names only (never arbitrary cookie values), except the fixed
/// Apache Shiro `rememberMe=deleteMe` sentinel.
fn match_cookie_name(raw_header: &str, tags: &mut BTreeSet<&'static str>) {
    let pair = raw_header.split(';').next().unwrap_or("").trim();
    let Some((raw_name, raw_val)) = pair.split_once('=') else {
        return;
    };
    let name = raw_name.trim().to_ascii_lowercase();
    if name == "rememberme" && raw_val.trim().eq_ignore_ascii_case("deleteme") {
        tags.insert("shiro");
        return;
    }
    match name.as_str() {
        "phpsessid" => {
            tags.insert("php");
        }
        "asp.net_sessionid" => {
            tags.insert("aspnet");
        }
        "laravel_session" => {
            tags.insert("laravel");
        }
        "grafana_session" | "grafana_session_expiry" => {
            tags.insert("grafana");
        }
        "_gitlab_session" => {
            tags.insert("gitlab");
        }
        "i_like_gitea" => {
            tags.insert("gitea");
        }
        "i_like_gogits" => {
            tags.insert("gogs");
        }
        "roundcube_sessid" => {
            tags.insert("roundcube");
        }
        "zbx_session" | "zbx_sessionid" => {
            tags.insert("zabbix");
        }
        "phpmyadmin" | "pma_lang" => {
            tags.insert("phpmyadmin");
        }
        "moodlesession" => {
            tags.insert("moodle");
        }
        "zm_auth_token" | "zm_test" => {
            tags.insert("zimbra");
        }
        "confluence.browse.space.cookie" => {
            tags.insert("confluence");
        }
        "harbor-lang" => {
            tags.insert("harbor");
        }
        "think_var" | "thinkphp" => {
            tags.insert("thinkphp");
        }
        "dokuwiki" => {
            tags.insert("dokuwiki");
        }
        "_redmine_session" => {
            tags.insert("redmine");
        }
        "mmuser_id" | "mmauthtoken" => {
            tags.insert("mattermost");
        }
        "rc_uid" | "rc_token" => {
            tags.insert("rocketchat");
        }
        "kc_restart" => {
            tags.insert("keycloak");
        }
        "oc_sessionpassphrase" => {
            tags.insert("owncloud");
        }
        _ => {
            if name.starts_with("bigipserver") {
                tags.insert("bigip");
                tags.insert("f5");
            } else if name.starts_with("nsc_") {
                tags.insert("citrix");
            } else if name.starts_with("jenkins-timestamper") {
                tags.insert("jenkins");
            } else if name.starts_with("wp-settings-") || name.starts_with("wordpress_") {
                tags.insert("wordpress");
            } else if name.starts_with("keycloak_") {
                tags.insert("keycloak");
            } else if name.starts_with("nc_samesitecookie") {
                tags.insert("nextcloud");
            }
        }
    }
}

fn inspect_url_or_path(raw: &str, tags: &mut BTreeSet<&'static str>) {
    let lower = raw.to_ascii_lowercase();
    for (needle, tag) in [
        ("/wp-content/", "wordpress"),
        ("/wp-includes/", "wordpress"),
        ("/wp-login.php", "wordpress"),
        ("/_next/static/", "nextjs"),
        ("/nacos/", "nacos"),
        ("/console/login/loginform.jsp", "weblogic"),
        ("/admin/queues.jsp", "activemq"),
        ("/seeyon/", "seeyon"),
        ("webman/index.cgi", "synology"),
        ("swagger-ui", "swagger"),
        ("/phpmyadmin/", "phpmyadmin"),
        ("/solr/", "solr"),
        ("/jenkins/", "jenkins"),
        ("/zabbix/", "zabbix"),
    ] {
        if lower.contains(needle) {
            tags.insert(tag);
        }
    }
}

fn bounded_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn extract_html_title(lower_body: &str) -> Option<&str> {
    let open = lower_body.find("<title")?;
    let after_open = &lower_body[open + "<title".len()..];
    let gt = after_open.find('>')?;
    let content = &after_open[gt + 1..];
    let close = content.find("</title>")?;
    let title = content[..close].trim();
    (!title.is_empty()).then_some(title)
}

fn inspect_body(body: &str, tags: &mut BTreeSet<&'static str>) {
    let slice = bounded_prefix(body, MAX_BODY_INSPECT_BYTES);
    let lower = slice.to_ascii_lowercase();

    if let Some(title) = extract_html_title(&lower) {
        match_title(title, tags);
    }

    if lower.contains("whitelabel error page") || lower.contains("\"/actuator") {
        tags.insert("springboot");
        tags.insert("spring");
    }
    if lower.contains("\"tagline\"") && lower.contains("you know, for search") {
        tags.insert("elasticsearch");
    }
    if lower.contains("\"opensearch\"") && lower.contains("\"cluster_name\"") {
        tags.insert("opensearch");
    }
    if lower.contains("weaver") && lower.contains("ecology") {
        tags.insert("weaver");
    }

    for (needle, tag) in [
        ("wp-content/", "wordpress"),
        ("wp-includes/", "wordpress"),
        ("/sites/default/files", "drupal"),
        ("drupal.settings", "drupal"),
        ("drupalsettings", "drupal"),
        ("/media/jui/", "joomla"),
        ("/components/com_", "joomla"),
        ("window.grafanabootdata", "grafana"),
        ("grafana-app", "grafana"),
        ("kbn-injected-metadata", "kibana"),
        ("swagger-ui-bundle.js", "swagger"),
        ("swagger-ui.css", "swagger"),
        ("webman/index.cgi", "synology"),
        ("/console/login/loginform.jsp", "weblogic"),
        ("/admin/queues.jsp", "activemq"),
        ("/seeyon/", "seeyon"),
        ("seeyon/main.do", "seeyon"),
        ("/uapws/", "yonyou"),
        ("/nccloud/", "yonyou"),
        ("jeecg-boot", "jeecg"),
        ("jeecgboot", "jeecg"),
        ("/_next/static/", "nextjs"),
        ("pma_username", "phpmyadmin"),
        ("rcmail", "roundcube"),
        ("zmlogin", "zimbra"),
        ("ajs-confluence", "confluence"),
        ("jira.webresources", "jira"),
        ("thinkphp", "thinkphp"),
        ("/nacos/", "nacos"),
    ] {
        if lower.contains(needle) {
            tags.insert(tag);
        }
    }
}

fn match_title(title: &str, tags: &mut BTreeSet<&'static str>) {
    if title.contains("welcome to wildfly") {
        tags.insert("wildfly");
        tags.insert("jboss");
    } else if title.contains("welcome to jboss") {
        tags.insert("jboss");
    }
    if title.contains("vmware vsphere") || title.contains("vmware vcenter") {
        tags.insert("vmware");
        tags.insert("vcenter");
    } else if title.contains("vmware esxi") {
        tags.insert("vmware");
        tags.insert("esxi");
    }
    if title.contains("jupyterhub") {
        tags.insert("jupyterhub");
        tags.insert("jupyter");
    } else if title.contains("jupyter") {
        tags.insert("jupyter");
    }

    for (needle, tag) in [
        ("grafana", "grafana"),
        ("gitlab", "gitlab"),
        ("gitea", "gitea"),
        ("gogs", "gogs"),
        ("jenkins", "jenkins"),
        ("kibana", "kibana"),
        ("nacos", "nacos"),
        ("harbor", "harbor"),
        ("portainer", "portainer"),
        ("prometheus", "prometheus"),
        ("zabbix", "zabbix"),
        ("sonarqube", "sonarqube"),
        ("phpmyadmin", "phpmyadmin"),
        ("roundcube", "roundcube"),
        ("zimbra", "zimbra"),
        ("confluence", "confluence"),
        ("jira", "jira"),
        ("apache activemq", "activemq"),
        ("rabbitmq management", "rabbitmq"),
        ("solr admin", "solr"),
        ("minio console", "minio"),
        ("nexus repository", "nexus"),
        ("jfrog artifactory", "artifactory"),
        ("argo cd", "argocd"),
        ("rancher", "rancher"),
        ("keycloak", "keycloak"),
        ("nextcloud", "nextcloud"),
        ("owncloud", "owncloud"),
        ("apache tomcat", "tomcat"),
        ("weblogic", "weblogic"),
        ("swagger ui", "swagger"),
        ("graphiql", "graphql"),
        ("fortigate", "fortinet"),
        ("globalprotect", "panos"),
        ("citrix gateway", "citrix"),
        ("netscaler aaa", "citrix"),
        ("synology", "synology"),
        ("diskstation", "synology"),
        ("qnap", "qnap"),
        ("proxmox virtual environment", "proxmox"),
        ("cockpit", "cockpit"),
        ("webmin", "webmin"),
        ("airflow", "airflow"),
        ("apache superset", "superset"),
        ("metabase", "metabase"),
        ("pgadmin", "pgadmin"),
        ("jumpserver", "jumpserver"),
        ("zentao", "zentao"),
        ("禅道", "zentao"),
        ("ruoyi", "ruoyi"),
        ("若依", "ruoyi"),
        ("xxl-job", "xxl-job"),
        ("emqx", "emqx"),
        ("redmine", "redmine"),
        ("mattermost", "mattermost"),
        ("rocket.chat", "rocketchat"),
        ("moodle", "moodle"),
        ("discourse", "discourse"),
        ("discuz!", "discuz"),
        ("dokuwiki", "dokuwiki"),
        ("welcome to nginx", "nginx"),
        ("apache2 ubuntu default page", "apache"),
        ("apache2 debian default page", "apache"),
        ("test page for the apache http server", "apache"),
        ("iis windows server", "iis"),
    ] {
        if title.contains(needle) {
            tags.insert(tag);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn port(port: u16) -> PortObservation {
        PortObservation {
            ip: "2001:db8::1".into(),
            port,
            protocol: "tcp".into(),
            state: "open".into(),
            source: "test".into(),
            observed_at: 0,
        }
    }

    fn udp_port(port: u16) -> PortObservation {
        PortObservation {
            ip: "2001:db8::1".into(),
            port,
            protocol: "udp".into(),
            state: "open".into(),
            source: "test".into(),
            observed_at: 0,
        }
    }

    fn service(port: u16, service: &str) -> ServiceObservation {
        ServiceObservation {
            ip: "2001:db8::1".into(),
            port,
            protocol: "tcp".into(),
            service: Some(service.into()),
            banner: None,
            source: "test".into(),
            data: None,
            observed_at: 0,
        }
    }

    fn http_service_with_evidence(port: u16, scheme: &str, evidence: Value) -> ServiceObservation {
        ServiceObservation {
            ip: "2001:db8::1".into(),
            port,
            protocol: "tcp".into(),
            service: Some(scheme.into()),
            banner: None,
            source: "zgrab2".into(),
            data: Some(json!({ "schema_version": 2, "evidence": evidence })),
            observed_at: 0,
        }
    }

    #[test]
    fn detected_services_override_ports_and_are_isolated() {
        let batches = build_batches(
            &[port(8080), port(13306), port(10443), port(636)],
            &[
                service(8080, "redis"),
                service(13306, "mysql"),
                service(10443, "https"),
                service(636, "tls"),
            ],
            true,
        );
        assert_eq!(
            batches[&Selection::WebAuto],
            ["https://[2001:db8::1]:10443"]
        );
        assert_eq!(
            batches[&Selection::Service("redis")],
            ["[2001:db8::1]:8080"]
        );
        assert_eq!(
            batches[&Selection::Service("mysql")],
            ["[2001:db8::1]:13306"]
        );
        assert_eq!(batches[&Selection::Tls], ["[2001:db8::1]:636"]);
    }

    #[test]
    fn web_service_with_passive_product_evidence_selects_targeted_tags() {
        let obs = http_service_with_evidence(
            8080,
            "http",
            json!([
                {
                    "module": "http",
                    "status": "success",
                    "result": {
                        "response": {
                            "headers": {
                                "server": ["nginx/1.24.0"],
                                "x_powered_by": ["PHP/8.2.0"],
                                "unknown": [
                                    {"key": "X-Jenkins", "value": ["2.440"]}
                                ]
                            },
                            "body": "<html><title>Dashboard [Jenkins]</title><body>wp-content/themes/a</body></html>"
                        }
                    }
                }
            ]),
        );
        let batches = build_batches(&[port(8080)], &[obs], false);
        assert!(!batches.contains_key(&Selection::WebAuto));
        assert_eq!(
            batches[&Selection::WebTag("nginx")],
            ["http://[2001:db8::1]:8080"]
        );
        assert_eq!(
            batches[&Selection::WebTag("php")],
            ["http://[2001:db8::1]:8080"]
        );
        assert_eq!(
            batches[&Selection::WebTag("jenkins")],
            ["http://[2001:db8::1]:8080"]
        );
        assert_eq!(
            batches[&Selection::WebTag("wordpress")],
            ["http://[2001:db8::1]:8080"]
        );
    }

    #[test]
    fn web_assets_and_cookies_select_targeted_tags() {
        let obs = http_service_with_evidence(
            443,
            "https",
            json!([
                {
                    "module": "https",
                    "status": "success",
                    "result": {
                        "response": {
                            "headers": {
                                "set_cookie": ["grafana_session=opaque; HttpOnly", "rememberMe=deleteMe; Path=/"]
                            },
                            "body": ""
                        }
                    }
                },
                {
                    "module": "web_assets",
                    "status": "success",
                    "result": {
                        "landing": {
                            "url": "https://[2001:db8::1]:443/nacos/",
                            "body": "<html><title>Nacos</title></html>"
                        },
                        "js_files": [
                            {"path": "/_next/static/chunks/main.js"}
                        ]
                    }
                }
            ]),
        );
        let batches = build_batches(&[port(443)], &[obs], false);
        assert!(!batches.contains_key(&Selection::WebAuto));
        assert_eq!(
            batches[&Selection::WebTag("grafana")],
            ["https://[2001:db8::1]:443"]
        );
        assert_eq!(
            batches[&Selection::WebTag("shiro")],
            ["https://[2001:db8::1]:443"]
        );
        assert_eq!(
            batches[&Selection::WebTag("nacos")],
            ["https://[2001:db8::1]:443"]
        );
        assert_eq!(
            batches[&Selection::WebTag("nextjs")],
            ["https://[2001:db8::1]:443"]
        );
    }

    #[test]
    fn dedicated_web_ports_apply_both_with_service_detection_and_port_fallback() {
        // Detected HTTPS on 9200 preserves detected scheme and adds elasticsearch tag.
        let batches = build_batches(&[port(9200)], &[service(9200, "https")], false);
        assert_eq!(
            batches[&Selection::WebTag("elasticsearch")],
            ["https://[2001:db8::1]:9200"]
        );
        assert!(!batches.contains_key(&Selection::WebAuto));

        // Port fallback without service detection uses canonical scheme + tag.
        let fallback = build_batches(&[port(9200), port(6443), port(80), port(443)], &[], true);
        assert_eq!(
            fallback[&Selection::WebTag("elasticsearch")],
            ["http://[2001:db8::1]:9200"]
        );
        assert_eq!(
            fallback[&Selection::WebTag("kubernetes")],
            ["https://[2001:db8::1]:6443"]
        );
        assert_eq!(
            fallback[&Selection::WebAuto],
            ["http://[2001:db8::1]:80", "https://[2001:db8::1]:443"]
        );
    }

    #[test]
    fn newly_supported_tcp_and_udp_services_are_selected_safely() {
        let mut snmp = service(161, "snmp");
        snmp.protocol = "udp".into();
        let mut snmp_nonstandard = service(1161, "snmp");
        snmp_nonstandard.protocol = "udp".into();

        let batches = build_batches(
            &[
                port(389),
                port(636),
                port(5672),
                port(5671),
                port(11211),
                port(5902),
                udp_port(161),
                udp_port(1161),
                udp_port(123),
            ],
            &[
                service(389, "ldap"),
                service(636, "ldaps"),
                service(5672, "amqp"),
                service(5671, "amqps"),
                service(11211, "memcached"),
                snmp,
                snmp_nonstandard,
            ],
            true,
        );
        assert_eq!(batches[&Selection::Service("ldap")], ["[2001:db8::1]:389"]);
        assert_eq!(batches[&Selection::Service("amqp")], ["[2001:db8::1]:5672"]);
        assert_eq!(
            batches[&Selection::Service("memcached")],
            ["[2001:db8::1]:11211"]
        );
        assert_eq!(batches[&Selection::Service("vnc")], ["[2001:db8::1]:5902"]);
        assert_eq!(
            batches[&Selection::Tls],
            ["[2001:db8::1]:5671", "[2001:db8::1]:636"]
        );
        assert_eq!(
            batches[&Selection::UdpService("snmp")],
            ["[2001:db8::1]:161"]
        );
        assert_eq!(
            batches[&Selection::UdpService("ntp")],
            ["[2001:db8::1]:123"]
        );
        // Non-standard UDP port 1161 must not be scheduled because upstream UDP templates bind port 161.
        assert!(!batches[&Selection::UdpService("snmp")].contains(&"[2001:db8::1]:1161".into()));
    }

    #[test]
    fn dual_http_https_detection_selects_https_web_target() {
        use crate::scan::detection::{ProbeEvidence, aggregate};
        use crate::types::ServiceDetectionConfig;

        let endpoint = port(443);
        let probes: Vec<_> = ["http", "https", "tls"]
            .into_iter()
            .map(|module| ProbeEvidence {
                ip: endpoint.ip.clone(),
                port: endpoint.port,
                domain: None,
                module: module.into(),
                status: "success".into(),
                banner: None,
                detail: serde_json::json!({"status": "success", "result": {}}),
            })
            .collect();
        let services = aggregate(&probes, &ServiceDetectionConfig::default());
        let batches = build_batches(&[endpoint], &services, false);
        assert_eq!(batches[&Selection::WebAuto], ["https://[2001:db8::1]:443"]);
    }

    #[test]
    fn unknown_web_ports_and_unsupported_services_never_scan_unrestricted() {
        assert!(
            build_batches(
                &[port(8080), port(9000), port(22)],
                &[service(22, "unknown-app")],
                true
            )
            .is_empty()
        );
        assert!(build_batches(&[port(22)], &[], false).is_empty());
        assert_eq!(
            build_batches(&[port(22), port(22)], &[], true)[&Selection::Service("ssh")].len(),
            1
        );
    }

    #[test]
    fn closed_and_udp_endpoints_are_excluded() {
        let mut closed = port(22);
        closed.state = "closed".into();
        let udp = udp_port(6379);
        assert!(build_batches(&[closed, udp], &[], true).is_empty());
    }

    #[test]
    fn every_selection_has_an_explicit_filter() {
        assert_eq!(Selection::WebAuto.args(), ["-as", "-pt", "http"]);
        assert_eq!(
            Selection::WebTag("nginx").args(),
            ["-tags", "nginx", "-pt", "http"]
        );
        assert_eq!(
            Selection::Service("redis").args(),
            ["-tags", "redis", "-pt", "tcp,javascript", "-nh"]
        );
        assert_eq!(
            Selection::UdpService("snmp").args(),
            ["-tags", "snmp", "-pt", "javascript", "-nh"]
        );
        assert_eq!(
            Selection::Tls.args(),
            ["-tags", "ssl,tls", "-pt", "ssl", "-nh"]
        );
    }
}
