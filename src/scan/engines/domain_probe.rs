//! Direct domain-level probing with per-target TLS SNI and HTTP Host.
//!
//! Skips masscan port discovery and connects directly to server-bound IPs
//! (with automatic failover to `fallback_ips` when the primary IP is
//! unreachable), reusing `zgrab2`, native TLS probes, `jarm`, and `web_content`
//! with `PinnedResolver` so virtual hosts and CDN-fronted domains are captured
//! without cross-host collisions or SSRF drift.

use super::zgrab2::{DomainAttemptOutcome, run_domain_attempts};
use crate::error::ScannerError;
use crate::scan::detection::{ProbeAttempt, ProbeEvidence, ProbeKind};
use crate::scan::plan::DomainProbeTarget;
use crate::scan::{DomainEndpointObservation, ServiceObservation};
use crate::types::ServiceDetectionConfig;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::{Duration, Instant};

const MAX_DOMAIN_RESULT_BYTES: usize = 64 * 1024 * 1024;
const PLAIN_HTTP_PREFERRED_PORTS: [u16; 9] = [80, 8000, 8080, 8880, 2052, 2082, 2086, 2095, 8888];
const TLS_PREFERRED_PORTS: [u16; 8] = [443, 8443, 9443, 2053, 2083, 2087, 2096, 4443];

pub(crate) enum DomainProbeOutcome {
    Completed(Vec<DomainEndpointObservation>),
    Partial(Vec<DomainEndpointObservation>, String),
    Cancelled,
}

fn probes_for_target_port(target: &DomainProbeTarget, port: u16) -> Vec<ProbeKind> {
    if !target.schemes.is_empty() {
        let mut out = Vec::new();
        for scheme in &target.schemes {
            let normalized = scheme.trim().to_ascii_lowercase();
            let Some(probe) = ProbeKind::from_name(&normalized) else {
                continue;
            };
            if is_domain_sensitive_probe(probe) && !out.contains(&probe) {
                out.push(probe);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    match port {
        853 => vec![ProbeKind::Dot, ProbeKind::Tls],
        465 => vec![ProbeKind::Smtps, ProbeKind::Tls],
        993 => vec![ProbeKind::Imaps, ProbeKind::Tls],
        995 => vec![ProbeKind::Pop3s, ProbeKind::Tls],
        990 => vec![ProbeKind::Ftps, ProbeKind::Tls],
        8883 => vec![ProbeKind::Mqtts, ProbeKind::Tls],
        636 => vec![ProbeKind::Ldaps, ProbeKind::Tls],
        5671 => vec![ProbeKind::Amqps, ProbeKind::Tls],
        p if PLAIN_HTTP_PREFERRED_PORTS.contains(&p) => vec![ProbeKind::Http, ProbeKind::Https],
        p if TLS_PREFERRED_PORTS.contains(&p) => vec![ProbeKind::Https, ProbeKind::Http],
        _ => vec![ProbeKind::Https, ProbeKind::Http],
    }
}

fn is_domain_sensitive_probe(probe: ProbeKind) -> bool {
    matches!(
        probe,
        ProbeKind::Http
            | ProbeKind::Https
            | ProbeKind::Tls
            | ProbeKind::Dot
            | ProbeKind::Doh
            | ProbeKind::Ftps
            | ProbeKind::Smtps
            | ProbeKind::Pop3s
            | ProbeKind::Imaps
            | ProbeKind::Mqtts
            | ProbeKind::Ldaps
            | ProbeKind::Amqps
    )
}

fn target_sni(target: &DomainProbeTarget) -> String {
    target
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(target.domain.as_str())
        .to_ascii_lowercase()
}

fn build_attempts_for_ip(target: &DomainProbeTarget, ip: &str) -> Vec<ProbeAttempt> {
    let sni = target_sni(target);
    let mut attempts = Vec::new();
    let mut seen = HashSet::new();
    for &port in &target.ports {
        for probe in probes_for_target_port(target, port) {
            if seen.insert((port, probe)) {
                attempts.push(ProbeAttempt {
                    ip: ip.to_owned(),
                    port,
                    probe,
                    domain: Some(sni.clone()),
                });
            }
        }
    }
    attempts
}

fn extract_http_status_code(evidence: &[&ProbeEvidence], scheme: &str) -> Option<u16> {
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    for item in evidence {
        if item.module == "web_assets"
            && let Some(code) = item
                .detail
                .pointer("/result/landing/status_code")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
        {
            return Some(code);
        }
    }
    for item in evidence {
        if let Some(code) = item
            .detail
            .pointer("/result/response/status_code")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
        {
            return Some(code);
        }
    }
    None
}

fn extract_http_status_from_data(data: Option<&Value>, scheme: &str) -> Option<u16> {
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let items = data?.get("evidence")?.as_array()?;
    let primary = items.iter().find_map(|item| {
        let module = item.get("module").and_then(Value::as_str)?;
        (module == scheme)
            .then(|| {
                item.pointer("/result/response/status_code")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
            })
            .flatten()
    });
    let landing = items.iter().find_map(|item| {
        (item.get("module").and_then(Value::as_str) == Some("web_assets"))
            .then(|| {
                item.pointer("/result/landing/status_code")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
            })
            .flatten()
    });
    primary.or(landing)
}

fn evidence_key(item: &ProbeEvidence) -> (String, String, u16) {
    (
        item.domain.as_deref().unwrap_or("").to_ascii_lowercase(),
        item.ip.clone(),
        item.port,
    )
}

fn build_service_observations(
    targets: &[&DomainProbeTarget],
    active_ips: &[&str],
    evidence: &[ProbeEvidence],
) -> Vec<(DomainProbeTarget, String, ServiceObservation)> {
    let mut grouped: BTreeMap<(String, String, u16), Vec<&ProbeEvidence>> = BTreeMap::new();
    for item in evidence {
        if item.status == "success" {
            grouped.entry(evidence_key(item)).or_default().push(item);
        }
    }
    let observed_at = chrono::Utc::now().timestamp_millis();
    let mut results = Vec::new();
    let mut emitted = HashSet::new();
    for (&target, &ip) in targets.iter().zip(active_ips.iter()) {
        let sni = target_sni(target);
        for &port in &target.ports {
            let Some(items) = grouped.get(&(sni.clone(), ip.to_owned(), port)) else {
                continue;
            };
            // Each distinct responding scheme on `(domain, port)` produces its
            // own `(domain, scheme, port)` observation so HTTP and HTTPS on the
            // same host never overwrite each other.
            let mut by_scheme: BTreeMap<String, Vec<&ProbeEvidence>> = BTreeMap::new();
            for item in items {
                by_scheme
                    .entry(item.module.to_ascii_lowercase())
                    .or_default()
                    .push(*item);
            }
            // If `https` succeeded alongside bare `tls`, keep `https` (which
            // already contains `request.tls_log`) and avoid duplicate `tls`
            // entries unless `tls` was explicitly requested in `schemes`.
            if by_scheme.contains_key("https")
                && !target.schemes.iter().any(|s| s.eq_ignore_ascii_case("tls"))
            {
                by_scheme.remove("tls");
            }
            for (scheme, scheme_items) in by_scheme {
                if !emitted.insert((target.domain.clone(), scheme.clone(), port, ip.to_owned())) {
                    continue;
                }
                let banner = scheme_items
                    .iter()
                    .find_map(|item| item.banner.clone())
                    .or_else(|| {
                        extract_http_status_code(&scheme_items, &scheme)
                            .map(|code| format!("HTTP {code}"))
                    });
                let evidence_json: Vec<Value> = scheme_items
                    .iter()
                    .map(|item| {
                        json!({
                            "module": item.module,
                            "status": item.status,
                            "banner": item.banner,
                            "result": item.detail.get("result").cloned().unwrap_or(Value::Null),
                            "truncated": item.detail.get("truncated").cloned().unwrap_or(json!(false)),
                        })
                    })
                    .collect();
                let service = ServiceObservation {
                    ip: ip.to_owned(),
                    port,
                    protocol: "tcp".into(),
                    service: Some(scheme.clone()),
                    banner,
                    source: "domain_probe".into(),
                    data: Some(json!({
                        "schema_version": 2,
                        "domain": target.domain,
                        "sni": sni,
                        "scheme": scheme,
                        "evidence": evidence_json,
                    })),
                    observed_at,
                };
                results.push((target.clone(), scheme, service));
            }
        }
    }
    results
}

pub(crate) async fn run(
    config: &ServiceDetectionConfig,
    targets: &[DomainProbeTarget],
    address_family: &str,
    cancel_requested: &AtomicBool,
) -> Result<DomainProbeOutcome, ScannerError> {
    if targets.is_empty() {
        return Ok(DomainProbeOutcome::Completed(Vec::new()));
    }
    if cancel_requested.load(Ordering::Relaxed) {
        return Ok(DomainProbeOutcome::Cancelled);
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(config.max_runtime_seconds.max(10));
    let mut pacing: HashMap<String, Instant> = HashMap::new();
    let chunk_size = config.batch_endpoints.clamp(1, 128);
    let chunk_count = targets.len().div_ceil(chunk_size);
    let mut observations = Vec::new();
    let mut total_bytes = 0usize;

    for (chunk_index, chunk) in targets.chunks(chunk_size).enumerate() {
        if cancel_requested.load(Ordering::Relaxed) {
            return Ok(DomainProbeOutcome::Cancelled);
        }
        if Instant::now() >= deadline {
            return Ok(DomainProbeOutcome::Partial(
                observations,
                "domain_probe_runtime_exceeded".into(),
            ));
        }

        // Round 0: probe each target's primary IP.
        let mut active_indices: Vec<(usize, String)> = chunk
            .iter()
            .enumerate()
            .map(|(idx, target)| (idx, target.ip.clone()))
            .collect();
        let mut all_evidence = Vec::new();
        let mut resolved_targets: HashMap<usize, String> = HashMap::new();
        let max_rounds = chunk
            .iter()
            .map(|t| t.fallback_ips.len())
            .max()
            .unwrap_or(0)
            + 1;

        for round in 0..max_rounds {
            if active_indices.is_empty() {
                break;
            }
            let attempts: Vec<ProbeAttempt> = active_indices
                .iter()
                .flat_map(|(idx, ip)| build_attempts_for_ip(&chunk[*idx], ip))
                .collect();
            if attempts.is_empty() {
                break;
            }
            match run_domain_attempts(
                config,
                &attempts,
                address_family,
                cancel_requested,
                deadline,
                &mut pacing,
                started,
                chunk_index,
                chunk_count,
                targets.len(),
            )
            .await?
            {
                DomainAttemptOutcome::Completed(items) => all_evidence.extend(items),
                DomainAttemptOutcome::TimedOut(items, reason) => {
                    all_evidence.extend(items);
                    let partial = finalize_chunk(
                        config,
                        chunk,
                        &resolved_targets,
                        &all_evidence,
                        deadline,
                        cancel_requested,
                        &mut pacing,
                        &mut total_bytes,
                    )
                    .await?;
                    observations.extend(partial);
                    return Ok(DomainProbeOutcome::Partial(observations, reason.into()));
                }
                DomainAttemptOutcome::Cancelled => return Ok(DomainProbeOutcome::Cancelled),
            }

            let succeeded_keys: HashSet<(String, String)> = all_evidence
                .iter()
                .filter(|item| item.status == "success")
                .map(|item| {
                    (
                        item.domain.as_deref().unwrap_or("").to_ascii_lowercase(),
                        item.ip.clone(),
                    )
                })
                .collect();

            let mut next_active = Vec::new();
            for (idx, ip) in active_indices {
                let sni = target_sni(&chunk[idx]);
                if succeeded_keys.contains(&(sni, ip.clone())) {
                    resolved_targets.insert(idx, ip);
                } else if let Some(next_ip) = chunk[idx].fallback_ips.get(round) {
                    next_active.push((idx, next_ip.clone()));
                }
            }
            active_indices = next_active;
        }

        let chunk_observations = finalize_chunk(
            config,
            chunk,
            &resolved_targets,
            &all_evidence,
            deadline,
            cancel_requested,
            &mut pacing,
            &mut total_bytes,
        )
        .await?;
        observations.extend(chunk_observations);
        if total_bytes >= MAX_DOMAIN_RESULT_BYTES {
            return Ok(DomainProbeOutcome::Partial(
                observations,
                "domain_probe_result_limit".into(),
            ));
        }
    }

    Ok(DomainProbeOutcome::Completed(observations))
}

#[allow(clippy::too_many_arguments)]
async fn finalize_chunk(
    config: &ServiceDetectionConfig,
    chunk: &[DomainProbeTarget],
    resolved_targets: &HashMap<usize, String>,
    all_evidence: &[ProbeEvidence],
    deadline: Instant,
    cancel_requested: &AtomicBool,
    pacing: &mut HashMap<String, Instant>,
    total_bytes: &mut usize,
) -> Result<Vec<DomainEndpointObservation>, ScannerError> {
    let mut target_refs = Vec::new();
    let mut ip_refs = Vec::new();
    for (idx, target) in chunk.iter().enumerate() {
        let ip = resolved_targets
            .get(&idx)
            .map(String::as_str)
            .unwrap_or(target.ip.as_str());
        target_refs.push(target);
        ip_refs.push(ip);
    }

    let pairs = build_service_observations(&target_refs, &ip_refs, all_evidence);
    if pairs.is_empty() {
        return Ok(Vec::new());
    }

    let mut metas: Vec<(DomainProbeTarget, String)> = Vec::with_capacity(pairs.len());
    let mut services: Vec<ServiceObservation> = Vec::with_capacity(pairs.len());
    let mut sni_domains: Vec<Option<String>> = Vec::with_capacity(pairs.len());
    let mut host_domains: Vec<Option<String>> = Vec::with_capacity(pairs.len());

    for (target, scheme, service) in pairs {
        let sni = target_sni(&target);
        let host = target.domain.to_ascii_lowercase();
        metas.push((target, scheme));
        services.push(service);
        sni_domains.push(Some(sni));
        host_domains.push(Some(host));
    }

    let jarm_bytes = super::jarm::enrich_block_with_domains(
        config,
        &mut services,
        &sni_domains,
        deadline,
        cancel_requested,
        pacing,
        MAX_DOMAIN_RESULT_BYTES.saturating_sub(*total_bytes),
    )
    .await;
    *total_bytes = total_bytes.saturating_add(jarm_bytes);

    let web_bytes = super::web_content::enrich_block_with_domains(
        config,
        &mut services,
        &host_domains,
        deadline,
        cancel_requested,
        MAX_DOMAIN_RESULT_BYTES.saturating_sub(*total_bytes),
    )
    .await;
    *total_bytes = total_bytes.saturating_add(web_bytes);

    let mut out = Vec::with_capacity(services.len());
    for ((target, scheme), service) in metas.into_iter().zip(services) {
        let http_status_code = extract_http_status_from_data(service.data.as_ref(), &scheme);
        let obs = DomainEndpointObservation {
            domain: target.domain.to_ascii_lowercase(),
            sni: Some(target_sni(&target)),
            scheme: scheme.clone(),
            ip: service.ip,
            port: service.port,
            protocol: service.protocol,
            service: service.service,
            http_status_code,
            banner: service.banner,
            source: service.source,
            data: service.data,
            observed_at: service.observed_at,
        };
        let bytes = serde_json::to_vec(&obs)?.len();
        if total_bytes.saturating_add(bytes) > MAX_DOMAIN_RESULT_BYTES {
            break;
        }
        *total_bytes += bytes;
        out.push(obs);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(domain: &str, ip: &str, ports: Vec<u16>) -> DomainProbeTarget {
        DomainProbeTarget {
            domain: domain.into(),
            ip: ip.into(),
            fallback_ips: vec![],
            ports,
            schemes: vec![],
            sni: None,
            cname_chain: vec![],
            source: Some("dns_a".into()),
        }
    }

    #[test]
    fn builds_per_domain_attempts_with_sni_and_nonstandard_ports() {
        let target = sample_target("App.Example.com", "203.0.113.10", vec![80, 443, 8443, 853]);
        let attempts = build_attempts_for_ip(&target, &target.ip);
        assert!(
            attempts
                .iter()
                .all(|a| a.domain.as_deref() == Some("app.example.com"))
        );
        assert!(
            attempts
                .iter()
                .any(|a| a.port == 80 && a.probe == ProbeKind::Http)
        );
        assert!(
            attempts
                .iter()
                .any(|a| a.port == 443 && a.probe == ProbeKind::Https)
        );
        assert!(
            attempts
                .iter()
                .any(|a| a.port == 8443 && a.probe == ProbeKind::Https)
        );
        assert!(
            attempts
                .iter()
                .any(|a| a.port == 853 && a.probe == ProbeKind::Dot)
        );
    }

    #[test]
    fn separates_multiple_vhosts_on_same_ip_and_port() {
        let a = sample_target("a.example.com", "203.0.113.10", vec![443]);
        let b = sample_target("b.example.com", "203.0.113.10", vec![443]);
        let evidence = vec![
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("a.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 200 OK".into()),
                detail: json!({"result":{"response":{"status_code":200,"body":"<title>Site A</title>"}}}),
            },
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("b.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 403 Forbidden".into()),
                detail: json!({"result":{"response":{"status_code":403,"body":"<title>Site B</title>"}}}),
            },
        ];
        let services =
            build_service_observations(&[&a, &b], &["203.0.113.10", "203.0.113.10"], &evidence);
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].0.domain, "a.example.com");
        assert_eq!(services[1].0.domain, "b.example.com");
        assert_eq!(
            extract_http_status_from_data(services[0].2.data.as_ref(), "https"),
            Some(200)
        );
        assert_eq!(
            extract_http_status_from_data(services[1].2.data.as_ref(), "https"),
            Some(403)
        );
    }
}
