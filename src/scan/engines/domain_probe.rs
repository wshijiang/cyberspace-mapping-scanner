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

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn canonical_ip(ip: &str) -> String {
    ip.trim()
        .parse::<std::net::IpAddr>()
        .map(|addr| addr.to_canonical().to_string())
        .unwrap_or_else(|_| ip.trim().to_owned())
}

fn target_sni(target: &DomainProbeTarget) -> String {
    target
        .sni
        .as_deref()
        .map(normalize_domain)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| normalize_domain(&target.domain))
}

fn sanitize_targets(targets: &[DomainProbeTarget]) -> Vec<DomainProbeTarget> {
    let mut sanitized = Vec::with_capacity(targets.len());
    for target in targets {
        let mut safe_fallbacks = Vec::with_capacity(target.fallback_ips.len());
        let mut seen_ips = HashSet::new();
        for ip in &target.fallback_ips {
            if crate::types::unsafe_target_reason(ip).is_some() {
                continue;
            }
            let canon = canonical_ip(ip);
            if seen_ips.insert(canon.clone()) {
                safe_fallbacks.push(canon);
            }
        }
        let primary = if crate::types::unsafe_target_reason(&target.ip).is_some() {
            if safe_fallbacks.is_empty() {
                continue;
            }
            safe_fallbacks.remove(0)
        } else {
            let canon = canonical_ip(&target.ip);
            safe_fallbacks.retain(|ip| ip != &canon);
            canon
        };
        let mut cleaned = target.clone();
        cleaned.domain = normalize_domain(&target.domain);
        cleaned.sni = target
            .sni
            .as_deref()
            .map(normalize_domain)
            .filter(|value| !value.is_empty());
        cleaned.ip = primary;
        cleaned.fallback_ips = safe_fallbacks;
        sanitized.push(cleaned);
    }
    sanitized
}

fn build_attempts_for_ip(target: &DomainProbeTarget, ip: &str) -> Vec<ProbeAttempt> {
    let sni = target_sni(target);
    let ip = canonical_ip(ip);
    let mut attempts = Vec::new();
    let mut seen = HashSet::new();
    for &port in &target.ports {
        for probe in probes_for_target_port(target, port) {
            if seen.insert((port, probe)) {
                attempts.push(ProbeAttempt {
                    ip: ip.clone(),
                    port,
                    probe,
                    domain: Some(sni.clone()),
                });
            }
        }
    }
    attempts
}

fn build_chunk_attempts(
    chunk: &[DomainProbeTarget],
    active_indices: &[(usize, String)],
) -> Vec<ProbeAttempt> {
    let mut attempts = Vec::new();
    let mut seen: HashSet<(String, u16, ProbeKind, Option<String>)> = HashSet::new();
    for (idx, ip) in active_indices {
        for attempt in build_attempts_for_ip(&chunk[*idx], ip) {
            let key = (
                attempt.ip.clone(),
                attempt.port,
                attempt.probe,
                attempt.domain.clone(),
            );
            if seen.insert(key) {
                attempts.push(attempt);
            }
        }
    }
    attempts
}

fn collect_succeeded_keys(evidence: &[ProbeEvidence]) -> HashSet<(String, String)> {
    evidence
        .iter()
        .filter(|item| item.status == "success")
        .map(|item| {
            (
                item.domain
                    .as_deref()
                    .map(normalize_domain)
                    .unwrap_or_default(),
                canonical_ip(&item.ip),
            )
        })
        .collect()
}

fn record_resolved_targets(
    chunk: &[DomainProbeTarget],
    active_indices: &[(usize, String)],
    evidence: &[ProbeEvidence],
    resolved_targets: &mut HashMap<usize, String>,
) {
    let succeeded_keys = collect_succeeded_keys(evidence);
    for (idx, ip) in active_indices {
        let sni = target_sni(&chunk[*idx]);
        let canon = canonical_ip(ip);
        if succeeded_keys.contains(&(sni, canon.clone())) {
            resolved_targets.insert(*idx, canon);
        }
    }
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
        item.domain
            .as_deref()
            .map(normalize_domain)
            .unwrap_or_default(),
        canonical_ip(&item.ip),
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
        let domain = normalize_domain(&target.domain);
        let sni = target_sni(target);
        let canon_ip = canonical_ip(ip);
        for &port in &target.ports {
            let Some(items) = grouped.get(&(sni.clone(), canon_ip.clone(), port)) else {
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
                if !emitted.insert((
                    domain.clone(),
                    sni.clone(),
                    scheme.clone(),
                    port,
                    canon_ip.clone(),
                )) {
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
                    ip: canon_ip.clone(),
                    port,
                    protocol: "tcp".into(),
                    service: Some(scheme.clone()),
                    banner,
                    source: "domain_probe".into(),
                    data: Some(json!({
                        "schema_version": 2,
                        "domain": domain,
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
    let safe_targets = sanitize_targets(targets);
    if safe_targets.is_empty() {
        return Ok(DomainProbeOutcome::Completed(Vec::new()));
    }
    if cancel_requested.load(Ordering::Relaxed) {
        return Ok(DomainProbeOutcome::Cancelled);
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(config.max_runtime_seconds.max(10));
    let mut pacing: HashMap<String, Instant> = HashMap::new();
    let chunk_size = config.batch_endpoints.clamp(1, 128);
    let chunk_count = safe_targets.len().div_ceil(chunk_size);
    let mut observations = Vec::new();
    let mut total_bytes = 0usize;

    for (chunk_index, chunk) in safe_targets.chunks(chunk_size).enumerate() {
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
            .map(|(idx, target)| (idx, canonical_ip(&target.ip)))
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
            let attempts = build_chunk_attempts(chunk, &active_indices);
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
                safe_targets.len(),
            )
            .await?
            {
                DomainAttemptOutcome::Completed(items) => all_evidence.extend(items),
                DomainAttemptOutcome::TimedOut(items, reason) => {
                    all_evidence.extend(items);
                    record_resolved_targets(
                        chunk,
                        &active_indices,
                        &all_evidence,
                        &mut resolved_targets,
                    );
                    let (partial, _limit_hit) = finalize_chunk(
                        config,
                        chunk,
                        &resolved_targets,
                        &all_evidence,
                        deadline,
                        cancel_requested,
                        &mut pacing,
                        &mut total_bytes,
                        MAX_DOMAIN_RESULT_BYTES,
                    )
                    .await?;
                    observations.extend(partial);
                    return Ok(DomainProbeOutcome::Partial(observations, reason.into()));
                }
                DomainAttemptOutcome::Cancelled => return Ok(DomainProbeOutcome::Cancelled),
            }

            let succeeded_keys = collect_succeeded_keys(&all_evidence);

            let mut next_active = Vec::new();
            for (idx, ip) in active_indices {
                let sni = target_sni(&chunk[idx]);
                let canon_ip = canonical_ip(&ip);
                if succeeded_keys.contains(&(sni, canon_ip.clone())) {
                    resolved_targets.insert(idx, canon_ip);
                } else if let Some(next_ip) = chunk[idx].fallback_ips.get(round) {
                    next_active.push((idx, canonical_ip(next_ip)));
                }
            }
            active_indices = next_active;
        }

        let (chunk_observations, limit_hit) = finalize_chunk(
            config,
            chunk,
            &resolved_targets,
            &all_evidence,
            deadline,
            cancel_requested,
            &mut pacing,
            &mut total_bytes,
            MAX_DOMAIN_RESULT_BYTES,
        )
        .await?;
        observations.extend(chunk_observations);
        if limit_hit || total_bytes >= MAX_DOMAIN_RESULT_BYTES {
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
    max_result_bytes: usize,
) -> Result<(Vec<DomainEndpointObservation>, bool), ScannerError> {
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
        return Ok((Vec::new(), false));
    }

    let mut metas: Vec<(DomainProbeTarget, String)> = Vec::with_capacity(pairs.len());
    let mut services: Vec<ServiceObservation> = Vec::with_capacity(pairs.len());
    let mut sni_domains: Vec<Option<String>> = Vec::with_capacity(pairs.len());
    let mut host_domains: Vec<Option<String>> = Vec::with_capacity(pairs.len());

    for (target, scheme, service) in pairs {
        let sni = target_sni(&target);
        let host = normalize_domain(&target.domain);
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
        max_result_bytes.saturating_sub(*total_bytes),
    )
    .await;

    let c2_bytes = super::c2_probe::enrich_block_with_domains(
        config,
        &mut services,
        &sni_domains,
        deadline,
        cancel_requested,
        pacing,
        max_result_bytes.saturating_sub(total_bytes.saturating_add(jarm_bytes)),
    )
    .await;

    let _web_bytes = super::web_content::enrich_block_with_domains(
        config,
        &mut services,
        &host_domains,
        deadline,
        cancel_requested,
        max_result_bytes.saturating_sub(
            total_bytes
                .saturating_add(jarm_bytes)
                .saturating_add(c2_bytes),
        ),
    )
    .await;

    let mut out = Vec::with_capacity(services.len());
    let mut limit_hit = false;
    for ((target, scheme), service) in metas.into_iter().zip(services) {
        let http_status_code = extract_http_status_from_data(service.data.as_ref(), &scheme);
        let obs = DomainEndpointObservation {
            domain: normalize_domain(&target.domain),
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
        if total_bytes.saturating_add(bytes) > max_result_bytes {
            limit_hit = true;
            break;
        }
        *total_bytes += bytes;
        out.push(obs);
    }
    Ok((out, limit_hit))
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

    #[tokio::test]
    async fn run_strips_unsafe_primary_and_fallback_ips_without_probing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(AtomicBool::new(false));
        let accepted_flag = std::sync::Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                accepted_flag.store(true, Ordering::Relaxed);
            }
        });

        let mut unsafe_only = sample_target("internal.example.com", "127.0.0.1", vec![port]);
        unsafe_only.fallback_ips = vec![
            "::1".into(),
            "169.254.169.254".into(),
            "::ffff:127.0.0.1".into(),
        ];

        let config = ServiceDetectionConfig {
            zgrab_path: "/nonexistent/zgrab2".into(),
            ..Default::default()
        };
        let outcome = run(&config, &[unsafe_only], "ipv4", &AtomicBool::new(false))
            .await
            .unwrap();
        server.abort();
        assert!(
            !accepted.load(Ordering::Relaxed),
            "unsafe target must never be probed"
        );
        assert!(matches!(outcome, DomainProbeOutcome::Completed(ref obs) if obs.is_empty()));

        // Unsafe primary IP with a safe fallback promotes the safe fallback and drops unsafe siblings.
        let mut promoted = sample_target("promoted.example.com.", "127.0.0.1", vec![443]);
        promoted.fallback_ips = vec![
            "169.254.169.254".into(),
            "2001:0DB8::0001".into(),
            "::1".into(),
            "2001:db8::1".into(),
        ];
        let sanitized = sanitize_targets(&[promoted]);
        assert_eq!(sanitized.len(), 1);
        assert_eq!(sanitized[0].domain, "promoted.example.com");
        assert_eq!(sanitized[0].ip, "2001:db8::1");
        assert!(sanitized[0].fallback_ips.is_empty());
    }

    #[test]
    fn canonicalizes_ipv6_and_normalizes_trailing_dot_domains() {
        let mut target = sample_target("VHost.Example.COM.", "2001:0DB8::0001", vec![443]);
        target.sni = Some("SNI.Example.COM.".into());
        let attempts = build_attempts_for_ip(&target, &target.ip);
        assert!(attempts.iter().all(|a| a.ip == "2001:db8::1"));
        assert!(
            attempts
                .iter()
                .all(|a| a.domain.as_deref() == Some("sni.example.com"))
        );

        let evidence = vec![ProbeEvidence {
            ip: "2001:db8::1".into(),
            port: 443,
            domain: Some("sni.example.com".into()),
            module: "https".into(),
            status: "success".into(),
            banner: Some("HTTP/1.1 200 OK".into()),
            detail: json!({"result":{"response":{"status_code":200}}}),
        }];

        let mut resolved = HashMap::new();
        record_resolved_targets(
            std::slice::from_ref(&target),
            &[(0, "2001:0DB8::0001".into())],
            &evidence,
            &mut resolved,
        );
        assert_eq!(resolved.get(&0).map(String::as_str), Some("2001:db8::1"));

        let services = build_service_observations(&[&target], &[target.ip.as_str()], &evidence);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].2.ip, "2001:db8::1");
        assert_eq!(
            services[0].2.data.as_ref().unwrap()["domain"],
            json!("vhost.example.com")
        );
        assert_eq!(
            services[0].2.data.as_ref().unwrap()["sni"],
            json!("sni.example.com")
        );
    }

    #[test]
    fn deduplicates_chunk_attempts_and_normalizes_emitted_observations() {
        let a = sample_target("App.Example.COM.", "203.0.113.10", vec![443]);
        let b = sample_target("app.example.com", "203.0.113.10", vec![443]);
        let mut c = sample_target("app.example.com", "203.0.113.10", vec![443]);
        c.sni = Some("alt.example.com".into());

        let chunk = vec![a.clone(), b.clone(), c.clone()];
        let active = vec![
            (0, "203.0.113.10".into()),
            (1, "203.0.113.10".into()),
            (2, "203.0.113.10".into()),
        ];
        let attempts = build_chunk_attempts(&chunk, &active);
        // `a` and `b` collapse into one `(ip, port, probe, sni)` set; `c` stays distinct due to SNI.
        let https_attempts: Vec<_> = attempts
            .iter()
            .filter(|attempt| attempt.probe == ProbeKind::Https)
            .collect();
        assert_eq!(https_attempts.len(), 2);

        let evidence = vec![
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("app.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 200 OK".into()),
                detail: json!({"result":{"response":{"status_code":200}}}),
            },
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("alt.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 204 No Content".into()),
                detail: json!({"result":{"response":{"status_code":204}}}),
            },
        ];
        let services = build_service_observations(
            &[&a, &b, &c],
            &["203.0.113.10", "203.0.113.10", "203.0.113.10"],
            &evidence,
        );
        // `a` and `b` dedupe via normalized domain; `c` is retained because its SNI differs.
        assert_eq!(services.len(), 2);
    }

    #[tokio::test]
    async fn finalize_chunk_reports_limit_hit_without_double_counting_bytes() {
        let mut config = ServiceDetectionConfig::default();
        config.jarm.enabled = false;
        config.web_content.enabled = false;

        let a = sample_target("a.example.com", "203.0.113.10", vec![443]);
        let b = sample_target("b.example.com", "203.0.113.10", vec![443]);
        let chunk = vec![a, b];
        let evidence = vec![
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("a.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 200 OK".into()),
                detail: json!({"result":{"response":{"status_code":200}}}),
            },
            ProbeEvidence {
                ip: "203.0.113.10".into(),
                port: 443,
                domain: Some("b.example.com".into()),
                module: "https".into(),
                status: "success".into(),
                banner: Some("HTTP/1.1 200 OK".into()),
                detail: json!({"result":{"response":{"status_code":200}}}),
            },
        ];
        let resolved = HashMap::new();
        let mut pacing = HashMap::new();
        let mut full_bytes = 0usize;
        let (all_obs, full_hit) = finalize_chunk(
            &config,
            &chunk,
            &resolved,
            &evidence,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
            &mut pacing,
            &mut full_bytes,
            1024 * 1024,
        )
        .await
        .unwrap();
        assert_eq!(all_obs.len(), 2);
        assert!(!full_hit);
        let first_size = serde_json::to_vec(&all_obs[0]).unwrap().len();
        let second_size = serde_json::to_vec(&all_obs[1]).unwrap().len();
        assert_eq!(full_bytes, first_size + second_size);

        // With a cap that fits only the first observation, finalize_chunk must signal limit_hit.
        let mut capped_bytes = 0usize;
        let (capped_obs, limit_hit) = finalize_chunk(
            &config,
            &chunk,
            &resolved,
            &evidence,
            Instant::now() + Duration::from_secs(5),
            &AtomicBool::new(false),
            &mut pacing,
            &mut capped_bytes,
            first_size + second_size - 1,
        )
        .await
        .unwrap();
        assert!(limit_hit);
        assert_eq!(capped_obs.len(), 1);
        assert_eq!(capped_bytes, first_size);
    }
}
