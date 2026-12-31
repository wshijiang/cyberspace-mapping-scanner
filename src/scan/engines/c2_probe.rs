//! Server-controlled, two-stage, strictly read-only C2 active probe stage.
//!
//! Security boundaries:
//! - Never runs during default service discovery (`ProbeKind::ALL` / `adaptive` waves).
//! - Controlled centrally by server runtime config (`service_detection.c2_probe`) with
//!   optional per-task opt-out (`service_probe_options.c2_active_probe = false`); defaults
//!   to enabled with internal sender-bounded concurrency protection.
//! - Connects only to the exact observed `(ip, port)` socket with no DNS resolution
//!   or redirect following, and shares per-IP pacing with base probes and JARM.
//! - Strictly read-only: no fake check-ins/beacons, no credential/password attempts,
//!   and no stager/shellcode downloads.

use crate::{
    scan::ServiceObservation,
    types::{C2ProbeConfig, ServiceDetectionConfig},
};
use base64::Engine as _;
use md5::{Digest, Md5};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use ring::rand::SecureRandom;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    task::JoinSet,
    time::{Duration, Instant, sleep, sleep_until, timeout_at},
};

const MAX_HTTP_RESPONSE_BYTES: usize = 4096;
const MAX_TLS_HANDSHAKE_BYTES: usize = 65_536;
const MAX_EVIDENCE_BYTES: usize = 4096;
/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

static INSECURE_TLS_CONNECTOR: LazyLock<Option<SslConnector>> = LazyLock::new(|| {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).ok()?;
    builder.set_verify(SslVerifyMode::NONE);
    Some(builder.build())
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ServerHelloSummary {
    pub(super) version: u16,
    pub(super) cipher_suite: u16,
    pub(super) extension_ids: Vec<u16>,
    pub(super) ja3s: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TlsHandshakeObservation {
    server_hello: Option<ServerHelloSummary>,
    certificate_request: bool,
    cert_types_count: usize,
    cert_authorities_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawHttpResponse {
    status_code: u16,
    status_line: String,
    header_order: Vec<String>,
    headers: BTreeMap<String, Vec<String>>,
    content_length: Option<u64>,
    content_type: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum C2ProbeKind {
    HavocWs,
    CobaltStrikeHttp404 { use_tls: bool },
    SliverMtls,
}

impl C2ProbeKind {
    fn config_name(self) -> &'static str {
        match self {
            Self::HavocWs => "havoc_ws",
            Self::CobaltStrikeHttp404 { .. } => "cobalt_strike_http_404",
            Self::SliverMtls => "sliver_mtls_probe",
        }
    }

    fn module_name(self) -> &'static str {
        match self {
            Self::HavocWs => "c2_havoc_ws",
            Self::CobaltStrikeHttp404 { .. } => "c2_cobalt_http",
            Self::SliverMtls => "c2_sliver_mtls",
        }
    }
}

/// Parses raw TLS handshake stream bytes (starting at handshake message header)
/// and computes BSD-3-Clause JA3S (`md5("{version},{cipher},{ext1}-{ext2}...")`).
pub(super) fn parse_server_hello_ja3s(handshake_bytes: &[u8]) -> Option<ServerHelloSummary> {
    parse_tls_handshake_messages(handshake_bytes).server_hello
}

fn parse_tls_handshake_messages(handshake_bytes: &[u8]) -> TlsHandshakeObservation {
    let mut obs = TlsHandshakeObservation {
        server_hello: None,
        certificate_request: false,
        cert_types_count: 0,
        cert_authorities_count: 0,
    };
    let mut pos = 0usize;
    while pos + 4 <= handshake_bytes.len() {
        let msg_type = handshake_bytes[pos];
        let msg_len = ((usize::from(handshake_bytes[pos + 1])) << 16)
            | ((usize::from(handshake_bytes[pos + 2])) << 8)
            | usize::from(handshake_bytes[pos + 3]);
        pos += 4;
        if pos.saturating_add(msg_len) > handshake_bytes.len() {
            break;
        }
        let body = &handshake_bytes[pos..pos + msg_len];
        pos += msg_len;
        match msg_type {
            2 if obs.server_hello.is_none() => {
                obs.server_hello = parse_server_hello_body(body);
            }
            13 => {
                obs.certificate_request = true;
                let tls_version = obs.server_hello.as_ref().map(|sh| sh.version);
                if let Some((types_count, ca_count)) =
                    parse_certificate_request_body(body, tls_version)
                {
                    obs.cert_types_count = types_count;
                    obs.cert_authorities_count = ca_count;
                }
            }
            14 => break, // ServerHelloDone
            _ => {}
        }
    }
    obs
}

fn parse_server_hello_body(body: &[u8]) -> Option<ServerHelloSummary> {
    // 2B server_version + 32B random + 1B session_id_len
    if body.len() < 35 {
        return None;
    }
    // Filter out TLS 1.3 HelloRetryRequest messages which share handshake type 2.
    if body[2..34] == HELLO_RETRY_REQUEST_RANDOM {
        return None;
    }
    let version = u16::from_be_bytes([body[0], body[1]]);
    let sid_len = usize::from(body[34]);
    let mut pos = 35usize.checked_add(sid_len)?;
    if pos.checked_add(3)? > body.len() {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // cipher_suite (2) + compression_method (1)

    let mut extension_ids = Vec::new();
    if pos < body.len() {
        if pos + 2 > body.len() {
            return None;
        }
        let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        let ext_end = pos.checked_add(ext_total)?;
        if ext_end > body.len() {
            return None;
        }
        while pos < ext_end {
            if pos + 4 > ext_end || extension_ids.len() >= 128 {
                return None;
            }
            let ext_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
            pos += 4;
            if pos.checked_add(ext_len)? > ext_end {
                return None;
            }
            extension_ids.push(ext_id);
            pos += ext_len;
        }
    }
    let ext_joined = extension_ids
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join("-");
    let ja3s_input = format!("{version},{cipher_suite},{ext_joined}");
    let ja3s = hex::encode(Md5::digest(ja3s_input.as_bytes()));
    Some(ServerHelloSummary {
        version,
        cipher_suite,
        extension_ids,
        ja3s,
    })
}

fn parse_certificate_request_body(body: &[u8], tls_version: Option<u16>) -> Option<(usize, usize)> {
    // TLS 1.0/1.1 CertificateRequest:
    //   opaque certificate_types<1..2^8-1>
    //   DistinguishedName certificate_authorities<0..2^16-1>
    // TLS 1.2 (0x0303) inserts supported_signature_algorithms<2..2^16-2> in between.
    if body.is_empty() {
        return None;
    }
    let types_len = usize::from(body[0]);
    let mut pos = 1usize.checked_add(types_len)?;
    if tls_version.is_none_or(|v| v >= 0x0303) {
        if pos.checked_add(2)? > body.len() {
            return Some((types_len, 0));
        }
        let sig_algs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos = pos.checked_add(2)?.checked_add(sig_algs_len)?;
    }
    if pos.checked_add(2)? > body.len() {
        return Some((types_len, 0));
    }
    let ca_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ca_end = pos.saturating_add(ca_total).min(body.len());
    let mut ca_count = 0usize;
    while pos + 2 <= ca_end && ca_count < 256 {
        let dn_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos.saturating_add(dn_len) > ca_end {
            break;
        }
        ca_count += 1;
        pos += dn_len;
    }
    Some((types_len, ca_count))
}

fn parse_raw_http_response(raw: &[u8]) -> Option<RawHttpResponse> {
    let head_bytes = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| &raw[..pos])
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|pos| &raw[..pos])
        })
        .unwrap_or(raw);
    let head_text = std::str::from_utf8(head_bytes).ok()?;
    let mut lines = head_text.lines();
    let first_line = lines.next()?.trim_end_matches('\r');
    let mut parts = first_line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code_str = parts.next()?;
    let status_code = code_str.parse::<u16>().ok()?;
    let reason = parts.next().unwrap_or("").trim();
    let status_line = if reason.is_empty() {
        code_str.to_owned()
    } else {
        format!("{code_str} {reason}")
    };

    let mut header_order = Vec::new();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut content_length = None;
    let mut content_type = None;

    for line in lines.take(64) {
        let line = line.trim_end_matches('\r');
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let normalized = name.trim().to_ascii_lowercase();
        if normalized.is_empty()
            || normalized.len() > 128
            || !normalized
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            continue;
        }
        let val = value.trim();
        header_order.push(normalized.clone());
        if normalized == "content-length" && content_length.is_none() {
            content_length = val.parse::<u64>().ok();
        }
        if normalized == "content-type" && content_type.is_none() {
            content_type = val
                .split(';')
                .next()
                .map(|mime| mime.trim().to_ascii_lowercase())
                .filter(|mime| !mime.is_empty());
        }
        // Never persist Set-Cookie values in active probe results.
        if normalized == "set-cookie" {
            continue;
        }
        if val.len() <= 512 {
            let entry = headers.entry(normalized).or_default();
            if entry.len() < 4 {
                entry.push(val.to_owned());
            }
        }
    }

    Some(RawHttpResponse {
        status_code,
        status_line,
        header_order,
        headers,
        content_length,
        content_type,
    })
}

fn is_enabled(config: &ServiceDetectionConfig) -> bool {
    // Global/remote disable cannot be bypassed by per-task options; per-task opt-out still works.
    config.c2_probe.enabled && config.probe_options.c2_active_probe != Some(false)
}

fn is_common_public_ca(issuer_dn: &str) -> bool {
    let lower = issuer_dn.to_ascii_lowercase();
    [
        "let's encrypt",
        "isrg",
        "cloudflare",
        "google trust services",
        "digicert",
        "sectigo",
        "globalsign",
        "zerossl",
        "amazon",
        "entrust",
        "godaddy",
        "go daddy",
        "comodo",
        "buypass",
        "actalis",
        "geotrust",
        "rapidssl",
        "thawte",
        "starfield",
        "usertrust",
        "identrust",
    ]
    .iter()
    .any(|ca| lower.contains(ca))
}

fn format_http_host(address: SocketAddr, sni: &str) -> String {
    if !sni.is_empty() {
        if sni.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{sni}]")
        } else {
            sni.to_owned()
        }
    } else {
        match address.ip() {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        }
    }
}

fn select_probes(service: &ServiceObservation, c2: &C2ProbeConfig) -> Vec<C2ProbeKind> {
    if service.protocol != "tcp" || service.port == 0 {
        return Vec::new();
    }
    let Some(data) = service.data.as_ref().filter(|d| d["schema_version"] == 2) else {
        return Vec::new();
    };
    let Some(evidence) = data["evidence"].as_array() else {
        return Vec::new();
    };

    let mut has_tls = false;
    let mut tls_failed_or_private_ecdsa_or_mtls = false;
    let mut has_http_404 = false;
    let mut has_https_404 = false;
    let mut has_suspicious_https = false;
    let mut seen_standard_https = false;
    let mut existing_modules = HashSet::new();

    for item in evidence.iter().take(64) {
        let module = item["module"].as_str().unwrap_or_default();
        existing_modules.insert(module);
        let status = item["status"].as_str().unwrap_or_default();
        let result = &item["result"];

        let tls = match module {
            "tls" => result
                .get("tls")
                .or_else(|| result.get("handshake_log").map(|_| result)),
            "https" => result["redirect_response_chain"]
                .as_array()
                .and_then(|c| c.first())
                .unwrap_or(&result["response"])
                .pointer("/request/tls_log"),
            _ => None,
        };
        if let Some(tls) = tls
            && tls.get("handshake_log").is_some_and(|h| {
                ["server_hello", "server_certificates", "certificate_request"]
                    .iter()
                    .any(|key| {
                        let value = &h[*key];
                        value.as_object().is_some_and(|o| !o.is_empty())
                            || value.as_array().is_some_and(|a| !a.is_empty())
                    })
            })
        {
            has_tls = true;
            if status != "success"
                || tls
                    .pointer("/handshake_log/certificate_request")
                    .is_some_and(|v| !v.is_null())
            {
                tls_failed_or_private_ecdsa_or_mtls = true;
            }
            if let Some(leaf) = tls
                .pointer("/handshake_log/server_certificates/certificate/parsed")
                .or_else(|| tls.pointer("/handshake_log/server_certificates/0/certificate/parsed"))
            {
                let sig = leaf
                    .pointer("/signature/signature_algorithm/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let issuer_dn = leaf["issuer_dn"].as_str().unwrap_or_default();
                let issuer_empty = issuer_dn.is_empty();
                let self_signed = leaf
                    .pointer("/signature/self_signed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if issuer_empty
                    || self_signed
                    || (sig.contains("ecdsa") && !is_common_public_ca(issuer_dn))
                {
                    tls_failed_or_private_ecdsa_or_mtls = true;
                }
            }
        }

        if matches!(module, "http" | "https") {
            let response = result["redirect_response_chain"]
                .as_array()
                .and_then(|c| c.first())
                .unwrap_or(&result["response"]);
            let code = response["status_code"].as_u64();
            if code == Some(404) {
                let len = response["content_length"].as_u64();
                let len_small = len.is_none_or(|n| n <= 64);
                let body_small = response["body"]
                    .as_str()
                    .is_none_or(|b| b.trim().is_empty() || b.len() <= 64);
                if len == Some(0) || (len_small && body_small) {
                    if module == "https" {
                        has_https_404 = true;
                    } else {
                        has_http_404 = true;
                    }
                }
            }
            if module == "https" {
                if matches!(code, Some(400 | 404 | 405)) || code.is_none() {
                    has_suspicious_https = true;
                } else if matches!(code, Some(200 | 301 | 302 | 303 | 307 | 308 | 401 | 403)) {
                    seen_standard_https = true;
                }
            }
        }
    }

    let mut planned = Vec::new();
    if has_tls
        && (has_suspicious_https || !seen_standard_https)
        && c2.allows_probe("havoc_ws")
        && !existing_modules.contains("c2_havoc_ws")
    {
        planned.push(C2ProbeKind::HavocWs);
    }
    if (has_https_404 || has_http_404)
        && c2.allows_probe("cobalt_strike_http_404")
        && !existing_modules.contains("c2_cobalt_http")
    {
        planned.push(C2ProbeKind::CobaltStrikeHttp404 {
            use_tls: has_https_404,
        });
    }
    if has_tls
        && tls_failed_or_private_ecdsa_or_mtls
        && c2.allows_probe("sliver_mtls_probe")
        && !existing_modules.contains("c2_sliver_mtls")
    {
        planned.push(C2ProbeKind::SliverMtls);
    }
    planned
}

async fn open_tls(
    address: SocketAddr,
    sni: &str,
) -> Result<tokio_openssl::SslStream<TcpStream>, &'static str> {
    let connector = INSECURE_TLS_CONNECTOR
        .as_ref()
        .ok_or("tls_connector_unavailable")?;
    let mut cfg = connector.configure().map_err(|_| "tls_config_error")?;
    cfg.set_verify_hostname(false);
    let use_sni = !sni.is_empty() && sni.parse::<IpAddr>().is_err();
    cfg.set_use_server_name_indication(use_sni);
    let ssl = cfg
        .into_ssl(if use_sni { sni } else { "" })
        .map_err(|_| "tls_ssl_error")?;
    let stream = TcpStream::connect(address)
        .await
        .map_err(|_| "connect_error")?;
    let mut tls = tokio_openssl::SslStream::new(ssl, stream).map_err(|_| "tls_stream_error")?;
    Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|_| "tls_handshake_error")?;
    Ok(tls)
}

async fn exchange_http<S>(stream: &mut S, request: &[u8]) -> Result<RawHttpResponse, &'static str>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request).await.map_err(|_| "write_error")?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while buf.len() < MAX_HTTP_RESPONSE_BYTES {
        let limit = (MAX_HTTP_RESPONSE_BYTES - buf.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..limit])
            .await
            .map_err(|_| "read_error")?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
            break;
        }
    }
    if buf.is_empty() {
        return Err("empty_response");
    }
    parse_raw_http_response(&buf).ok_or("malformed_http")
}

async fn run_havoc_ws(address: SocketAddr, sni: &str) -> Result<Value, &'static str> {
    let mut key_bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut key_bytes)
        .map_err(|_| "rng_error")?;
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let host = format_http_host(address, sni);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut tls = open_tls(address, sni).await?;
    let resp = exchange_http(&mut tls, request.as_bytes()).await?;
    let has_havoc_header = ["x-havoc", "x-ishavocframework"].iter().any(|h| {
        resp.headers
            .get(*h)
            .is_some_and(|vals| vals.iter().any(|v| v.eq_ignore_ascii_case("true")))
    });
    let confirmation = if has_havoc_header {
        "havoc_header_observed"
    } else if resp.status_code == 101 {
        "websocket_upgrade_accepted"
    } else {
        "http_response_observed"
    };
    Ok(json!({
        "active_probe": true,
        "read_only": true,
        "sni": sni,
        "http_host": host,
        "status_code": resp.status_code,
        "status_line": resp.status_line,
        "header_order": resp.header_order,
        "headers": resp.headers,
        "confirmation": confirmation,
        "observed_at": chrono::Utc::now().timestamp_millis(),
    }))
}

async fn run_cobalt_http_404(
    address: SocketAddr,
    sni: &str,
    use_tls: bool,
) -> Result<Value, &'static str> {
    let host = format_http_host(address, sni);
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let resp = if use_tls {
        let mut tls = open_tls(address, sni).await?;
        exchange_http(&mut tls, request.as_bytes()).await?
    } else {
        let mut stream = TcpStream::connect(address)
            .await
            .map_err(|_| "connect_error")?;
        exchange_http(&mut stream, request.as_bytes()).await?
    };
    let nanohttpd_profile = resp.status_code == 404
        && resp.content_length == Some(0)
        && resp.content_type.as_deref() == Some("text/plain")
        && resp.header_order == ["date", "content-type", "content-length"]
        && !resp.headers.contains_key("server");
    Ok(json!({
        "active_probe": true,
        "read_only": true,
        "tls": use_tls,
        "sni": use_tls.then_some(sni),
        "http_host": host,
        "status_code": resp.status_code,
        "status_line": resp.status_line,
        "content_length": resp.content_length,
        "content_type": resp.content_type,
        "header_order": resp.header_order,
        "headers": resp.headers,
        "confirmation": if nanohttpd_profile { "nanohttpd_404_wire_profile" } else { "wire_http_404_observed" },
        "observed_at": chrono::Utc::now().timestamp_millis(),
    }))
}

async fn run_sliver_mtls_probe(address: SocketAddr, sni: &str) -> Result<Value, &'static str> {
    let probes = netfp::generate_jarm_probes(sni).map_err(|_| "invalid_sni")?;
    let hello = probes.first().ok_or("probe_generation_failed")?;
    let mut stream = TcpStream::connect(address)
        .await
        .map_err(|_| "connect_error")?;
    stream.write_all(hello).await.map_err(|_| "write_error")?;

    let mut handshake_bytes = Vec::new();
    let mut total = 0usize;
    loop {
        let mut header = [0u8; 5];
        let n = stream
            .read(&mut header[..1])
            .await
            .map_err(|_| "read_error")?;
        if n == 0 {
            break;
        }
        stream
            .read_exact(&mut header[1..])
            .await
            .map_err(|_| "truncated")?;
        let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
        total += 5 + size;
        if size > 16_384 || total > MAX_TLS_HANDSHAKE_BYTES {
            break;
        }
        let mut payload = vec![0u8; size];
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|_| "truncated")?;
        if header[0] == 21 {
            // TLS Alert
            break;
        }
        if header[0] != 22 {
            break;
        }
        handshake_bytes.extend_from_slice(&payload);
        // Stop once we see ServerHelloDone (type 14) at the end of a message boundary.
        let mut pos = 0usize;
        let mut done = false;
        while pos + 4 <= handshake_bytes.len() {
            let msg_type = handshake_bytes[pos];
            let msg_len = ((usize::from(handshake_bytes[pos + 1])) << 16)
                | ((usize::from(handshake_bytes[pos + 2])) << 8)
                | usize::from(handshake_bytes[pos + 3]);
            pos += 4;
            if pos.saturating_add(msg_len) > handshake_bytes.len() {
                break;
            }
            pos += msg_len;
            if msg_type == 14 {
                done = true;
                break;
            }
        }
        if done {
            break;
        }
    }
    if handshake_bytes.is_empty() {
        return Err("no_tls_handshake");
    }
    let obs = parse_tls_handshake_messages(&handshake_bytes);
    let confirmation = if obs.certificate_request && obs.cert_authorities_count == 0 {
        "mtls_empty_ca_request"
    } else if obs.certificate_request {
        "mtls_certificate_request"
    } else if obs.server_hello.is_some() {
        "tls_server_hello_observed"
    } else {
        "tls_handshake_partial"
    };
    let mut result = json!({
        "active_probe": true,
        "read_only": true,
        "sni": sni,
        "certificate_request": obs.certificate_request,
        "cert_types_count": obs.cert_types_count,
        "cert_authorities_count": obs.cert_authorities_count,
        "confirmation": confirmation,
        "observed_at": chrono::Utc::now().timestamp_millis(),
    });
    if let Some(sh) = obs.server_hello {
        result["tls_version"] = json!(sh.version);
        result["cipher_suite"] = json!(sh.cipher_suite);
        result["extension_ids"] = json!(sh.extension_ids);
        result["ja3s"] = json!(sh.ja3s);
    }
    Ok(result)
}

async fn execute_probe(
    kind: C2ProbeKind,
    address: SocketAddr,
    sni: String,
    timeout_seconds: u64,
    deadline: Instant,
    pacing: Arc<Mutex<Instant>>,
    rate: u32,
) -> Value {
    let mut next = pacing.lock().await;
    if *next >= deadline {
        return json!({
            "module": kind.module_name(),
            "role": "c2_active_probe",
            "status": "timeout",
            "error": "stage_deadline"
        });
    }
    sleep_until(*next).await;
    if Instant::now() >= deadline {
        return json!({
            "module": kind.module_name(),
            "role": "c2_active_probe",
            "status": "timeout",
            "error": "stage_deadline"
        });
    }
    *next = Instant::now() + Duration::from_secs_f64(1.0 / f64::from(rate.max(1)));
    drop(next);

    let probe_deadline = deadline.min(Instant::now() + Duration::from_secs(timeout_seconds));
    let outcome = match kind {
        C2ProbeKind::HavocWs => timeout_at(probe_deadline, run_havoc_ws(address, &sni)).await,
        C2ProbeKind::CobaltStrikeHttp404 { use_tls } => {
            timeout_at(probe_deadline, run_cobalt_http_404(address, &sni, use_tls)).await
        }
        C2ProbeKind::SliverMtls => {
            timeout_at(probe_deadline, run_sliver_mtls_probe(address, &sni)).await
        }
    };
    match outcome {
        Ok(Ok(result)) => json!({
            "module": kind.module_name(),
            "role": "c2_active_probe",
            "status": "success",
            "result": result,
        }),
        Ok(Err(reason)) => json!({
            "module": kind.module_name(),
            "role": "c2_active_probe",
            "status": "error",
            "error": reason,
        }),
        Err(_) => json!({
            "module": kind.module_name(),
            "role": "c2_active_probe",
            "status": "timeout",
            "error": "probe_timeout",
        }),
    }
}

pub(crate) async fn enrich_block(
    config: &ServiceDetectionConfig,
    block: &mut [ServiceObservation],
    deadline: Instant,
    cancel: &AtomicBool,
    pacing: &mut HashMap<String, Instant>,
    byte_budget: usize,
) -> usize {
    enrich_block_with_domains(config, block, &[], deadline, cancel, pacing, byte_budget).await
}

pub(crate) async fn enrich_block_with_domains(
    config: &ServiceDetectionConfig,
    block: &mut [ServiceObservation],
    domains: &[Option<String>],
    deadline: Instant,
    cancel: &AtomicBool,
    pacing: &mut HashMap<String, Instant>,
    byte_budget: usize,
) -> usize {
    if !is_enabled(config)
        || config.c2_probe.validate().is_err()
        || config.probe_options.validate().is_err()
        || cancel.load(Ordering::Relaxed)
    {
        return 0;
    }
    let deadline = if config.c2_probe.max_stage_seconds == 0 {
        deadline
    } else {
        deadline.min(Instant::now() + Duration::from_secs(config.c2_probe.max_stage_seconds))
    };
    // Protect against FD / socket exhaustion when concurrency == 0 ("unlimited")
    // by capping concurrent active probes to the scanner's sender budget (at most 32).
    let concurrency_limit = if config.c2_probe.concurrency == 0 {
        (config.senders as usize).clamp(1, 32)
    } else {
        config.c2_probe.concurrency
    };
    let mut seen = HashSet::new();
    let mut pending = VecDeque::new();
    for (index, service) in block.iter().enumerate() {
        let Ok(ip) = service.ip.parse::<IpAddr>() else {
            continue;
        };
        let sni = domains
            .get(index)
            .and_then(Option::as_ref)
            .cloned()
            .or_else(|| config.probe_options.server_name.clone())
            .unwrap_or_else(|| ip.to_string());
        for kind in select_probes(service, &config.c2_probe) {
            if seen.insert((ip, service.port, sni.clone(), kind.config_name())) {
                pending.push_back((index, SocketAddr::new(ip, service.port), sni.clone(), kind));
            }
        }
    }
    if pending.is_empty() {
        return 0;
    }

    let mut schedules = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut added = 0usize;
    let mut reserved = 0usize;
    loop {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        while tasks.len() < concurrency_limit && !pending.is_empty() {
            if added
                .saturating_add(reserved)
                .saturating_add(MAX_EVIDENCE_BYTES)
                > byte_budget
            {
                if tasks.is_empty() {
                    pending.clear();
                }
                break;
            }
            let (index, address, sni, kind) = pending.pop_front().unwrap();
            let ip = address.ip().to_string();
            let schedule = schedules
                .entry(ip.clone())
                .or_insert_with(|| {
                    Arc::new(Mutex::new(
                        pacing.get(&ip).copied().unwrap_or_else(Instant::now),
                    ))
                })
                .clone();
            let timeout_seconds = config.c2_probe.probe_timeout_seconds;
            let rate = config.server_rate_limit;
            reserved += MAX_EVIDENCE_BYTES;
            tasks.spawn(async move {
                (
                    index,
                    execute_probe(
                        kind,
                        address,
                        sni,
                        timeout_seconds,
                        deadline,
                        schedule,
                        rate,
                    )
                    .await,
                )
            });
        }
        if tasks.is_empty() {
            break;
        }
        tokio::select! {
            result = tasks.join_next() => {
                reserved = reserved.saturating_sub(MAX_EVIDENCE_BYTES);
                if let Some(Ok((index, evidence))) = result {
                    let bytes = serde_json::to_vec(&evidence)
                        .map_or(MAX_EVIDENCE_BYTES + 1, |b| b.len() + 1);
                    if bytes <= MAX_EVIDENCE_BYTES
                        && let Some(entries) = block[index]
                            .data
                            .as_mut()
                            .and_then(|d| d["evidence"].as_array_mut())
                    {
                        entries.push(evidence);
                        added += bytes;
                    }
                }
            }
            _ = sleep(Duration::from_millis(25)) => {}
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    for (ip, schedule) in schedules {
        pacing.insert(ip, *schedule.lock().await);
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn enabled_config() -> ServiceDetectionConfig {
        let mut config = ServiceDetectionConfig::default();
        config.c2_probe.enabled = true;
        config.server_rate_limit = 1000;
        config
    }

    #[test]
    fn parses_bsd_ja3s_and_certificate_request_from_raw_tls_handshake() {
        // Build ServerHello (TLS 1.2 0x0303, cipher 0xc02f, extensions [0xff01, 0x0017])
        // followed by CertificateRequest with 0 CAs and ServerHelloDone.
        let mut sh = vec![0x03, 0x03];
        sh.extend_from_slice(&[0xaa; 32]); // random
        sh.push(0); // session_id_len
        sh.extend_from_slice(&[0xc0, 0x2f]); // cipher 49199
        sh.push(0); // compression
        let exts = [0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00];
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);

        let mut handshake = vec![2, 0, 0, sh.len() as u8];
        handshake.extend_from_slice(&sh);
        // CertificateRequest (type 13): 1 cert type (64=ecdsa_sign), 2 sig alg bytes, 0 CA bytes
        let cert_req = [1u8, 64, 0, 2, 4, 3, 0, 0];
        handshake.extend_from_slice(&[13, 0, 0, cert_req.len() as u8]);
        handshake.extend_from_slice(&cert_req);
        // ServerHelloDone (type 14, len 0)
        handshake.extend_from_slice(&[14, 0, 0, 0]);

        let obs = parse_tls_handshake_messages(&handshake);
        let summary = obs.server_hello.unwrap();
        assert_eq!(summary.version, 771);
        assert_eq!(summary.cipher_suite, 49199);
        assert_eq!(summary.extension_ids, vec![65281, 23]);
        assert_eq!(
            summary.ja3s,
            hex::encode(Md5::digest(b"771,49199,65281-23"))
        );
        assert!(obs.certificate_request);
        assert_eq!(obs.cert_types_count, 1);
        assert_eq!(obs.cert_authorities_count, 0);
    }

    #[test]
    fn parses_raw_http_header_order_and_omits_set_cookie_values() {
        let raw = b"HTTP/1.1 404 Not Found\r\nDate: Wed, 01 Jan 2025 00:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nSet-Cookie: sid=SECRET_VALUE\r\n\r\n";
        let parsed = parse_raw_http_response(raw).unwrap();
        assert_eq!(parsed.status_code, 404);
        assert_eq!(parsed.status_line, "404 Not Found");
        assert_eq!(
            parsed.header_order,
            vec!["date", "content-type", "content-length", "set-cookie"]
        );
        assert_eq!(parsed.content_length, Some(0));
        assert_eq!(parsed.content_type.as_deref(), Some("text/plain"));
        assert!(!parsed.headers.contains_key("set-cookie"));
    }

    #[tokio::test]
    async fn enabled_by_default_with_unlimited_bounds_and_per_task_opt_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut block = vec![ServiceObservation {
            ip: addr.ip().to_string(),
            port: addr.port(),
            protocol: "tcp".into(),
            service: Some("http".into()),
            banner: None,
            source: "zgrab2".into(),
            observed_at: 100,
            data: Some(
                json!({"schema_version":2,"evidence":[{"module":"http","status":"success","result":{
                    "response":{"status_code":404,"content_length":0,"body":""}
                }}]}),
            ),
        }];
        let default_cfg = ServiceDetectionConfig::default();
        assert!(default_cfg.c2_probe.enabled);
        assert_eq!(default_cfg.c2_probe.concurrency, 0);
        assert_eq!(default_cfg.c2_probe.max_stage_seconds, 0);

        // Explicit per-task opt-out prevents connecting even when default enabled.
        let mut opt_out_cfg = default_cfg.clone();
        opt_out_cfg.probe_options.c2_active_probe = Some(false);
        assert_eq!(
            enrich_block(
                &opt_out_cfg,
                &mut block,
                Instant::now() + Duration::from_secs(2),
                &AtomicBool::new(false),
                &mut HashMap::new(),
                8192
            )
            .await,
            0
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );

        // Default config (enabled=true, concurrency=0, max_stage_seconds=0) triggers read-only probe.
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 256];
            let n = sock.read(&mut req).await.unwrap();
            assert!(
                std::str::from_utf8(&req[..n])
                    .unwrap()
                    .starts_with("GET / HTTP/1.1\r\n")
            );
            sock.write_all(
                b"HTTP/1.1 404 Not Found\r\nDate: Wed, 01 Jan 2025 00:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let run_cfg = ServiceDetectionConfig {
            server_rate_limit: 1000,
            ..Default::default()
        };
        let bytes = enrich_block(
            &run_cfg,
            &mut block,
            Instant::now() + Duration::from_secs(3),
            &AtomicBool::new(false),
            &mut HashMap::new(),
            8192,
        )
        .await;
        server.await.unwrap();
        assert!(bytes > 0);
        let ev = &block[0].data.as_ref().unwrap()["evidence"][1];
        assert_eq!(ev["module"], "c2_cobalt_http");
        assert_eq!(ev["role"], "c2_active_probe");
        assert_eq!(ev["status"], "success");
        assert_eq!(ev["result"]["confirmation"], "nanohttpd_404_wire_profile");
        assert_eq!(
            ev["result"]["header_order"],
            json!(["date", "content-type", "content-length"])
        );
    }

    #[tokio::test]
    async fn sliver_mtls_probe_captures_ja3s_and_empty_ca_certificate_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0u8; len];
            sock.read_exact(&mut body).await.unwrap();

            let mut sh = vec![0x03, 0x03];
            sh.extend_from_slice(&[0x11; 32]);
            sh.push(0);
            sh.extend_from_slice(&[0xc0, 0x2f]);
            sh.push(0);
            sh.extend_from_slice(&[0, 0]);
            let mut hs = vec![2, 0, 0, sh.len() as u8];
            hs.extend_from_slice(&sh);
            let cert_req = [1u8, 64, 0, 2, 4, 3, 0, 0];
            hs.extend_from_slice(&[13, 0, 0, cert_req.len() as u8]);
            hs.extend_from_slice(&cert_req);
            hs.extend_from_slice(&[14, 0, 0, 0]);

            let mut record = vec![22, 3, 3];
            record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            record.extend_from_slice(&hs);
            sock.write_all(&record).await.unwrap();
        });

        let mut cfg = enabled_config();
        cfg.c2_probe.probes = vec!["sliver_mtls_probe".into()];
        let mut block = vec![ServiceObservation {
            ip: addr.ip().to_string(),
            port: addr.port(),
            protocol: "tcp".into(),
            service: Some("tls".into()),
            banner: None,
            source: "zgrab2".into(),
            observed_at: 100,
            data: Some(
                json!({"schema_version":2,"evidence":[{"module":"tls","status":"tls-error","result":{
                    "handshake_log":{"server_hello":{"version":{"name":"TLSv1.2"}}}
                }}]}),
            ),
        }];
        let bytes = enrich_block(
            &cfg,
            &mut block,
            Instant::now() + Duration::from_secs(3),
            &AtomicBool::new(false),
            &mut HashMap::new(),
            8192,
        )
        .await;
        server.await.unwrap();
        assert!(bytes > 0);
        let ev = &block[0].data.as_ref().unwrap()["evidence"][1];
        assert_eq!(ev["module"], "c2_sliver_mtls");
        assert_eq!(ev["result"]["certificate_request"], true);
        assert_eq!(ev["result"]["cert_authorities_count"], 0);
        assert_eq!(ev["result"]["confirmation"], "mtls_empty_ca_request");
        assert_eq!(
            ev["result"]["ja3s"],
            hex::encode(Md5::digest(b"771,49199,"))
        );
    }

    #[test]
    fn rejects_hello_retry_request_and_truncated_extensions_for_ja3s() {
        let mut hrr = vec![0x03, 0x03];
        hrr.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        hrr.push(0);
        hrr.extend_from_slice(&[0x13, 0x01, 0x00]);
        assert!(parse_server_hello_body(&hrr).is_none());

        let mut truncated = vec![0x03, 0x03];
        truncated.extend_from_slice(&[0x22; 32]);
        truncated.push(0);
        truncated.extend_from_slice(&[0xc0, 0x2f, 0x00]);
        // Claims 10 bytes of extensions, only 4 provided.
        truncated.extend_from_slice(&[0x00, 0x0a, 0x00, 0x17, 0x00, 0x00]);
        assert!(parse_server_hello_body(&truncated).is_none());
    }

    #[test]
    fn parses_tls11_certificate_request_without_signature_algorithms() {
        // TLS 1.1 CertificateRequest: 1 cert type (64), then directly CA list with 1 DN ("abc").
        let cert_req = [1u8, 64, 0, 5, 0, 3, b'a', b'b', b'c'];
        let parsed = parse_certificate_request_body(&cert_req, Some(0x0302)).unwrap();
        assert_eq!(parsed, (1, 1));
    }

    #[test]
    fn select_probes_filters_public_ca_standard_https_and_large_truncated_404() {
        let c2 = C2ProbeConfig::default();
        let make_service = |evidence: Value| ServiceObservation {
            ip: "192.0.2.1".into(),
            port: 443,
            protocol: "tcp".into(),
            service: Some("https".into()),
            banner: None,
            source: "zgrab2".into(),
            observed_at: 1,
            data: Some(json!({"schema_version": 2, "evidence": evidence})),
        };

        // Public Let's Encrypt ECDSA cert + HTTPS 301 redirect: should trigger neither Sliver nor Havoc.
        let public_web = make_service(json!([{
            "module": "https",
            "status": "success",
            "result": {
                "response": {
                    "status_code": 301,
                    "request": {
                        "tls_log": {
                            "handshake_log": {
                                "server_hello": {"version": {"name": "TLSv1.3"}},
                                "server_certificates": {
                                    "certificate": {
                                        "parsed": {
                                            "issuer_dn": "C=US, O=Let's Encrypt, CN=E5",
                                            "signature": {
                                                "self_signed": false,
                                                "signature_algorithm": {"name": "ECDSA-SHA384"}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }]));
        assert!(select_probes(&public_web, &c2).is_empty());

        // Large 404 whose body was omitted/truncated: must not trigger CobaltStrikeHttp404.
        let large_404 = make_service(json!([{
            "module": "http",
            "status": "success",
            "result": {
                "response": {"status_code": 404, "content_length": 4096}
            }
        }]));
        assert!(select_probes(&large_404, &c2).is_empty());

        // Disabled global c2_probe cannot be bypassed by per-task c2_active_probe=true.
        let mut disabled = ServiceDetectionConfig::default();
        disabled.c2_probe.enabled = false;
        disabled.probe_options.c2_active_probe = Some(true);
        assert!(!is_enabled(&disabled));

        // IPv6 host header formatting wraps literal IPv6 in brackets.
        let v6_addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(format_http_host(v6_addr, ""), "[2001:db8::1]");
        assert_eq!(format_http_host(v6_addr, "2001:db8::1"), "[2001:db8::1]");
        assert_eq!(format_http_host(v6_addr, "c2.example"), "c2.example");
    }

    #[tokio::test]
    async fn budget_reservation_waits_for_inflight_instead_of_clearing_pending() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 256];
                let _ = sock.read(&mut req).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nDate: Wed, 01 Jan 2025 00:00:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let make_obs = || ServiceObservation {
            ip: addr.ip().to_string(),
            port: addr.port(),
            protocol: "tcp".into(),
            service: Some("http".into()),
            banner: None,
            source: "zgrab2".into(),
            observed_at: 100,
            data: Some(json!({
                "schema_version": 2,
                "evidence": [{"module": "http", "status": "success", "result": {
                    "response": {"status_code": 404, "content_length": 0, "body": ""}
                }}]
            })),
        };
        let mut block = vec![make_obs(), make_obs()];
        let domains = vec![Some("a.example".into()), Some("b.example".into())];
        let cfg = enabled_config();
        // Budget fits 1 reservation (4096B) at a time, but easily holds 2 actual results (~500B each).
        let bytes = enrich_block_with_domains(
            &cfg,
            &mut block,
            &domains,
            Instant::now() + Duration::from_secs(3),
            &AtomicBool::new(false),
            &mut HashMap::new(),
            5000,
        )
        .await;
        server.await.unwrap();
        assert!(bytes > 0);
        assert_eq!(
            block[0].data.as_ref().unwrap()["evidence"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            block[1].data.as_ref().unwrap()["evidence"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
