//! Minimal application confirmation for explicitly selected TCP inventory protocols.
use crate::scan::detection::ProbeKind;
use serde_json::{Value, json};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid inventory protocol response",
    )
}

pub(super) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    probe: ProbeKind,
    limit: usize,
) -> io::Result<Value> {
    let limit = limit.min(8192);
    match probe {
        ProbeKind::Ldap | ProbeKind::Ldaps => ldap(stream, limit).await,
        ProbeKind::Amqp | ProbeKind::Amqps => amqp(stream, limit).await,
        ProbeKind::Mssql => tds(stream, limit).await,
        ProbeKind::Rpcbind => rpcbind(stream, limit).await,
        ProbeKind::Nats => nats(stream, limit).await,
        ProbeKind::Socks5 => socks5(stream, limit).await,
        ProbeKind::Rtsp => rtsp(stream, limit).await,
        ProbeKind::Kafka => kafka(stream, limit).await,
        ProbeKind::Cassandra => cassandra(stream, limit).await,
        ProbeKind::ClickhouseNative => clickhouse_native(stream, limit).await,
        ProbeKind::Rsync => rsync(stream, limit).await,
        _ => Err(invalid()),
    }
}

pub(super) fn ber_value<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let [actual, length, tail @ ..] = *input else {
        return None;
    };
    if *actual != tag {
        return None;
    }
    let (length, tail) = match *length {
        0..=127 => (usize::from(*length), tail),
        0x81 => (usize::from(*tail.first()?), tail.get(1..)?),
        0x82 => (
            usize::from(u16::from_be_bytes(tail.get(..2)?.try_into().ok()?)),
            tail.get(2..)?,
        ),
        _ => return None,
    };
    let (value, tail) = tail.split_at_checked(length)?;
    *input = tail;
    Some(value)
}

async fn ldap<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let mut message_id = [0; 4];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut message_id)
        .map_err(|_| io::Error::other("platform random source unavailable"))?;
    message_id[0] = (message_id[0] & 0x3f) | 0x40;
    // LDAPv3 Root DSE base search, limited to one entry and no attributes (1.1).
    let mut search = vec![0x30, 45, 0x02, 4];
    search.extend_from_slice(&message_id);
    search.extend_from_slice(&[
        0x63, 37, 0x04, 0, 0x0a, 1, 0, 0x0a, 1, 0, 0x02, 1, 1, 0x02, 1, 2, 0x01, 1, 0xff, 0x87, 11,
    ]);
    search.extend_from_slice(b"objectClass");
    search.extend_from_slice(&[0x30, 5, 0x04, 3, b'1', b'.', b'1']);
    stream.write_all(&search).await?;

    for index in 0..2 {
        if stream.read_u8().await? != 0x30 {
            return Err(invalid());
        }
        let length = match stream.read_u8().await? {
            length @ 0..=127 => usize::from(length),
            0x81 => usize::from(stream.read_u8().await?),
            0x82 => usize::from(stream.read_u16().await?),
            _ => return Err(invalid()),
        };
        if !(8..=limit).contains(&length) {
            return Err(invalid());
        }
        let mut frame = vec![0; length];
        stream.read_exact(&mut frame).await?;
        let mut frame = frame.as_slice();
        if ber_value(&mut frame, 0x02) != Some(&message_id) {
            return Err(invalid());
        }
        if index == 0 && frame.first() == Some(&0x64) {
            let mut entry = ber_value(&mut frame, 0x64).ok_or_else(invalid)?;
            ber_value(&mut entry, 0x04).ok_or_else(invalid)?;
            ber_value(&mut entry, 0x30).ok_or_else(invalid)?;
            if !entry.is_empty() || !ldap_controls_valid(frame) {
                return Err(invalid());
            }
            continue;
        }
        let mut result = ber_value(&mut frame, 0x65).ok_or_else(invalid)?;
        let Some([code @ 0..=127]) = ber_value(&mut result, 0x0a) else {
            return Err(invalid());
        };
        ber_value(&mut result, 0x04).ok_or_else(invalid)?;
        ber_value(&mut result, 0x04).ok_or_else(invalid)?;
        if result.first() == Some(&0xa3) {
            ber_value(&mut result, 0xa3).ok_or_else(invalid)?;
        }
        if !result.is_empty() || !ldap_controls_valid(frame) {
            return Err(invalid());
        }
        return Ok(json!({"confirmation":"root_dse_search_done","result_code":code}));
    }
    Err(invalid())
}

fn ldap_controls_valid(mut frame: &[u8]) -> bool {
    frame.is_empty() || (ber_value(&mut frame, 0xa0).is_some() && frame.is_empty())
}

fn amqp_field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, tail) = input.split_at_checked(4)?;
    let size = u32::from_be_bytes(size.try_into().ok()?) as usize;
    let (value, tail) = tail.split_at_checked(size)?;
    *input = tail;
    Some(value)
}

async fn amqp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    // Stop at Connection.Start, before authentication or opening a channel.
    stream.write_all(b"AMQP\0\0\x09\x01").await?;
    if stream.read_u8().await? != 1 || stream.read_u16().await? != 0 {
        return Err(invalid());
    }
    let length = stream.read_u32().await? as usize;
    if !(18..=limit).contains(&length) {
        return Err(invalid());
    }
    let mut frame = vec![0; length];
    stream.read_exact(&mut frame).await?;
    if stream.read_u8().await? != 0xce {
        return Err(invalid());
    }
    let mut fields = frame
        .strip_prefix(&[0, 10, 0, 10, 0, 9])
        .ok_or_else(invalid)?;
    amqp_field(&mut fields).ok_or_else(invalid)?;
    for _ in 0..2 {
        let list = amqp_field(&mut fields).ok_or_else(invalid)?;
        if !list.iter().any(u8::is_ascii_graphic)
            || !list.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return Err(invalid());
        }
    }
    if !fields.is_empty() {
        return Err(invalid());
    }
    Ok(json!({"confirmation":"connection_start","protocol_version":"0-9-1"}))
}

async fn tds<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, limit: usize) -> io::Result<Value> {
    // Ask for PRELOGIN negotiation only. The options contain no host or login identifiers.
    let prelogin = [
        0x12, 1, 0, 26, 0, 0, 1, 0, // TDS header
        0, 0, 11, 0, 6, // VERSION
        1, 0, 17, 0, 1, 0xff, // ENCRYPTION and option terminator
        0, 0, 0, 0, 0, 0, 0, // option values
    ];
    stream.write_all(&prelogin).await?;
    let mut payload = Vec::new();
    for _ in 0..32 {
        let mut header = [0; 8];
        stream.read_exact(&mut header).await?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if header[0] != 4 || header[1] > 1 || length <= header.len() || header[7] != 0 {
            return Err(invalid());
        }
        let end = payload.len() + length - header.len();
        if end > limit {
            return Err(invalid());
        }
        let start = payload.len();
        payload.resize(end, 0);
        stream.read_exact(&mut payload[start..]).await?;
        if header[1] == 1 {
            return tds_prelogin(&payload).ok_or_else(invalid);
        }
    }
    Err(invalid())
}

fn tds_prelogin(payload: &[u8]) -> Option<Value> {
    let mut options = Vec::new();
    let mut tail = payload;
    while tail.first().copied()? != 0xff {
        let [token, start_hi, start_lo, size_hi, size_lo, rest @ ..] = tail else {
            return None;
        };
        let start = usize::from(u16::from_be_bytes([*start_hi, *start_lo]));
        let end = start + usize::from(u16::from_be_bytes([*size_hi, *size_lo]));
        if options.len() >= 32 || options.iter().any(|(other, _)| other == token) {
            return None;
        }
        options.push((*token, start..end));
        tail = rest;
    }
    let table_end = payload.len() - tail.len() + 1;
    options.sort_unstable_by_key(|(_, range)| range.start);
    let mut previous_end = table_end;
    let mut version = false;
    let mut encryption = None;
    for (token, range) in options {
        if range.start < previous_end {
            return None;
        }
        previous_end = range.end;
        let value = payload.get(range)?;
        match (token, value) {
            (0, [_, _, _, _, _, _]) => version = true,
            (1, [mode @ 0..=3]) => encryption = Some(*mode),
            (0 | 1, _) => return None,
            _ => {}
        }
    }
    if !version {
        return None;
    }
    Some(json!({"confirmation":"tds_prelogin","encryption_mode":encryption?}))
}

async fn rpcbind<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let request = super::inventory_protocols::Request::rpcbind()?;
    stream
        .write_u32(0x8000_0000 | request.bytes.len() as u32)
        .await?;
    stream.write_all(&request.bytes).await?;

    let mut reply = [0; 24];
    if reply.len() > limit {
        return Err(invalid());
    }
    let mut offset = 0;
    loop {
        let marker = stream.read_u32().await?;
        let len = (marker & 0x7fff_ffff) as usize;
        if len == 0 || len > reply.len() - offset {
            return Err(invalid());
        }
        stream.read_exact(&mut reply[offset..offset + len]).await?;
        offset += len;
        if marker & 0x8000_0000 != 0 {
            return request.identify(&reply[..offset]).ok_or_else(invalid);
        }
    }
}

async fn read_line_bounded<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(max_bytes.min(512));
    let mut chunk = [0u8; 256];
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want]).await?;
        if n == 0 {
            break;
        }
        let prev_len = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = buf[prev_len..].iter().position(|&b| b == b'\n') {
            buf.truncate(prev_len + rel + 1);
            return if buf.ends_with(b"\r\n") {
                Ok(buf)
            } else {
                Err(invalid())
            };
        }
    }
    Err(invalid())
}

async fn nats<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let line = read_line_bounded(stream, limit.min(4096)).await?;
    let text = std::str::from_utf8(&line).map_err(|_| invalid())?;
    let json_text = text
        .strip_prefix("INFO ")
        .and_then(|s| s.strip_suffix("\r\n"))
        .ok_or_else(invalid)?;
    let info: Value = serde_json::from_str(json_text).map_err(|_| invalid())?;
    let obj = info.as_object().ok_or_else(invalid)?;
    let server_id = obj
        .get("server_id")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(invalid)?;
    let _ = server_id;
    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 64
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        })
        .ok_or_else(invalid)?;
    let proto = obj
        .get("proto")
        .and_then(Value::as_u64)
        .filter(|v| *v <= 10)
        .ok_or_else(invalid)?;
    let max_payload = obj
        .get("max_payload")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .ok_or_else(invalid)?;
    let _ = max_payload;
    Ok(json!({
        "confirmation": "server_info",
        "protocol_version": proto,
        "server_version": version
    }))
}

async fn socks5<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    _limit: usize,
) -> io::Result<Value> {
    // RFC 1928 method selection: version 5, 1 method (0x00 no auth). Never sends CONNECT.
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut reply = [0u8; 3];
    let first = stream.read(&mut reply).await?;
    let total = if first == 1 {
        1 + stream.read(&mut reply[1..]).await?
    } else {
        first
    };
    if total != 2 || reply[0] != 0x05 {
        return Err(invalid());
    }
    // RFC 1928 §3: only accept methods we offered (0x00) or 0xff (no acceptable methods).
    let auth_method = match reply[1] {
        0x00 => "no_auth",
        0xff => "no_acceptable_methods",
        _ => return Err(invalid()),
    };
    Ok(json!({
        "confirmation": "method_selection",
        "socks_version": 5,
        "auth_method": auth_method
    }))
}

async fn rtsp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let mut rand = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rand)
        .map_err(|_| io::Error::other("platform random source unavailable"))?;
    let cseq = (u16::from_be_bytes(rand) % 60_000) + 1;
    let request = format!("OPTIONS * RTSP/1.0\r\nCSeq: {cseq}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;

    let mut raw = Vec::with_capacity(512);
    let max_bytes = limit.min(4096);
    let mut chunk = [0u8; 256];
    while raw.len() < max_bytes {
        let want = (max_bytes - raw.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want]).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(invalid)?;
    let header_block = std::str::from_utf8(&raw[..header_end]).map_err(|_| invalid())?;
    let mut lines = header_block.split("\r\n");
    let status_line = lines.next().ok_or_else(invalid)?;
    let (rtsp_version, rest) = if let Some(rest) = status_line.strip_prefix("RTSP/1.0 ") {
        ("1.0", rest)
    } else if let Some(rest) = status_line.strip_prefix("RTSP/2.0 ") {
        ("2.0", rest)
    } else {
        return Err(invalid());
    };
    let status_code: u16 = rest
        .split_whitespace()
        .next()
        .and_then(|code| (code.len() == 3).then(|| code.parse().ok()).flatten())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(invalid)?;
    let mut matched_cseq = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("cseq")
            && value.trim() == cseq.to_string()
        {
            matched_cseq = true;
            break;
        }
    }
    if !matched_cseq {
        return Err(invalid());
    }
    Ok(json!({
        "confirmation": "options_response",
        "rtsp_version": rtsp_version,
        "status_code": status_code
    }))
}

async fn kafka<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let mut corr_id = [0u8; 4];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut corr_id)
        .map_err(|_| io::Error::other("platform random source unavailable"))?;
    corr_id[0] = (corr_id[0] & 0x3f) | 0x40;
    // Kafka ApiVersions Request v0 (API key 18), client_id "nm".
    let mut request = Vec::with_capacity(16);
    request.extend_from_slice(&12u32.to_be_bytes());
    request.extend_from_slice(&18u16.to_be_bytes());
    request.extend_from_slice(&0u16.to_be_bytes());
    request.extend_from_slice(&corr_id);
    request.extend_from_slice(&2u16.to_be_bytes());
    request.extend_from_slice(b"nm");
    stream.write_all(&request).await?;

    let size = stream.read_u32().await? as usize;
    if !(10..=limit).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0u8; size];
    stream.read_exact(&mut body).await?;
    if body[..4] != corr_id {
        return Err(invalid());
    }
    let error_code = i16::from_be_bytes([body[4], body[5]]);
    if error_code != 0 && error_code != 35 {
        return Err(invalid());
    }
    let api_count = i32::from_be_bytes([body[6], body[7], body[8], body[9]]);
    if api_count < 0 {
        return Err(invalid());
    }
    let entries = &body[10..];
    let expected_len = (api_count as usize).checked_mul(6).ok_or_else(invalid)?;
    if entries.len() != expected_len {
        return Err(invalid());
    }
    let mut saw_api_versions = false;
    for chunk in entries.chunks_exact(6) {
        let key = i16::from_be_bytes([chunk[0], chunk[1]]);
        let min_v = i16::from_be_bytes([chunk[2], chunk[3]]);
        let max_v = i16::from_be_bytes([chunk[4], chunk[5]]);
        if key < 0 || min_v < 0 || max_v < min_v {
            return Err(invalid());
        }
        if key == 18 {
            saw_api_versions = true;
        }
    }
    if error_code == 0 && (api_count == 0 || !saw_api_versions) {
        return Err(invalid());
    }
    Ok(json!({
        "confirmation": "api_versions",
        "error_code": error_code,
        "api_count": api_count
    }))
}

fn cql_string<'a>(input: &mut &'a [u8]) -> Option<&'a str> {
    let (len_bytes, tail) = input.split_at_checked(2)?;
    let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    let (raw, tail) = tail.split_at_checked(len)?;
    *input = tail;
    std::str::from_utf8(raw).ok()
}

async fn cassandra<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    let mut stream_id = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut stream_id)
        .map_err(|_| io::Error::other("platform random source unavailable"))?;
    stream_id[0] = (stream_id[0] & 0x3f) | 0x40;
    // CQL Native Protocol v4 OPTIONS request (9-byte header, empty body).
    let request = [
        0x04,
        0x00,
        stream_id[0],
        stream_id[1],
        0x05,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    stream.write_all(&request).await?;

    let mut header = [0u8; 9];
    stream.read_exact(&mut header).await?;
    let version = header[0];
    let flags = header[1];
    let opcode = header[4];
    let length = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if version & 0x80 == 0
        || !(3..=5).contains(&(version & 0x7f))
        || flags & 0x01 != 0
        || header[2..4] != stream_id
        || opcode != 0x06
        || !(2..=limit).contains(&length)
    {
        return Err(invalid());
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await?;
    let mut cursor = body.as_slice();
    let (count_bytes, tail) = cursor.split_at_checked(2).ok_or_else(invalid)?;
    cursor = tail;
    let entry_count = usize::from(u16::from_be_bytes([count_bytes[0], count_bytes[1]]));
    if !(1..=64).contains(&entry_count) {
        return Err(invalid());
    }
    let mut cql_version: Option<String> = None;
    for _ in 0..entry_count {
        let key = cql_string(&mut cursor).ok_or_else(invalid)?;
        if key.is_empty() || key.len() > 64 || !key.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid());
        }
        let (val_count_bytes, tail) = cursor.split_at_checked(2).ok_or_else(invalid)?;
        cursor = tail;
        let val_count = usize::from(u16::from_be_bytes([val_count_bytes[0], val_count_bytes[1]]));
        if val_count > 64 {
            return Err(invalid());
        }
        for _ in 0..val_count {
            let value = cql_string(&mut cursor).ok_or_else(invalid)?;
            if key == "CQL_VERSION"
                && cql_version.is_none()
                && !value.is_empty()
                && value.len() <= 32
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
            {
                cql_version = Some(value.to_owned());
            }
        }
    }
    if !cursor.is_empty() {
        return Err(invalid());
    }
    let cql_version = cql_version.ok_or_else(invalid)?;
    Ok(json!({
        "confirmation": "cql_supported",
        "protocol_version": version & 0x7f,
        "cql_version": cql_version
    }))
}

fn push_varuint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_clickhouse_string(out: &mut Vec<u8>, text: &[u8]) {
    push_varuint(out, text.len() as u64);
    out.extend_from_slice(text);
}

fn read_varuint(input: &mut &[u8]) -> Option<u64> {
    let mut result = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, tail) = input.split_first()?;
        *input = tail;
        result |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

fn read_clickhouse_string<'a>(input: &mut &'a [u8], max_len: usize) -> Option<&'a str> {
    let len = usize::try_from(read_varuint(input)?).ok()?;
    if len > max_len {
        return None;
    }
    let (raw, tail) = input.split_at_checked(len)?;
    *input = tail;
    std::str::from_utf8(raw).ok()
}

fn parse_clickhouse_response(raw: &[u8]) -> Option<Value> {
    let mut cursor = raw;
    let packet_type = read_varuint(&mut cursor)?;
    match packet_type {
        // Server::Hello (0)
        0 => {
            let server_name = read_clickhouse_string(&mut cursor, 64)?;
            if server_name.is_empty()
                || !server_name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() || b == b' ')
                || !server_name.to_ascii_lowercase().contains("clickhouse")
            {
                return None;
            }
            let major = read_varuint(&mut cursor)?;
            let minor = read_varuint(&mut cursor)?;
            let revision = read_varuint(&mut cursor)?;
            if !(1..=1000).contains(&major)
                || minor > 1000
                || !(50_000..=1_000_000).contains(&revision)
            {
                return None;
            }
            Some(json!({
                "confirmation": "server_hello",
                "server_name": server_name,
                "server_version": format!("{major}.{minor}"),
                "protocol_revision": revision
            }))
        }
        // Server::Exception (2)
        2 => {
            let (code_bytes, tail) = cursor.split_at_checked(4)?;
            cursor = tail;
            let code =
                i32::from_le_bytes([code_bytes[0], code_bytes[1], code_bytes[2], code_bytes[3]]);
            if !(1..=10_000).contains(&code) {
                return None;
            }
            let name = read_clickhouse_string(&mut cursor, 128)?;
            if !name.starts_with("DB::") && !name.starts_with("Poco::") {
                return None;
            }
            // Validate bounded message & stack_trace UTF-8 without retaining sensitive payloads.
            let _message = read_clickhouse_string(&mut cursor, 4096)?;
            let _stack_trace = read_clickhouse_string(&mut cursor, 8192)?;
            let (&nested, _) = cursor.split_first()?;
            if nested > 1 {
                return None;
            }
            Some(json!({
                "confirmation": "server_exception",
                "error_code": code,
                "auth_required": matches!(code, 192 | 516)
            }))
        }
        _ => None,
    }
}

async fn clickhouse_native<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    // Client::Hello (0) with empty database, user, and password; immediately closes after reply.
    let mut request = Vec::with_capacity(32);
    push_varuint(&mut request, 0);
    push_clickhouse_string(&mut request, b"nm");
    push_varuint(&mut request, 24);
    push_varuint(&mut request, 1);
    push_varuint(&mut request, 54451);
    push_clickhouse_string(&mut request, b"");
    push_clickhouse_string(&mut request, b"");
    push_clickhouse_string(&mut request, b"");
    stream.write_all(&request).await?;

    let max_bytes = limit.min(8192);
    let mut raw = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    while raw.len() < max_bytes {
        let want = (max_bytes - raw.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want]).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(parsed) = parse_clickhouse_response(&raw) {
            return Ok(parsed);
        }
    }
    parse_clickhouse_response(&raw).ok_or_else(invalid)
}

async fn rsync<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    // Server-first greeting: "@RSYNCD: <major>[.<minor>][ <digests>]\n".
    let max_bytes = limit.min(256);
    let mut buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    while buf.len() < max_bytes {
        let want = (max_bytes - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want]).await?;
        if n == 0 {
            break;
        }
        let prev_len = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = buf[prev_len..].iter().position(|&b| b == b'\n') {
            buf.truncate(prev_len + rel + 1);
            break;
        }
    }
    if !buf.ends_with(b"\n") {
        return Err(invalid());
    }
    let line = std::str::from_utf8(&buf).map_err(|_| invalid())?;
    let rest = line
        .strip_prefix("@RSYNCD: ")
        .and_then(|s| s.strip_suffix('\n'))
        .map(|s| s.strip_suffix('\r').unwrap_or(s))
        .ok_or_else(invalid)?;
    let mut parts = rest.split_whitespace();
    let version = parts.next().ok_or_else(invalid)?;
    let mut ver_parts = version.split('.');
    let major: u16 = ver_parts
        .next()
        .and_then(|p| {
            (!p.is_empty() && p.len() <= 2)
                .then(|| p.parse().ok())
                .flatten()
        })
        .filter(|v| (1..=99).contains(v))
        .ok_or_else(invalid)?;
    let _ = major;
    if let Some(minor) = ver_parts.next() {
        let _: u16 = (!minor.is_empty() && minor.len() <= 2)
            .then(|| minor.parse().ok())
            .flatten()
            .filter(|v| *v <= 99)
            .ok_or_else(invalid)?;
    }
    if ver_parts.next().is_some() {
        return Err(invalid());
    }
    for digest in parts {
        if digest.len() > 32
            || !digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(invalid());
        }
    }
    Ok(json!({
        "confirmation": "rsyncd_greeting",
        "protocol_version": version
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tds_confirms_prelogin_and_stops_before_login() {
        let payload = [0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 15, 0, 0, 1, 0, 0, 3];
        let mut overlap = payload;
        overlap[7] = 16;
        assert!(tds_prelogin(&overlap).is_none());
        let mut duplicate = payload;
        duplicate[5] = 0;
        assert!(tds_prelogin(&duplicate).is_none());
        assert!(tds_prelogin(&payload[..17]).is_none());

        let (mut client, mut server) = tokio::io::duplex(128);
        let peer = tokio::spawn(async move {
            let mut request = [0; 26];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[0x12, 1, 0, 26]);
            server.write_all(&[4, 1, 0, 26, 0, 0, 1, 0]).await.unwrap();
            server.write_all(&payload).await.unwrap();
            assert_eq!(server.read(&mut request).await.unwrap(), 0);
        });
        let result = handshake(&mut client, ProbeKind::Mssql, 8192)
            .await
            .unwrap();
        assert_eq!(
            result,
            json!({"confirmation":"tds_prelogin","encryption_mode":3})
        );
        drop(client);
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_rpcbind_checks_record_markers_and_xid() {
        for (matching, over_limit) in [(true, false), (false, false), (true, true)] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let peer = tokio::spawn(async move {
                assert_eq!(server.read_u32().await.unwrap(), 0x8000_0028);
                let mut request = [0; 40];
                server.read_exact(&mut request).await.unwrap();
                let mut response = [0; 24];
                response[..4].copy_from_slice(&request[..4]);
                response[7] = 1;
                if !matching {
                    response[0] ^= 1;
                }
                if over_limit {
                    server.write_u32(0x8000_0019).await.unwrap();
                    return;
                }
                server.write_u32(8).await.unwrap();
                server.write_all(&response[..8]).await.unwrap();
                server.write_u32(0x8000_0010).await.unwrap();
                server.write_all(&response[8..]).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Rpcbind, 8192).await;
            assert_eq!(result.is_ok(), matching && !over_limit);
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn ldap_requires_a_framed_result_for_the_same_message() {
        for wrong_id in [false, true] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let peer = tokio::spawn(async move {
                let mut request = [0; 47];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request[8], 0x63);
                assert!(request.ends_with(b"1.1"));
                let mut response = vec![0x30, 15, 0x02, 4];
                response.extend_from_slice(&request[4..8]);
                if wrong_id {
                    response[4] ^= 1;
                }
                response.extend_from_slice(&[0x65, 7, 0x0a, 1, 50, 0x04, 0, 0x04, 0]);
                server.write_all(&response).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Ldap, 8192).await;
            if wrong_id {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap()["result_code"], 50);
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn amqp_requires_connection_start_and_rejects_echo_and_bad_frames() {
        let mut start = vec![1, 0, 0, 0, 0, 0, 28, 0, 10, 0, 10, 0, 9];
        start.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
        start.extend_from_slice(b"PLAIN");
        start.extend_from_slice(&[0, 0, 0, 5]);
        start.extend_from_slice(b"en_US");
        start.push(0xce);
        let mut bad_frame = start.clone();
        *bad_frame.last_mut().unwrap() = 0;
        for (response, valid) in [
            (start, true),
            (bad_frame, false),
            (b"AMQP\0\0\x09\x01".to_vec(), false),
            (b"HTTP/1.1 200 OK\r\n".to_vec(), false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let peer = tokio::spawn(async move {
                let mut request = [0; 8];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"AMQP\0\0\x09\x01");
                server.write_all(&response).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Amqp, 8192).await;
            assert_eq!(result.is_ok(), valid);
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn nats_confirms_server_info_without_leaking_server_id() {
        let valid = b"INFO {\"server_id\":\"PRIVATE_ID\",\"version\":\"2.15.4\",\"proto\":1,\"max_payload\":1048576}\r\n";
        let (mut client, mut server) = tokio::io::duplex(512);
        let peer = tokio::spawn(async move {
            server.write_all(valid).await.unwrap();
        });
        let result = handshake(&mut client, ProbeKind::Nats, 8192).await.unwrap();
        assert_eq!(result["confirmation"], "server_info");
        assert_eq!(result["protocol_version"], 1);
        assert_eq!(result["server_version"], "2.15.4");
        assert!(!result.to_string().contains("PRIVATE_ID"));
        peer.await.unwrap();

        for invalid_payload in [
            &b"HTTP/1.1 200 OK\r\n\r\n"[..],
            &b"INFO {}\r\n"[..],
            &b"INFO {\"server_id\":\"x\",\"version\":\"bad ver\",\"proto\":1,\"max_payload\":1}\r\n"[..],
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let payload = invalid_payload.to_vec();
            let peer = tokio::spawn(async move {
                server.write_all(&payload).await.unwrap();
            });
            assert!(handshake(&mut client, ProbeKind::Nats, 8192).await.is_err());
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn socks5_confirms_method_selection_and_rejects_echo_and_dcerpc() {
        for (reply, expected) in [
            ([0x05u8, 0x00].as_slice(), Some("no_auth")),
            ([0x05u8, 0xff].as_slice(), Some("no_acceptable_methods")),
            // Unoffered methods must be rejected per RFC 1928 §3.
            ([0x05u8, 0x01].as_slice(), None),
            ([0x05u8, 0x02].as_slice(), None),
            // TCP echo of our 3-byte greeting must be rejected.
            ([0x05u8, 0x01, 0x00].as_slice(), None),
            // DCE/RPC header starting with version 5, minor 0, bind_nak/fault must be rejected.
            (
                [0x05u8, 0x00, 0x0d, 0x03, 0x10, 0x00, 0x00, 0x00].as_slice(),
                None,
            ),
            ([0x04u8, 0x00].as_slice(), None),
            ([0x05u8, 0x10].as_slice(), None),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            let bytes = reply.to_vec();
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 3];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(req, [0x05, 0x01, 0x00]);
                server.write_all(&bytes).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Socks5, 8192).await;
            match expected {
                Some(method) => assert_eq!(result.unwrap()["auth_method"], method),
                None => assert!(result.is_err(), "reply {reply:02x?} should be rejected"),
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rtsp_requires_matching_cseq_and_status_line() {
        for (valid_cseq, trailing_body, include_terminator, expected_ok) in [
            (true, b"" as &[u8], true, true),
            (false, b"", true, false),
            // Binary non-UTF-8 body after \r\n\r\n must not break header parsing.
            (true, b"\xff\xfe\x00\x80", true, true),
            // Truncated header without \r\n\r\n must be rejected.
            (true, b"", false, false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let body = trailing_body.to_vec();
            let peer = tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let n = server.read(&mut buf).await.unwrap();
                let req = std::str::from_utf8(&buf[..n]).unwrap();
                let cseq = req
                    .lines()
                    .find_map(|l| l.strip_prefix("CSeq: "))
                    .unwrap()
                    .trim();
                let reply_cseq = if valid_cseq {
                    cseq.to_owned()
                } else {
                    "999999".to_owned()
                };
                let term = if include_terminator {
                    "\r\n\r\n"
                } else {
                    "\r\n"
                };
                let mut resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {reply_cseq}\r\nPublic: OPTIONS, DESCRIBE{term}"
                )
                .into_bytes();
                resp.extend_from_slice(&body);
                server.write_all(&resp).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Rtsp, 8192).await;
            if expected_ok {
                let value = result.unwrap();
                assert_eq!(value["rtsp_version"], "1.0");
                assert_eq!(value["status_code"], 200);
            } else {
                assert!(result.is_err());
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn kafka_correlates_api_versions_and_rejects_mismatch() {
        for (wrong_corr, missing_key18, expected_ok) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 16];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..8], &[0, 0, 0, 12, 0, 18, 0, 0]);
                let mut corr = [req[8], req[9], req[10], req[11]];
                if wrong_corr {
                    corr[0] ^= 1;
                }
                let key = if missing_key18 { 3u16 } else { 18u16 };
                let mut resp = Vec::new();
                resp.extend_from_slice(&16u32.to_be_bytes());
                resp.extend_from_slice(&corr);
                resp.extend_from_slice(&0i16.to_be_bytes());
                resp.extend_from_slice(&1i32.to_be_bytes());
                resp.extend_from_slice(&key.to_be_bytes());
                resp.extend_from_slice(&0i16.to_be_bytes());
                resp.extend_from_slice(&3i16.to_be_bytes());
                server.write_all(&resp).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Kafka, 8192).await;
            if expected_ok {
                let value = result.unwrap();
                assert_eq!(value["confirmation"], "api_versions");
                assert_eq!(value["api_count"], 1);
            } else {
                assert!(result.is_err());
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn cassandra_validates_cql_supported_multimap() {
        for (wrong_stream, missing_cql_version, expected_ok) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 9];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(req[0], 0x04);
                assert_eq!(req[4], 0x05);
                let mut sid = [req[2], req[3]];
                if wrong_stream {
                    sid[0] ^= 1;
                }
                let key = if missing_cql_version {
                    b"COMPRESSION".as_slice()
                } else {
                    b"CQL_VERSION".as_slice()
                };
                let val = b"3.4.6";
                let mut body = Vec::new();
                body.extend_from_slice(&1u16.to_be_bytes());
                body.extend_from_slice(&(key.len() as u16).to_be_bytes());
                body.extend_from_slice(key);
                body.extend_from_slice(&1u16.to_be_bytes());
                body.extend_from_slice(&(val.len() as u16).to_be_bytes());
                body.extend_from_slice(val);
                let mut header = vec![0x84, 0x00, sid[0], sid[1], 0x06];
                header.extend_from_slice(&(body.len() as u32).to_be_bytes());
                server.write_all(&header).await.unwrap();
                server.write_all(&body).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Cassandra, 8192).await;
            if expected_ok {
                let value = result.unwrap();
                assert_eq!(value["protocol_version"], 4);
                assert_eq!(value["cql_version"], "3.4.6");
            } else {
                assert!(result.is_err());
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn clickhouse_native_accepts_hello_and_auth_exception() {
        let mut hello = Vec::new();
        push_varuint(&mut hello, 0);
        push_clickhouse_string(&mut hello, b"ClickHouse");
        push_varuint(&mut hello, 24);
        push_varuint(&mut hello, 8);
        push_varuint(&mut hello, 54469);

        let mut auth_err = Vec::new();
        push_varuint(&mut auth_err, 2);
        auth_err.extend_from_slice(&516i32.to_le_bytes());
        push_clickhouse_string(&mut auth_err, b"DB::Exception");
        push_clickhouse_string(&mut auth_err, b"Authentication failed");
        push_clickhouse_string(&mut auth_err, b"");
        auth_err.push(0);

        for (reply, expected_confirmation) in [
            (hello, Some("server_hello")),
            (auth_err, Some("server_exception")),
            (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), None),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 64];
                let n = server.read(&mut req).await.unwrap();
                assert!(n > 8 && req[0] == 0);
                server.write_all(&reply).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::ClickhouseNative, 8192).await;
            match expected_confirmation {
                Some(conf) => assert_eq!(result.unwrap()["confirmation"], conf),
                None => assert!(result.is_err()),
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rsync_validates_greeting_line_and_rejects_noise() {
        for (line, expected) in [
            ("@RSYNCD: 31.0\n", Some("31.0")),
            ("@RSYNCD: 32.0 sha512 sha256 md5\n", Some("32.0")),
            ("@RSYNCD: 29\n", Some("29")),
            ("@RSYNCD: invalid\n", None),
            ("SSH-2.0-OpenSSH_9.6\r\n", None),
        ] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let bytes = line.as_bytes().to_vec();
            let peer = tokio::spawn(async move {
                server.write_all(&bytes).await.unwrap();
            });
            let result = handshake(&mut client, ProbeKind::Rsync, 8192).await;
            match expected {
                Some(ver) => assert_eq!(result.unwrap()["protocol_version"], ver),
                None => assert!(result.is_err()),
            }
            peer.await.unwrap();
        }
    }
}
