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
        ProbeKind::Zookeeper => zookeeper(stream, limit).await,
        ProbeKind::OracleTns => oracle_tns(stream, limit).await,
        ProbeKind::Kerberos => kerberos(stream, limit).await,
        ProbeKind::Pptp => pptp(stream, limit).await,
        ProbeKind::Iec104 => iec104(stream, limit).await,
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
    for chunk in entries.as_chunks::<6>().0 {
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
            // Validate bounded message and stack_trace length prefix without requiring
            // the full stack trace or trailing nested flag, which real ClickHouse
            // auth exceptions frequently push past the 8 KiB read cap.
            let _message = read_clickhouse_string(&mut cursor, 4096)?;
            let stack_trace_len = usize::try_from(read_varuint(&mut cursor)?).ok()?;
            if stack_trace_len > 256 * 1024 {
                return None;
            }
            if let Some((stack_bytes, tail)) = cursor.split_at_checked(stack_trace_len) {
                std::str::from_utf8(stack_bytes).ok()?;
                if let Some((&nested, _)) = tail.split_first()
                    && nested > 1
                {
                    return None;
                }
            } else {
                // Truncated at the read buffer boundary: validate any complete UTF-8 prefix.
                let prefix = match std::str::from_utf8(cursor) {
                    Ok(_) => true,
                    Err(err) => err.error_len().is_none(),
                };
                if !prefix {
                    return None;
                }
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

async fn zookeeper<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    _limit: usize,
) -> io::Result<Value> {
    // ZooKeeper Jute ConnectRequest (45-byte payload, readOnly=1) using a non-zero
    // nonexistent sessionId so real clusters reply with an expired/rejected ConnectResponse
    // (timeout=0, sessionId=0) without committing a createSession transaction.
    let mut request = Vec::with_capacity(49);
    request.extend_from_slice(&45u32.to_be_bytes()); // frame length
    request.extend_from_slice(&0i32.to_be_bytes()); // protocolVersion = 0
    request.extend_from_slice(&0i64.to_be_bytes()); // lastZxidSeen = 0
    request.extend_from_slice(&1000i32.to_be_bytes()); // timeOut = 1000ms
    request.extend_from_slice(&1i64.to_be_bytes()); // non-zero nonexistent sessionId
    request.extend_from_slice(&16i32.to_be_bytes()); // passwd len = 16
    request.extend_from_slice(&[0u8; 16]); // passwd
    request.push(1); // readOnly = true
    stream.write_all(&request).await?;

    // ConnectResponse is strictly 36 bytes (classic) or 37 bytes (with trailing readOnly bool).
    let size = stream.read_u32().await? as usize;
    if !(36..=37).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0u8; size];
    stream.read_exact(&mut body).await?;
    let protocol_version = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    let timeout_ms = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let session_id = i64::from_be_bytes([
        body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
    ]);
    let passwd_len = i32::from_be_bytes([body[16], body[17], body[18], body[19]]);
    if protocol_version != 0
        || !(0..=600_000).contains(&timeout_ms)
        || passwd_len != 16
        || (timeout_ms > 0 && session_id == 0)
    {
        return Err(invalid());
    }
    let read_only = if size == 37 {
        match body[36] {
            0 => false,
            1 => true,
            _ => return Err(invalid()),
        }
    } else {
        false
    };
    Ok(json!({
        "confirmation": "connect_response",
        "protocol_version": protocol_version,
        "negotiated_timeout_ms": timeout_ms,
        "read_only": read_only
    }))
}

async fn oracle_tns<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    // Minimal Oracle TNS Connect packet (type 1) targeting a non-existent service name.
    let connect_data = b"(DESCRIPTION=(CONNECT_DATA=(CID=(PROGRAM=nm))(SERVICE_NAME=invalid)))";
    let header_len = 58u16;
    let total_len = header_len + connect_data.len() as u16;
    let mut request = Vec::with_capacity(usize::from(total_len));
    request.extend_from_slice(&total_len.to_be_bytes()); // packet length
    request.extend_from_slice(&0u16.to_be_bytes()); // packet checksum
    request.push(1); // type = Connect
    request.push(0); // reserved
    request.extend_from_slice(&0u16.to_be_bytes()); // header checksum
    request.extend_from_slice(&0x0136u16.to_be_bytes()); // TNS version 3.10+
    request.extend_from_slice(&0x012cu16.to_be_bytes()); // version compat 3.00
    request.extend_from_slice(&0u16.to_be_bytes()); // service options
    request.extend_from_slice(&0x0800u16.to_be_bytes()); // SDU
    request.extend_from_slice(&0x7fffu16.to_be_bytes()); // TDU
    request.extend_from_slice(&0x4f98u16.to_be_bytes()); // NT protocol characteristics
    request.extend_from_slice(&0u16.to_be_bytes()); // line turnaround
    request.extend_from_slice(&1u16.to_be_bytes()); // value of 1
    request.extend_from_slice(&(connect_data.len() as u16).to_be_bytes());
    request.extend_from_slice(&header_len.to_be_bytes()); // connect data offset
    request.extend_from_slice(&0x0000_0800u32.to_be_bytes()); // max recv connect data
    request.extend_from_slice(&[0x41, 0x41]); // connect flags 0/1
    request.extend_from_slice(&[0u8; 24]); // trace & connection ID fields
    request.extend_from_slice(connect_data);
    stream.write_all(&request).await?;

    let mut header = [0u8; 8];
    stream.read_exact(&mut header).await?;
    let pkt_len = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let pkt_cksum = u16::from_be_bytes([header[2], header[3]]);
    let pkt_type = header[4];
    let reserved = header[5];
    let hdr_cksum = u16::from_be_bytes([header[6], header[7]]);
    if pkt_cksum != 0
        || reserved != 0
        || hdr_cksum != 0
        || !(10..=limit).contains(&pkt_len)
        || !matches!(pkt_type, 2 | 4 | 5)
    {
        return Err(invalid());
    }
    let mut payload = vec![0u8; pkt_len - 8];
    stream.read_exact(&mut payload).await?;
    match pkt_type {
        // Accept (2)
        2 => {
            if payload.len() < 16 {
                return Err(invalid());
            }
            let version = u16::from_be_bytes([payload[0], payload[1]]);
            let value_of_1 = u16::from_be_bytes([payload[8], payload[9]]);
            let data_len = usize::from(u16::from_be_bytes([payload[10], payload[11]]));
            let data_offset = usize::from(u16::from_be_bytes([payload[12], payload[13]]));
            if !(0x0120..=0x0150).contains(&version)
                || value_of_1 != 1
                || data_offset < 24
                || data_offset.saturating_add(data_len) > pkt_len
            {
                return Err(invalid());
            }
            Ok(json!({
                "confirmation": "tns_accept",
                "packet_type": 2,
                "tns_version": version
            }))
        }
        // Refuse (4)
        4 => {
            if payload.len() < 4 {
                return Err(invalid());
            }
            let data_len = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
            if 4 + data_len != payload.len() {
                return Err(invalid());
            }
            let mut tns_error: Option<u32> = None;
            if data_len > 0 {
                let text = std::str::from_utf8(&payload[4..]).map_err(|_| invalid())?;
                if !text.contains("(ERR=") && !text.contains("(ERROR_STACK=") {
                    return Err(invalid());
                }
                if let Some(rest) = text.split("(ERR=").nth(1)
                    && let Some(digits) = rest.split(')').next()
                {
                    tns_error = digits.parse::<u32>().ok();
                }
            }
            let mut out = json!({
                "confirmation": "tns_refuse",
                "packet_type": 4
            });
            if let Some(code) = tns_error {
                out["tns_error"] = json!(code);
            }
            Ok(out)
        }
        // Redirect (5)
        5 => {
            let data_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
            if 2 + data_len != payload.len() || data_len < 10 {
                return Err(invalid());
            }
            let text = std::str::from_utf8(&payload[2..]).map_err(|_| invalid())?;
            if !text.starts_with("(ADDRESS=") && !text.starts_with("(DESCRIPTION=") {
                return Err(invalid());
            }
            Ok(json!({
                "confirmation": "tns_redirect",
                "packet_type": 5
            }))
        }
        _ => Err(invalid()),
    }
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

async fn kerberos<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    limit: usize,
) -> io::Result<Value> {
    // RFC 4120 minimal AS-REQ over TCP with random positive 32-bit nonce.
    let mut nonce = [0u8; 4];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| io::Error::other("platform random source unavailable"))?;
    nonce[0] = (nonce[0] & 0x3f) | 0x40;

    let mut req_body = Vec::new();
    // [0] kdc-options: 32 zero bits
    req_body.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x03, &[0, 0, 0, 0, 0])));
    // [1] cname: PrincipalName { name-type=1 (NT-PRINCIPAL), name-string=["nm"] }
    let mut cname_seq = Vec::new();
    cname_seq.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[1])));
    cname_seq.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x30, &der_wrap(0x1b, b"nm"))));
    req_body.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x30, &cname_seq)));
    // [2] realm: "INVALID"
    req_body.extend_from_slice(&der_wrap(0xa2, &der_wrap(0x1b, b"INVALID")));
    // [3] sname: PrincipalName { name-type=2 (NT-SRV-INST), name-string=["krbtgt","INVALID"] }
    let mut sname_strings = Vec::new();
    sname_strings.extend_from_slice(&der_wrap(0x1b, b"krbtgt"));
    sname_strings.extend_from_slice(&der_wrap(0x1b, b"INVALID"));
    let mut sname_seq = Vec::new();
    sname_seq.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[2])));
    sname_seq.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x30, &sname_strings)));
    req_body.extend_from_slice(&der_wrap(0xa3, &der_wrap(0x30, &sname_seq)));
    // [5] till: GeneralizedTime
    req_body.extend_from_slice(&der_wrap(0xa5, &der_wrap(0x18, b"20370913024805Z")));
    // [7] nonce
    req_body.extend_from_slice(&der_wrap(0xa7, &der_wrap(0x02, &nonce)));
    // [8] etype: [18, 17]
    let mut etypes = Vec::new();
    etypes.extend_from_slice(&der_wrap(0x02, &[18]));
    etypes.extend_from_slice(&der_wrap(0x02, &[17]));
    req_body.extend_from_slice(&der_wrap(0xa8, &der_wrap(0x30, &etypes)));

    let mut kdc_req = Vec::new();
    kdc_req.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x02, &[5]))); // pvno = 5
    kdc_req.extend_from_slice(&der_wrap(0xa2, &der_wrap(0x02, &[10]))); // msg-type = AS-REQ (10)
    kdc_req.extend_from_slice(&der_wrap(0xa4, &der_wrap(0x30, &req_body)));
    let as_req = der_wrap(0x6a, &der_wrap(0x30, &kdc_req));

    let mut framed = Vec::with_capacity(4 + as_req.len());
    framed.extend_from_slice(&(as_req.len() as u32).to_be_bytes());
    framed.extend_from_slice(&as_req);
    stream.write_all(&framed).await?;

    let raw_len = stream.read_u32().await?;
    if raw_len & 0x8000_0000 != 0 {
        return Err(invalid());
    }
    let size = raw_len as usize;
    if !(16..=limit).contains(&size) {
        return Err(invalid());
    }
    let mut frame = vec![0u8; size];
    stream.read_exact(&mut frame).await?;
    parse_krb_error(&frame).ok_or_else(invalid)
}

fn parse_krb_error(mut raw: &[u8]) -> Option<Value> {
    // [APPLICATION 30] (0x7e) -> SEQUENCE (0x30)
    let mut app = ber_value(&mut raw, 0x7e)?;
    if !raw.is_empty() {
        return None;
    }
    let mut seq = ber_value(&mut app, 0x30)?;
    if !app.is_empty() {
        return None;
    }
    let mut pvno = ber_value(&mut seq, 0xa0)?;
    if ber_value(&mut pvno, 0x02)? != [5] || !pvno.is_empty() {
        return None;
    }
    let mut msg_type = ber_value(&mut seq, 0xa1)?;
    if ber_value(&mut msg_type, 0x02)? != [30] || !msg_type.is_empty() {
        return None;
    }
    // Optional [2] ctime, [3] cusec
    if seq.first() == Some(&0xa2) {
        let mut ctime = ber_value(&mut seq, 0xa2)?;
        ber_value(&mut ctime, 0x18)?;
        if !ctime.is_empty() {
            return None;
        }
    }
    if seq.first() == Some(&0xa3) {
        let mut cusec = ber_value(&mut seq, 0xa3)?;
        ber_value(&mut cusec, 0x02)?;
        if !cusec.is_empty() {
            return None;
        }
    }
    // Required [4] stime (GeneralizedTime YYYYMMDDHHMMSSZ), [5] susec, [6] error-code
    let mut stime = ber_value(&mut seq, 0xa4)?;
    let stime_bytes = ber_value(&mut stime, 0x18)?;
    if !stime.is_empty()
        || stime_bytes.len() != 15
        || !stime_bytes[..14].iter().all(u8::is_ascii_digit)
        || stime_bytes[14] != b'Z'
    {
        return None;
    }
    let mut susec = ber_value(&mut seq, 0xa5)?;
    ber_value(&mut susec, 0x02)?;
    if !susec.is_empty() {
        return None;
    }
    let mut err_field = ber_value(&mut seq, 0xa6)?;
    let [error_code @ 0..=127] = *ber_value(&mut err_field, 0x02)? else {
        return None;
    };
    if !err_field.is_empty() {
        return None;
    }
    // Optional [7] crealm, [8] cname
    if seq.first() == Some(&0xa7) {
        let mut crealm = ber_value(&mut seq, 0xa7)?;
        ber_value(&mut crealm, 0x1b)?;
        if !crealm.is_empty() {
            return None;
        }
    }
    if seq.first() == Some(&0xa8) {
        let mut cname = ber_value(&mut seq, 0xa8)?;
        ber_value(&mut cname, 0x30)?;
        if !cname.is_empty() {
            return None;
        }
    }
    // Required [9] realm, [10] sname (validated, never retained)
    let mut realm = ber_value(&mut seq, 0xa9)?;
    ber_value(&mut realm, 0x1b)?;
    if !realm.is_empty() {
        return None;
    }
    let mut sname = ber_value(&mut seq, 0xaa)?;
    ber_value(&mut sname, 0x30)?;
    if !sname.is_empty() {
        return None;
    }
    // Optional [11] e-text, [12] e-data
    if seq.first() == Some(&0xab) {
        let mut etext = ber_value(&mut seq, 0xab)?;
        ber_value(&mut etext, 0x1b)?;
        if !etext.is_empty() {
            return None;
        }
    }
    if seq.first() == Some(&0xac) {
        let mut edata = ber_value(&mut seq, 0xac)?;
        ber_value(&mut edata, 0x04)?;
        if !edata.is_empty() {
            return None;
        }
    }
    if !seq.is_empty() {
        return None;
    }
    Some(json!({
        "confirmation": "krb_error",
        "protocol_version": 5,
        "error_code": error_code
    }))
}

async fn pptp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    _limit: usize,
) -> io::Result<Value> {
    // RFC 2637 Start-Control-Connection-Request (exact 156 bytes).
    let mut request = [0u8; 156];
    request[0..2].copy_from_slice(&156u16.to_be_bytes());
    request[2..4].copy_from_slice(&1u16.to_be_bytes()); // Control Message
    request[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes()); // Magic Cookie
    request[8..10].copy_from_slice(&1u16.to_be_bytes()); // Start-Control-Connection-Request
    request[12..14].copy_from_slice(&0x0100u16.to_be_bytes()); // Protocol Version 1.0
    request[16..20].copy_from_slice(&3u32.to_be_bytes()); // Framing Capabilities
    request[20..24].copy_from_slice(&3u32.to_be_bytes()); // Bearer Capabilities
    request[26..28].copy_from_slice(&1u16.to_be_bytes()); // Firmware Revision
    request[28..30].copy_from_slice(b"nm"); // Host Name
    stream.write_all(&request).await?;

    let mut reply = [0u8; 156];
    stream.read_exact(&mut reply).await?;
    let length = u16::from_be_bytes([reply[0], reply[1]]);
    let msg_type = u16::from_be_bytes([reply[2], reply[3]]);
    let cookie = u32::from_be_bytes([reply[4], reply[5], reply[6], reply[7]]);
    let ctrl_type = u16::from_be_bytes([reply[8], reply[9]]);
    let reserved0 = u16::from_be_bytes([reply[10], reply[11]]);
    let major = reply[12];
    let minor = reply[13];
    let result_code = reply[14];
    let error_code = reply[15];
    if length != 156
        || msg_type != 1
        || cookie != 0x1a2b_3c4d
        || ctrl_type != 2
        || reserved0 != 0
        || major == 0
        || !(1..=5).contains(&result_code)
        || error_code > 6
    {
        return Err(invalid());
    }
    Ok(json!({
        "confirmation": "start_control_connection_reply",
        "protocol_version": format!("{major}.{minor}"),
        "result_code": result_code
    }))
}

async fn iec104<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    _limit: usize,
) -> io::Result<Value> {
    // IEC 60870-5-104 U-format TESTFR act -> TESTFR con, verified twice on one TCP stream
    // to rule out both echo responders (which echo 0x43 instead of 0x83) and static banners.
    const TESTFR_ACT: [u8; 6] = [0x68, 0x04, 0x43, 0x00, 0x00, 0x00];
    const TESTFR_CON: [u8; 6] = [0x68, 0x04, 0x83, 0x00, 0x00, 0x00];
    for _ in 0..2 {
        stream.write_all(&TESTFR_ACT).await?;
        let mut reply = [0u8; 6];
        stream.read_exact(&mut reply).await?;
        if reply != TESTFR_CON {
            return Err(invalid());
        }
    }
    Ok(json!({
        "confirmation": "testfr_con",
        "protocol": "iec104"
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

        // Large real-world stack trace (> 8 KiB) truncated at the read limit.
        let mut long_auth_err = Vec::new();
        push_varuint(&mut long_auth_err, 2);
        long_auth_err.extend_from_slice(&516i32.to_le_bytes());
        push_clickhouse_string(&mut long_auth_err, b"DB::Exception");
        push_clickhouse_string(&mut long_auth_err, b"Authentication failed");
        push_varuint(&mut long_auth_err, 12_000);
        long_auth_err.extend(std::iter::repeat_n(b'a', 12_000));
        long_auth_err.push(0);
        long_auth_err.truncate(8192);

        for (reply, expected_confirmation) in [
            (hello, Some("server_hello")),
            (auth_err, Some("server_exception")),
            (long_auth_err, Some("server_exception")),
            (b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(), None),
        ] {
            let (mut client, mut server) = tokio::io::duplex(16_384);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 64];
                let n = server.read(&mut req).await.unwrap();
                assert!(n > 8 && req[0] == 0);
                let _ = server.write_all(&reply).await;
            });
            let result = handshake(&mut client, ProbeKind::ClickhouseNative, 8192).await;
            drop(client);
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

    #[tokio::test]
    async fn zookeeper_validates_connect_response_and_rejects_echo() {
        let mut valid = Vec::new();
        valid.extend_from_slice(&37u32.to_be_bytes());
        valid.extend_from_slice(&0i32.to_be_bytes());
        valid.extend_from_slice(&4000i32.to_be_bytes());
        valid.extend_from_slice(&0x0102_0304_0506_0708i64.to_be_bytes());
        valid.extend_from_slice(&16i32.to_be_bytes());
        valid.extend_from_slice(&[0xaa; 16]);
        valid.push(1);

        let mut bad_passwd_len = valid.clone();
        bad_passwd_len[20..24].copy_from_slice(&8i32.to_be_bytes());

        for (reply, expected_ok) in [
            (Some(valid), true),
            (Some(bad_passwd_len), false),
            (None, false),
        ] {
            let (mut client, mut server) = tokio::io::duplex(256);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 49];
                server.read_exact(&mut req).await.unwrap();
                // Must send a non-zero sessionId so ZooKeeper does not commit createSession.
                assert_ne!(&req[20..28], &[0u8; 8]);
                match reply {
                    Some(bytes) => server.write_all(&bytes).await.unwrap(),
                    // Echo back request (45-byte frame) — must be rejected.
                    None => server.write_all(&req).await.unwrap(),
                }
            });
            let result = handshake(&mut client, ProbeKind::Zookeeper, 8192).await;
            if expected_ok {
                let value = result.unwrap();
                assert_eq!(value["confirmation"], "connect_response");
                assert_eq!(value["negotiated_timeout_ms"], 4000);
                assert_eq!(value["read_only"], true);
            } else {
                assert!(result.is_err());
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn oracle_tns_accepts_refuse_and_rejects_echo_or_garbage() {
        let desc = b"(DESCRIPTION=(ERR=12514)(VSNNUM=318767104)(ERROR_STACK=(ERROR=(CODE=12514))))";
        let mut refuse = Vec::new();
        let pkt_len = (12 + desc.len()) as u16;
        refuse.extend_from_slice(&pkt_len.to_be_bytes());
        refuse.extend_from_slice(&0u16.to_be_bytes());
        refuse.push(4); // Refuse
        refuse.push(0);
        refuse.extend_from_slice(&0u16.to_be_bytes());
        refuse.extend_from_slice(&[0x22, 0x00]);
        refuse.extend_from_slice(&(desc.len() as u16).to_be_bytes());
        refuse.extend_from_slice(desc);

        for (reply, expected_err) in [
            (Some(refuse), Some(12514)),
            (None, None),
            (Some(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()), None),
        ] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 256];
                let n = server.read(&mut req).await.unwrap();
                assert!(n >= 58 && req[4] == 1);
                match reply {
                    Some(bytes) => server.write_all(&bytes).await.unwrap(),
                    None => server.write_all(&req[..n]).await.unwrap(),
                }
            });
            let result = handshake(&mut client, ProbeKind::OracleTns, 8192).await;
            match expected_err {
                Some(code) => {
                    let value = result.unwrap();
                    assert_eq!(value["confirmation"], "tns_refuse");
                    assert_eq!(value["tns_error"], code);
                }
                None => assert!(result.is_err()),
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn kerberos_parses_krb_error_and_rejects_echo() {
        let mut sname_seq = Vec::new();
        sname_seq.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[2])));
        sname_seq.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x30, &der_wrap(0x1b, b"krbtgt"))));
        let mut seq = Vec::new();
        seq.extend_from_slice(&der_wrap(0xa0, &der_wrap(0x02, &[5])));
        seq.extend_from_slice(&der_wrap(0xa1, &der_wrap(0x02, &[30])));
        seq.extend_from_slice(&der_wrap(0xa4, &der_wrap(0x18, b"20261230150000Z")));
        seq.extend_from_slice(&der_wrap(0xa5, &der_wrap(0x02, &[0])));
        seq.extend_from_slice(&der_wrap(0xa6, &der_wrap(0x02, &[68]))); // WRONG_REALM
        seq.extend_from_slice(&der_wrap(0xa9, &der_wrap(0x1b, b"EXAMPLE.COM")));
        seq.extend_from_slice(&der_wrap(0xaa, &der_wrap(0x30, &sname_seq)));
        let krb_err = der_wrap(0x7e, &der_wrap(0x30, &seq));
        let mut framed = Vec::new();
        framed.extend_from_slice(&(krb_err.len() as u32).to_be_bytes());
        framed.extend_from_slice(&krb_err);

        for (reply, expected_code) in [(Some(framed), Some(68)), (None, None)] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let len = server.read_u32().await.unwrap() as usize;
                let mut req = vec![0u8; len];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(req[0], 0x6a);
                match reply {
                    Some(bytes) => server.write_all(&bytes).await.unwrap(),
                    None => {
                        server.write_all(&(len as u32).to_be_bytes()).await.unwrap();
                        server.write_all(&req).await.unwrap();
                    }
                }
            });
            let result = handshake(&mut client, ProbeKind::Kerberos, 8192).await;
            match expected_code {
                Some(code) => {
                    let value = result.unwrap();
                    assert_eq!(value["protocol_version"], 5);
                    assert_eq!(value["error_code"], code);
                }
                None => assert!(result.is_err()),
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn pptp_validates_control_reply_and_rejects_echo() {
        let mut reply = [0u8; 156];
        reply[0..2].copy_from_slice(&156u16.to_be_bytes());
        reply[2..4].copy_from_slice(&1u16.to_be_bytes());
        reply[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes());
        reply[8..10].copy_from_slice(&2u16.to_be_bytes()); // Reply
        reply[12..14].copy_from_slice(&0x0100u16.to_be_bytes());
        reply[14] = 1; // Success

        for (resp, expected_ok) in [(Some(reply), true), (None, false)] {
            let (mut client, mut server) = tokio::io::duplex(512);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 156];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[4..8], &0x1a2b_3c4du32.to_be_bytes());
                match resp {
                    Some(bytes) => server.write_all(&bytes).await.unwrap(),
                    None => server.write_all(&req).await.unwrap(),
                }
            });
            let result = handshake(&mut client, ProbeKind::Pptp, 8192).await;
            if expected_ok {
                let value = result.unwrap();
                assert_eq!(value["protocol_version"], "1.0");
                assert_eq!(value["result_code"], 1);
            } else {
                assert!(result.is_err());
            }
            peer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn iec104_requires_two_testfr_confirmations_and_rejects_echo() {
        for mode in ["valid", "echo", "single_only"] {
            let (mut client, mut server) = tokio::io::duplex(128);
            let peer = tokio::spawn(async move {
                let mut req = [0u8; 6];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(req, [0x68, 0x04, 0x43, 0x00, 0x00, 0x00]);
                match mode {
                    "valid" => {
                        server
                            .write_all(&[0x68, 0x04, 0x83, 0x00, 0x00, 0x00])
                            .await
                            .unwrap();
                        server.read_exact(&mut req).await.unwrap();
                        server
                            .write_all(&[0x68, 0x04, 0x83, 0x00, 0x00, 0x00])
                            .await
                            .unwrap();
                    }
                    "echo" => server.write_all(&req).await.unwrap(),
                    "single_only" => server
                        .write_all(&[0x68, 0x04, 0x83, 0x00, 0x00, 0x00])
                        .await
                        .unwrap(),
                    _ => unreachable!(),
                }
            });
            let result = handshake(&mut client, ProbeKind::Iec104, 8192).await;
            if mode == "valid" {
                assert_eq!(result.unwrap()["confirmation"], "testfr_con");
            } else {
                assert!(result.is_err(), "mode {mode} should be rejected");
            }
            peer.await.unwrap();
        }
    }
}
