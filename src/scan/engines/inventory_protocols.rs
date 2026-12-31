//! Single-exchange protocol confirmation for explicitly selected inventory tasks.
use super::tcp_inventory::ber_value;
use serde_json::{Value, json};
use std::io;

#[derive(Clone, Copy)]
enum Protocol {
    Snmp,
    Coap,
    Rpcbind,
    SqlBrowser,
    Nbns,
    Sip,
    MemcachedUdp,
    Ike,
    Ipmi,
    Cldap,
    L2tp,
}

pub(super) struct Request {
    protocol: Protocol,
    ids: [u8; 8],
    pub(super) bytes: Vec<u8>,
}

impl Request {
    fn new(protocol: Protocol) -> io::Result<Self> {
        let mut ids = [0; 8];
        if !matches!(protocol, Protocol::SqlBrowser) {
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut ids)
                .map_err(|_| io::Error::other("platform random source unavailable"))?;
        }
        Ok(Self::with_ids(protocol, ids))
    }

    fn with_ids(protocol: Protocol, mut ids: [u8; 8]) -> Self {
        let bytes = match protocol {
            Protocol::Snmp => {
                // Encode two positive, four-byte BER INTEGERs in the USM discovery message.
                ids[0] = (ids[0] & 0x3f) | 0x40;
                ids[4] = (ids[4] & 0x3f) | 0x40;
                let mut bytes = vec![0x30, 0x3d, 0x02, 1, 3, 0x30, 0x10, 0x02, 4];
                bytes.extend_from_slice(&ids[..4]);
                bytes.extend_from_slice(&[
                    0x02, 2, 0x20, 0, 0x04, 1, 0x04, 0x02, 1, 3, 0x04, 16, 0x30, 14, 0x04, 0, 0x02,
                    1, 0, 0x02, 1, 0, 0x04, 0, 0x04, 0, 0x04, 0, 0x30, 20, 0x04, 0, 0x04, 0, 0xa0,
                    14, 0x02, 4,
                ]);
                bytes.extend_from_slice(&ids[4..]);
                bytes.extend_from_slice(&[0x02, 1, 0, 0x02, 1, 0, 0x30, 0]);
                bytes
            }
            Protocol::Coap => {
                // Confirmable GET of the root resource. Retain only the response code.
                let mut bytes = vec![0x48, 1, ids[0], ids[1]];
                bytes.extend_from_slice(&ids);
                bytes
            }
            Protocol::Rpcbind => {
                let mut bytes = ids[..4].to_vec();
                // ONC RPC v2, RPCbind v4, NULL procedure, AUTH_NONE.
                for word in [0u32, 2, 100_000, 4, 0, 0, 0, 0, 0] {
                    bytes.extend_from_slice(&word.to_be_bytes());
                }
                bytes
            }
            Protocol::SqlBrowser => vec![0x03], // SSRP unicast discovery.
            Protocol::Nbns => {
                // RFC 1002 NBSTAT (*) Node Status Request with random 16-bit transaction ID.
                let mut bytes = vec![
                    ids[0], ids[1], 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x20, b'C', b'K',
                ];
                bytes.extend_from_slice(&[b'A'; 30]);
                bytes.extend_from_slice(&[0x00, 0x00, 0x21, 0x00, 0x01]);
                bytes
            }
            Protocol::Sip => {
                let hex = hex_token(&ids);
                format!(
                    "OPTIONS sip:nm@invalid SIP/2.0\r\n\
                     Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{hex};rport\r\n\
                     From: <sip:probe@invalid>;tag={tag}\r\n\
                     To: <sip:nm@invalid>\r\n\
                     Call-ID: {hex}@invalid\r\n\
                     CSeq: 1 OPTIONS\r\n\
                     Max-Forwards: 0\r\n\
                     Content-Length: 0\r\n\r\n",
                    tag = &hex[..8],
                )
                .into_bytes()
            }
            Protocol::MemcachedUdp => {
                let mut bytes = vec![ids[0], ids[1], 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
                bytes.extend_from_slice(b"version\r\n");
                bytes
            }
            Protocol::Ike => {
                // RFC 7296 minimal IKEv2 IKE_SA_INIT with non-zero random 8-byte Initiator SPI.
                ids[0] |= 0x01;
                let transforms: &[u8] = &[
                    // Transform 1: ENCR AES-CBC (12), Key Length=128 (0x800e 0x0080)
                    3, 0, 0, 12, 1, 0, 0, 12, 0x80, 0x0e, 0x00, 0x80,
                    // Transform 2: PRF HMAC-SHA2-256 (5)
                    3, 0, 0, 8, 2, 0, 0, 5, // Transform 3: INTEG HMAC-SHA2-256-128 (12)
                    3, 0, 0, 8, 3, 0, 0, 12, // Transform 4: DH Group 14 MODP-2048 (14)
                    0, 0, 0, 8, 4, 0, 0, 14,
                ];
                let proposal_len = (8 + transforms.len()) as u16;
                let sa_len = (4 + usize::from(proposal_len)) as u16;
                let mut sa = Vec::with_capacity(usize::from(sa_len));
                // SA payload header: Next=Nonce(40), Critical=0, Len=48
                sa.extend_from_slice(&[40, 0]);
                sa.extend_from_slice(&sa_len.to_be_bytes());
                // Proposal #1: Last=0, Res=0, Len=44, Num=1, Proto=IKE(1), SPIsize=0, Transforms=4
                sa.extend_from_slice(&[0, 0]);
                sa.extend_from_slice(&proposal_len.to_be_bytes());
                sa.extend_from_slice(&[1, 1, 0, 4]);
                sa.extend_from_slice(transforms);
                // Minimal Nonce payload: Next=0, Critical=0, Len=20 (4 hdr + 16 nonce bytes)
                let mut nonce = vec![0, 0, 0, 20];
                nonce.extend_from_slice(&ids);
                nonce.extend_from_slice(&ids);
                let total_len = (28 + sa.len() + nonce.len()) as u32;
                let mut bytes = Vec::with_capacity(total_len as usize);
                bytes.extend_from_slice(&ids); // Initiator SPI
                bytes.extend_from_slice(&[0u8; 8]); // Responder SPI
                bytes.extend_from_slice(&[33, 0x20, 34, 0x08]); // Next=SA, IKEv2, IKE_SA_INIT, Initiator
                bytes.extend_from_slice(&0u32.to_be_bytes()); // Message ID 0
                bytes.extend_from_slice(&total_len.to_be_bytes());
                bytes.append(&mut sa);
                bytes.extend_from_slice(&nonce);
                bytes
            }
            Protocol::Ipmi => {
                // RMCP v6 / ASF Presence Ping (DSP0136 / IPMI 2.0 §13.2) with random tag.
                ids[0] = (ids[0] & 0x7f) | 0x01;
                vec![
                    0x06, 0x00, 0xff, 0x06, // RMCP header: v6, res, no-ack, ASF class
                    0x00, 0x00, 0x11, 0xbe, // IANA Enterprise: ASF (4542)
                    0x80, ids[0], 0x00, 0x00, // Presence Ping, random tag, res, data len 0
                ]
            }
            Protocol::Cldap => {
                // Connectionless LDAPv3 Root DSE base search (objectClass=*, attr 1.1).
                ids[0] = (ids[0] & 0x3f) | 0x40;
                let mut bytes = vec![0x30, 45, 0x02, 4];
                bytes.extend_from_slice(&ids[..4]);
                bytes.extend_from_slice(&[
                    0x63, 37, 0x04, 0, 0x0a, 1, 0, 0x0a, 1, 0, 0x02, 1, 1, 0x02, 1, 2, 0x01, 1,
                    0xff, 0x87, 11,
                ]);
                bytes.extend_from_slice(b"objectClass");
                bytes.extend_from_slice(&[0x30, 5, 0x04, 3, b'1', b'.', b'1']);
                bytes
            }
            Protocol::L2tp => {
                // RFC 2661 L2TPv2 SCCRQ with random non-zero Assigned Tunnel ID.
                ids[0] |= 0x01;
                let mut bytes = vec![
                    0xc8, 0x02, 0x00, 54, // T=1, L=1, S=1, Ver=2, Length=54
                    0x00, 0x00, 0x00, 0x00, // Tunnel ID=0, Session ID=0
                    0x00, 0x00, 0x00, 0x00, // Ns=0, Nr=0
                    // AVP 0: Message Type = SCCRQ (1)
                    0x80, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                    // AVP 2: Protocol Version = 1.0
                    0x80, 0x08, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00,
                    // AVP 7: Host Name = "nm"
                    0x80, 0x08, 0x00, 0x00, 0x00, 0x07, b'n', b'm',
                    // AVP 3: Framing Capabilities = async + sync
                    0x80, 0x0a, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03,
                    // AVP 9: Assigned Tunnel ID
                    0x80, 0x08, 0x00, 0x00, 0x00, 0x09, ids[0], ids[1],
                ];
                let len = bytes.len() as u16;
                bytes[2..4].copy_from_slice(&len.to_be_bytes());
                bytes
            }
        };
        Self {
            protocol,
            ids,
            bytes,
        }
    }

    pub(super) fn for_udp(service: &str) -> io::Result<Option<Self>> {
        let protocol = match service {
            "snmp" => Protocol::Snmp,
            "coap" => Protocol::Coap,
            "rpcbind_udp" => Protocol::Rpcbind,
            "sql_browser" => Protocol::SqlBrowser,
            "nbns" => Protocol::Nbns,
            "sip" => Protocol::Sip,
            "memcached_udp" => Protocol::MemcachedUdp,
            "ike" => Protocol::Ike,
            "ipmi" => Protocol::Ipmi,
            "cldap" => Protocol::Cldap,
            "l2tp" => Protocol::L2tp,
            _ => return Ok(None),
        };
        Self::new(protocol).map(Some)
    }

    pub(super) fn rpcbind() -> io::Result<Self> {
        Self::new(Protocol::Rpcbind)
    }

    pub(super) fn identify(&self, response: &[u8]) -> Option<Value> {
        match self.protocol {
            Protocol::Snmp => snmp_report(response, &self.ids),
            Protocol::Coap => coap_response(response, &self.ids),
            Protocol::Rpcbind => {
                // An accepted SUCCESS reply to NULL has an empty verifier and body.
                let body = response.strip_prefix(&self.ids[..4])?;
                (body == [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                    .then(|| json!({"rpcbind_version":4,"confirmation":"null_reply"}))
            }
            Protocol::SqlBrowser => sql_browser_response(response),
            Protocol::Nbns => nbns_response(response, &self.ids),
            Protocol::Sip => sip_response(response, &self.ids),
            Protocol::MemcachedUdp => memcached_udp_response(response, &self.ids),
            Protocol::Ike => ike_response(response, &self.ids, &self.bytes),
            Protocol::Ipmi => ipmi_response(response, &self.ids),
            Protocol::Cldap => cldap_response(response, &self.ids),
            Protocol::L2tp => l2tp_response(response, &self.ids),
        }
    }
}

fn ber_uint(input: &mut &[u8], tag: u8) -> Option<u32> {
    let bytes = ber_value(input, tag)?;
    let first = *bytes.first()?;
    if bytes.len() > 5
        || first & 0x80 != 0
        || (first == 0 && bytes.get(1).is_some_and(|next| next & 0x80 == 0))
    {
        return None;
    }
    bytes.iter().try_fold(0u32, |value, byte| {
        value.checked_mul(256)?.checked_add(u32::from(*byte))
    })
}

fn snmp_report(mut response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    let mut message = ber_value(&mut response, 0x30)?;
    if !response.is_empty() || ber_value(&mut message, 0x02)? != [3] {
        return None;
    }
    let mut header = ber_value(&mut message, 0x30)?;
    if ber_value(&mut header, 0x02)? != &ids[..4]
        || !(484..=i32::MAX as u32).contains(&ber_uint(&mut header, 0x02)?)
        || ber_value(&mut header, 0x04)? != [0]
        || ber_value(&mut header, 0x02)? != [3]
        || !header.is_empty()
    {
        return None;
    }
    let mut encoded_usm = ber_value(&mut message, 0x04)?;
    let mut usm = ber_value(&mut encoded_usm, 0x30)?;
    let engine = ber_value(&mut usm, 0x04)?;
    if !encoded_usm.is_empty() || !(5..=32).contains(&engine.len()) {
        return None;
    }
    for _ in 0..2 {
        if ber_uint(&mut usm, 0x02)? > i32::MAX as u32 {
            return None;
        }
    }
    for _ in 0..3 {
        if !ber_value(&mut usm, 0x04)?.is_empty() {
            return None;
        }
    }
    let mut scoped = ber_value(&mut message, 0x30)?;
    let context_engine = ber_value(&mut scoped, 0x04)?;
    if !usm.is_empty()
        || !message.is_empty()
        || (!context_engine.is_empty() && context_engine != engine)
        || !ber_value(&mut scoped, 0x04)?.is_empty()
    {
        return None;
    }
    let mut report = ber_value(&mut scoped, 0xa8)?;
    let request_id = ber_value(&mut report, 0x02)?;
    // A USM error can be reported before the receiver gets the scoped request ID.
    if !scoped.is_empty()
        || (request_id != &ids[4..] && request_id != [0])
        || ber_value(&mut report, 0x02)? != [0]
        || ber_value(&mut report, 0x02)? != [0]
    {
        return None;
    }
    let mut bindings = ber_value(&mut report, 0x30)?;
    let mut binding = ber_value(&mut bindings, 0x30)?;
    // usmStatsUnknownEngineIDs.0 is the expected report for engine discovery.
    if !report.is_empty()
        || !bindings.is_empty()
        || ber_value(&mut binding, 0x06)? != [43, 6, 1, 6, 3, 15, 1, 1, 4, 0]
    {
        return None;
    }
    ber_uint(&mut binding, 0x41)?;
    binding
        .is_empty()
        .then(|| json!({"version":3,"confirmation":"usm_engine_discovery"}))
}

fn coap_option_field(nibble: u8, tail: &mut &[u8]) -> Option<usize> {
    match nibble {
        0..=12 => Some(usize::from(nibble)),
        13 => {
            let (value, rest) = tail.split_first()?;
            *tail = rest;
            Some(13 + usize::from(*value))
        }
        14 => {
            let (value, rest) = tail.split_at_checked(2)?;
            *tail = rest;
            Some(269 + usize::from(u16::from_be_bytes(value.try_into().ok()?)))
        }
        _ => None,
    }
}

fn coap_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    let [0x68, code, id_high, id_low, tail @ ..] = response else {
        return None;
    };
    let (class, detail) = (code >> 5, code & 31);
    if [*id_high, *id_low] != ids[..2] || !matches!(class, 2 | 4 | 5) || *code == 64 {
        return None;
    }
    let mut tail = tail.strip_prefix(ids)?;
    let mut option = 0u16;
    while let Some((header, rest)) = tail.split_first() {
        if *header == 0xff {
            if rest.is_empty() {
                return None;
            }
            break;
        }
        tail = rest;
        let delta = coap_option_field(header >> 4, &mut tail)?;
        option = option.checked_add(u16::try_from(delta).ok()?)?;
        let length = coap_option_field(header & 15, &mut tail)?;
        tail = tail.get(length..)?;
    }
    Some(json!({"version":1,"response_code":format!("{class}.{detail:02}")}))
}

fn sql_browser_response(response: &[u8]) -> Option<Value> {
    let [0x05, lo, hi, data @ ..] = response else {
        return None;
    };
    if data.len() != usize::from(u16::from_le_bytes([*lo, *hi])) {
        return None;
    }
    let instances = std::str::from_utf8(data).ok()?.strip_suffix(";;")?;
    let mut count = 0;
    for instance in instances.split(";;") {
        let mut fields = instance.split(';');
        let (mut server, mut name, mut version) = (false, false, false);
        while let Some(key) = fields.next() {
            let value = fields.next()?;
            if key.is_empty()
                || !key.bytes().all(|byte| byte.is_ascii_alphanumeric())
                || value.is_empty()
                || value.chars().any(char::is_control)
            {
                return None;
            }
            match key {
                "ServerName" if !server => server = true,
                "InstanceName" if !name => name = true,
                "Version" if !version => {
                    let mut parts = value.split('.');
                    if !(2..=4).contains(&parts.clone().count())
                        || !parts.all(|part| part.parse::<u16>().is_ok())
                    {
                        return None;
                    }
                    version = true;
                }
                "ServerName" | "InstanceName" | "Version" => return None,
                _ => {}
            }
        }
        if !(server && name && version) || count >= 64 {
            return None;
        }
        count += 1;
    }
    Some(json!({"instance_count":count,"correlation":"peer_and_receive_window"}))
}

fn hex_token(ids: &[u8; 8]) -> String {
    let mut out = String::with_capacity(16);
    for byte in ids {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn nbns_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    if response.len() < 12 || response[..2] != ids[..2] {
        return None;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    // RFC 1002 §4.2.18 NODE STATUS RESPONSE: QR=1, OPCODE=0, RCODE=0, QDCOUNT=0, ANCOUNT>=1.
    if flags & 0x8000 == 0 || (flags & 0x7800) != 0 {
        return None;
    }
    let rcode = flags & 0x000f;
    let qdcount = u16::from_be_bytes([response[4], response[5]]);
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    if qdcount != 0 || rcode != 0 || ancount == 0 {
        return None;
    }
    // Parse the answer RR_NAME (uncompressed NetBIOS/DNS label sequence ending in 0x00).
    let mut offset = 12usize;
    let mut labels = 0usize;
    loop {
        let len = *response.get(offset)?;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        let next = offset.checked_add(1 + usize::from(len))?;
        if next > response.len() || next - 12 > 255 {
            return None;
        }
        offset = next;
        labels += 1;
    }
    if labels == 0 {
        return None;
    }
    // Validate the NBSTAT answer RR header: TYPE=0x0021, CLASS=0x0001, TTL(4), RDLENGTH(2).
    let rr_header = response.get(offset..offset + 10)?;
    let rr_type = u16::from_be_bytes([rr_header[0], rr_header[1]]);
    let rr_class = u16::from_be_bytes([rr_header[2], rr_header[3]]);
    let rdlength = usize::from(u16::from_be_bytes([rr_header[8], rr_header[9]]));
    offset += 10;
    if rr_type != 0x0021 || rr_class != 0x0001 || rdlength < 1 {
        return None;
    }
    let rdata_end = offset.checked_add(rdlength)?;
    if rdata_end > response.len() {
        return None;
    }
    let num_names = usize::from(*response.get(offset)?);
    let min_rdata = 1usize.checked_add(num_names.checked_mul(18)?)?;
    if min_rdata > rdlength {
        return None;
    }
    Some(json!({
        "confirmation": "node_status_reply",
        "rcode": rcode,
        "answer_count": ancount
    }))
}

fn sip_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    let text = std::str::from_utf8(response).ok()?;
    let header_block = text.split("\r\n\r\n").next()?;
    let mut lines = header_block.split("\r\n");
    let status_line = lines.next()?;
    let rest = status_line.strip_prefix("SIP/2.0 ")?;
    let status_code: u16 = rest
        .split_whitespace()
        .next()
        .and_then(|code| (code.len() == 3).then(|| code.parse().ok()).flatten())
        .filter(|code| (100..=699).contains(code))?;
    let expected_call_id = format!("{}@invalid", hex_token(ids));
    let mut matched_call_id = false;
    let mut matched_cseq = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        let val = value.trim();
        if (key.eq_ignore_ascii_case("call-id") || key.eq_ignore_ascii_case("i"))
            && val == expected_call_id
        {
            matched_call_id = true;
        } else if key.eq_ignore_ascii_case("cseq") && val == "1 OPTIONS" {
            matched_cseq = true;
        }
    }
    (matched_call_id && matched_cseq).then(|| {
        json!({
            "confirmation": "options_response",
            "sip_version": "2.0",
            "status_code": status_code
        })
    })
}

fn memcached_udp_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    if response.len() < 16 || response[..2] != ids[..2] {
        return None;
    }
    let seq = u16::from_be_bytes([response[2], response[3]]);
    let total = u16::from_be_bytes([response[4], response[5]]);
    let reserved = u16::from_be_bytes([response[6], response[7]]);
    if seq != 0 || total == 0 || reserved != 0 {
        return None;
    }
    let payload = std::str::from_utf8(&response[8..]).ok()?;
    let version = payload
        .strip_prefix("VERSION ")?
        .strip_suffix("\r\n")?
        .trim();
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
    {
        return None;
    }
    Some(json!({
        "confirmation": "version_reply",
        "server_version": version
    }))
}

fn ike_response(response: &[u8], ids: &[u8; 8], request: &[u8]) -> Option<Value> {
    if response.len() < 28 || response.len() > 8192 || response == request {
        return None;
    }
    if response[..8] != ids[..8] {
        return None;
    }
    let declared_len =
        u32::from_be_bytes([response[24], response[25], response[26], response[27]]) as usize;
    if declared_len != response.len() {
        return None;
    }
    let next_payload = response[16];
    let version = response[17];
    let major = version >> 4;
    let minor = version & 0x0f;
    let exchange_type = response[18];
    let flags = response[19];
    let msg_id = u32::from_be_bytes([response[20], response[21], response[22], response[23]]);
    if next_payload == 0 {
        return None;
    }
    match major {
        2 => {
            // IKEv2 response: Response bit (0x20) set, Initiator bit (0x08) clear, msg_id == 0.
            if flags & 0x20 == 0 || flags & 0x08 != 0 || msg_id != 0 {
                return None;
            }
            if !matches!(exchange_type, 34 | 37) {
                return None;
            }
        }
        1 => {
            // IKEv1 fallback (e.g. Informational INVALID_MAJOR_VERSION).
            if !matches!(exchange_type, 2 | 4 | 5) {
                return None;
            }
        }
        _ => return None,
    }
    // Walk payload chain to verify structural framing reaches exact packet end.
    let mut offset = 28usize;
    let mut current_type = next_payload;
    let mut payloads = 0usize;
    while current_type != 0 {
        if payloads >= 32 || offset + 4 > response.len() {
            return None;
        }
        let next = response[offset];
        let payload_len = usize::from(u16::from_be_bytes([
            response[offset + 2],
            response[offset + 3],
        ]));
        if payload_len < 4 || offset + payload_len > response.len() {
            return None;
        }
        offset += payload_len;
        current_type = next;
        payloads += 1;
    }
    if offset != response.len() {
        return None;
    }
    Some(json!({
        "confirmation": "ike_response",
        "ike_version": format!("{major}.{minor}"),
        "exchange_type": exchange_type
    }))
}

fn ipmi_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    // RMCP v6 / ASF Presence Pong: 4-byte RMCP + 8-byte ASF header + 16-byte Pong payload = 28 bytes.
    if response.len() != 28 {
        return None;
    }
    if response[..4] != [0x06, 0x00, 0xff, 0x06]
        || response[4..8] != [0x00, 0x00, 0x11, 0xbe]
        || response[8] != 0x40
        || response[9] != ids[0]
        || response[10] != 0x00
        || response[11] != 0x10
    {
        return None;
    }
    let ipmi_supported = response[20] & 0x80 != 0;
    Some(json!({
        "confirmation": "rmcp_asf_pong",
        "rmcp_version": 6,
        "ipmi_supported": ipmi_supported
    }))
}

fn parse_cldap_entry(frame: &mut &[u8]) -> Option<()> {
    let mut entry = ber_value(frame, 0x64)?;
    ber_value(&mut entry, 0x04)?;
    ber_value(&mut entry, 0x30)?;
    let controls_ok = frame.is_empty() || (ber_value(frame, 0xa0).is_some() && frame.is_empty());
    (entry.is_empty() && controls_ok).then_some(())
}

fn parse_cldap_done(frame: &mut &[u8]) -> Option<u8> {
    let mut result = ber_value(frame, 0x65)?;
    let [code @ 0..=127] = *ber_value(&mut result, 0x0a)? else {
        return None;
    };
    ber_value(&mut result, 0x04)?;
    ber_value(&mut result, 0x04)?;
    if result.first() == Some(&0xa3) {
        ber_value(&mut result, 0xa3)?;
    }
    let controls_ok = frame.is_empty() || (ber_value(frame, 0xa0).is_some() && frame.is_empty());
    (result.is_empty() && controls_ok).then_some(code)
}

fn cldap_response(mut response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    let mut first = ber_value(&mut response, 0x30)?;
    if ber_value(&mut first, 0x02)? != &ids[..4] {
        return None;
    }
    match first.first().copied()? {
        0x64 => {
            parse_cldap_entry(&mut first)?;
            if response.is_empty() {
                return Some(json!({
                    "confirmation": "root_dse_search_entry"
                }));
            }
            // Active Directory (MS-ADTS §6.3.3.1), Samba, and OpenLDAP commonly concatenate
            // SearchResultEntry (0x64) + SearchResultDone (0x65) in a single UDP datagram.
            let mut second = ber_value(&mut response, 0x30)?;
            if !response.is_empty() || ber_value(&mut second, 0x02)? != &ids[..4] {
                return None;
            }
            let code = parse_cldap_done(&mut second)?;
            Some(json!({
                "confirmation": "root_dse_search_entry_and_done",
                "result_code": code
            }))
        }
        0x65 => {
            if !response.is_empty() {
                return None;
            }
            let code = parse_cldap_done(&mut first)?;
            Some(json!({
                "confirmation": "root_dse_search_done",
                "result_code": code
            }))
        }
        _ => None,
    }
}

fn l2tp_response(response: &[u8], ids: &[u8; 8]) -> Option<Value> {
    if response.len() < 20 || response.len() > 8192 {
        return None;
    }
    // Control bit (0x80), Length bit (0x40), Sequence bit (0x08), Version 2.
    if response[0] & 0xc8 != 0xc8 || (response[1] & 0x0f) != 2 {
        return None;
    }
    let declared_len = usize::from(u16::from_be_bytes([response[2], response[3]]));
    if declared_len != response.len() {
        return None;
    }
    // Responder MUST set header Tunnel ID to our Assigned Tunnel ID, Session ID = 0, Nr = 1.
    if response[4..6] != ids[..2]
        || response[6..8] != [0x00, 0x00]
        || response[10..12] != [0x00, 0x01]
    {
        return None;
    }
    let mut offset = 12usize;
    let mut message_type: Option<&'static str> = None;
    let mut avp_index = 0usize;
    while offset < response.len() {
        if avp_index >= 64 || offset + 6 > response.len() {
            return None;
        }
        let flags_len = u16::from_be_bytes([response[offset], response[offset + 1]]);
        let avp_len = usize::from(flags_len & 0x03ff);
        let vendor = u16::from_be_bytes([response[offset + 2], response[offset + 3]]);
        let attr = u16::from_be_bytes([response[offset + 4], response[offset + 5]]);
        if avp_len < 6 || offset + avp_len > response.len() {
            return None;
        }
        if avp_index == 0 {
            if vendor != 0 || attr != 0 || avp_len != 8 {
                return None;
            }
            let value = u16::from_be_bytes([response[offset + 6], response[offset + 7]]);
            message_type = match value {
                2 => Some("sccrp"),
                4 => Some("stopccn"),
                _ => return None,
            };
        }
        offset += avp_len;
        avp_index += 1;
    }
    let message_type = message_type?;
    Some(json!({
        "confirmation": "l2tp_control",
        "protocol_version": 2,
        "message_type": message_type
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(tag: u8, fields: &[&[u8]]) -> Vec<u8> {
        let length: usize = fields.iter().map(|field| field.len()).sum();
        assert!(length < 128);
        let mut value = vec![tag, length as u8];
        value.extend(fields.iter().copied().flatten());
        value
    }

    fn discovery_report(ids: &[u8; 8], request_id: &[u8], counter: u8) -> Vec<u8> {
        let engine = [0x80, 0, 0, 1, 1];
        let engine = message(0x04, &[&engine]);
        let nil = [0x04, 0];
        let zero = [0x02, 1, 0];
        let usm = message(0x30, &[&engine, &zero, &zero, &nil, &nil, &nil]);
        let header = message(
            0x30,
            &[
                &message(0x02, &[&ids[..4]]),
                &[0x02, 2, 0x20, 0],
                &[0x04, 1, 0],
                &[0x02, 1, 3],
            ],
        );
        let binding = message(
            0x30,
            &[
                &[0x06, 10, 43, 6, 1, 6, 3, 15, 1, 1, counter, 0],
                &[0x41, 1, 1],
            ],
        );
        let report = message(
            0xa8,
            &[
                &message(0x02, &[request_id]),
                &zero,
                &zero,
                &message(0x30, &[&binding]),
            ],
        );
        let scoped = message(0x30, &[&engine, &nil, &report]);
        message(
            0x30,
            &[&[0x02, 1, 3], &header, &message(0x04, &[&usm]), &scoped],
        )
    }

    #[test]
    fn snmpv3_requires_correlated_usm_discovery_report() {
        let request = Request::with_ids(Protocol::Snmp, [1, 2, 3, 4, 5, 6, 7, 8]);
        let mut encoded = request.bytes.as_slice();
        assert!(ber_value(&mut encoded, 0x30).is_some());
        assert!(encoded.is_empty());
        let ids = request.ids;
        let valid = discovery_report(&ids, &ids[4..], 4);
        assert_eq!(request.identify(&valid).unwrap()["version"], 3);
        assert!(request.identify(&discovery_report(&ids, &[0], 4)).is_some());
        let mut wrong_ids = ids;
        wrong_ids[3] ^= 1;
        for invalid in [
            discovery_report(&wrong_ids, &ids[4..], 4),
            discovery_report(&ids, &[42], 4),
            discovery_report(&ids, &ids[4..], 5),
            valid[..valid.len() - 1].to_vec(),
            request.bytes.clone(),
        ] {
            assert!(request.identify(&invalid).is_none());
        }
    }

    #[test]
    fn coap_requires_piggybacked_response_with_matching_token_and_options() {
        let request = Request::with_ids(Protocol::Coap, [1, 2, 3, 4, 5, 6, 7, 8]);
        let mut reply = request.bytes.clone();
        reply[..2].copy_from_slice(&[0x68, 132]); // 4.04 is valid protocol evidence.
        assert_eq!(request.identify(&reply).unwrap()["response_code"], "4.04");
        let mut wrong_token = reply.clone();
        wrong_token[4] ^= 1;
        assert!(request.identify(&wrong_token).is_none());
        assert!(request.identify(&[0x60, 0, 1, 2]).is_none());
        assert!(request.identify(&request.bytes).is_none());
        for invalid_option in [&[0x0d][..], &[0x1f], &[0xff], &[0x03, 1]] {
            let mut invalid = reply.clone();
            invalid.extend_from_slice(invalid_option);
            assert!(request.identify(&invalid).is_none());
        }
    }

    #[test]
    fn rpcbind_accepts_only_a_matching_successful_null_reply() {
        let request = Request::with_ids(Protocol::Rpcbind, [1; 8]);
        let mut response = [0; 24];
        response[..4].copy_from_slice(&request.ids[..4]);
        response[7] = 1;
        assert_eq!(request.identify(&response).unwrap()["rpcbind_version"], 4);
        assert!(request.identify(&response[..23]).is_none());
        response[0] ^= 1;
        assert!(request.identify(&response).is_none());
        response[0] ^= 1;
        response[23] = 1;
        assert!(request.identify(&response).is_none());
    }

    #[test]
    fn sql_browser_validates_records_and_only_retains_count() {
        let record = "ServerName;internal;InstanceName;PRIVATE;IsClustered;No;Version;15.0.2000.5;tcp;1433;;";
        let records = record.repeat(2);
        let mut reply = vec![0x05];
        reply.extend_from_slice(&(records.len() as u16).to_le_bytes());
        reply.extend_from_slice(records.as_bytes());
        assert_eq!(
            sql_browser_response(&reply),
            Some(json!({"instance_count":2,"correlation":"peer_and_receive_window"}))
        );
        reply[5] = b'x'; // Loss of a required key in an otherwise well-framed response.
        assert!(sql_browser_response(&reply).is_none());
        reply[5] = b'r';
        reply[1] ^= 1;
        assert!(sql_browser_response(&reply).is_none());
    }

    fn nbns_valid_reply(tx_id: [u8; 2], num_names: u8, extra_stats_len: usize) -> Vec<u8> {
        let rdlength = 1 + usize::from(num_names) * 18 + extra_stats_len;
        let mut reply = vec![
            tx_id[0], tx_id[1], 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0,
        ];
        // Encoded NetBIOS '*' name: 0x20, 'C', 'K', 30 * 'A', 0x00.
        reply.push(0x20);
        reply.extend_from_slice(b"CK");
        reply.extend_from_slice(&[b'A'; 30]);
        reply.push(0x00);
        // TYPE=NBSTAT (0x0021), CLASS=IN (0x0001), TTL=0, RDLENGTH.
        reply.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        reply.extend_from_slice(&(rdlength as u16).to_be_bytes());
        // RDATA: NUMBER_OF_NAMES + 18-byte name entries + statistics.
        reply.push(num_names);
        reply.extend(std::iter::repeat_n(0x20u8, usize::from(num_names) * 18));
        reply.extend(std::iter::repeat_n(0u8, extra_stats_len));
        reply
    }

    #[test]
    fn nbns_requires_matching_tx_id_and_valid_nbstat_answer_rr() {
        let request = Request::with_ids(Protocol::Nbns, [0xab, 0xcd, 0, 0, 0, 0, 0, 0]);
        assert!(request.identify(&request.bytes).is_none());

        let reply = nbns_valid_reply([0xab, 0xcd], 1, 46);
        let parsed = request.identify(&reply).unwrap();
        assert_eq!(parsed["confirmation"], "node_status_reply");
        assert_eq!(parsed["rcode"], 0);
        assert_eq!(parsed["answer_count"], 1);

        // Wrong transaction ID must be rejected.
        let mut wrong_tx = reply.clone();
        wrong_tx[0] ^= 1;
        assert!(request.identify(&wrong_tx).is_none());

        // DNS NXDOMAIN (RCODE=3) and REFUSED (RCODE=5) replies with QDCOUNT=1, ANCOUNT=0 must be rejected.
        for rcode in [3u8, 5u8] {
            let mut dns_err = request.bytes.clone();
            dns_err[2] = 0x81; // QR=1, RD=1
            dns_err[3] = 0x80 | rcode; // RA=1, RCODE=3 or 5
            assert!(
                request.identify(&dns_err).is_none(),
                "DNS error RCODE={rcode} must not match NBNS"
            );
        }

        // Non-zero QDCOUNT or zero ANCOUNT must be rejected.
        let mut nonzero_qd = reply.clone();
        nonzero_qd[5] = 1;
        assert!(request.identify(&nonzero_qd).is_none());
        let mut zero_an = reply.clone();
        zero_an[7] = 0;
        assert!(request.identify(&zero_an).is_none());

        // Wrong RR TYPE (e.g., DNS A record 0x0001 instead of NBSTAT 0x0021) or CLASS must be rejected.
        let mut wrong_type = reply.clone();
        wrong_type[47] = 0x01;
        assert!(request.identify(&wrong_type).is_none());
        let mut wrong_class = reply.clone();
        wrong_class[49] = 0x03;
        assert!(request.identify(&wrong_class).is_none());

        // RDLENGTH=0, truncated RDATA, and num_names overflowing RDLENGTH must be rejected.
        let mut zero_rdlen = nbns_valid_reply([0xab, 0xcd], 0, 0);
        zero_rdlen[54] = 0;
        zero_rdlen[55] = 0;
        assert!(request.identify(&zero_rdlen).is_none());

        let truncated = reply[..reply.len() - 1].to_vec();
        assert!(request.identify(&truncated).is_none());

        let mut overflowing_names = nbns_valid_reply([0xab, 0xcd], 0, 10);
        overflowing_names[56] = 2; // Claims 2 * 18 = 36 bytes inside RDLENGTH=11.
        assert!(request.identify(&overflowing_names).is_none());

        // All-zero payload after header must be rejected.
        let mut zero_body = vec![0xab, 0xcd, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0];
        zero_body.extend_from_slice(&[0u8; 50]);
        assert!(request.identify(&zero_body).is_none());
    }

    #[test]
    fn sip_requires_correlated_call_id_and_cseq() {
        let request = Request::with_ids(Protocol::Sip, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(
            std::str::from_utf8(&request.bytes)
                .unwrap()
                .contains(";rport\r\n")
        );
        let token = hex_token(&request.ids);
        let valid = format!(
            "SIP/2.0 200 OK\r\nCall-ID: {token}@invalid\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
        );
        let parsed = request.identify(valid.as_bytes()).unwrap();
        assert_eq!(parsed["status_code"], 200);
        assert!(request.identify(&request.bytes).is_none());
        let wrong_call = valid.replace(&token, "0000000000000000");
        assert!(request.identify(wrong_call.as_bytes()).is_none());
    }

    #[test]
    fn memcached_udp_validates_frame_header_and_version_reply() {
        let request = Request::with_ids(Protocol::MemcachedUdp, [0x12, 0x34, 0, 0, 0, 0, 0, 0]);
        assert!(request.identify(&request.bytes).is_none());
        let mut reply = vec![0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
        reply.extend_from_slice(b"VERSION 1.6.38\r\n");
        let parsed = request.identify(&reply).unwrap();
        assert_eq!(parsed["server_version"], "1.6.38");
        reply[0] ^= 1;
        assert!(request.identify(&reply).is_none());
    }

    #[test]
    fn ike_correlates_spi_and_validates_payload_chain() {
        let request = Request::with_ids(Protocol::Ike, [0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8]);
        assert!(request.identify(&request.bytes).is_none());

        // Verify the IKEv2 request payload chain (Header -> SA -> Proposal -> 4 Transforms -> Nonce)
        // walks cleanly to request.bytes.len().
        let total_len = u32::from_be_bytes([
            request.bytes[24],
            request.bytes[25],
            request.bytes[26],
            request.bytes[27],
        ]) as usize;
        assert_eq!(total_len, request.bytes.len());
        let mut next_payload = request.bytes[16];
        let mut offset = 28usize;
        assert_eq!(next_payload, 33); // SA
        let sa_next = request.bytes[offset];
        let sa_len = usize::from(u16::from_be_bytes([
            request.bytes[offset + 2],
            request.bytes[offset + 3],
        ]));
        assert_eq!(sa_len, 48);
        let prop_offset = offset + 4;
        let prop_len = usize::from(u16::from_be_bytes([
            request.bytes[prop_offset + 2],
            request.bytes[prop_offset + 3],
        ]));
        assert_eq!(prop_len, 44);
        assert_eq!(4 + prop_len, sa_len);
        let mut t_off = prop_offset + 8;
        let mut t_count = 0usize;
        while t_off < prop_offset + prop_len {
            let t_len = usize::from(u16::from_be_bytes([
                request.bytes[t_off + 2],
                request.bytes[t_off + 3],
            ]));
            t_off += t_len;
            t_count += 1;
        }
        assert_eq!(t_count, 4);
        assert_eq!(t_off, prop_offset + prop_len);
        offset += sa_len;
        next_payload = sa_next;
        assert_eq!(next_payload, 40); // Nonce
        let nonce_next = request.bytes[offset];
        let nonce_len = usize::from(u16::from_be_bytes([
            request.bytes[offset + 2],
            request.bytes[offset + 3],
        ]));
        assert_eq!(nonce_next, 0);
        assert_eq!(offset + nonce_len, request.bytes.len());

        // Valid IKEv2 IKE_SA_INIT Notify (NO_PROPOSAL_CHOSEN) response.
        let mut reply = Vec::new();
        reply.extend_from_slice(&request.ids);
        reply.extend_from_slice(&[0xaa; 8]); // Responder SPI
        reply.extend_from_slice(&[41, 0x20, 34, 0x20]); // Next=Notify, v2.0, IKE_SA_INIT, Response
        reply.extend_from_slice(&0u32.to_be_bytes());
        reply.extend_from_slice(&36u32.to_be_bytes());
        reply.extend_from_slice(&[0, 0, 0, 8, 0, 0, 0, 14]); // Notify payload (8 bytes)
        let parsed = request.identify(&reply).unwrap();
        assert_eq!(parsed["ike_version"], "2.0");
        assert_eq!(parsed["exchange_type"], 34);

        // Wrong SPI rejected.
        let mut wrong_spi = reply.clone();
        wrong_spi[0] ^= 0xff;
        assert!(request.identify(&wrong_spi).is_none());

        // Truncated payload chain rejected.
        let mut bad_len = reply.clone();
        bad_len[31] = 12;
        assert!(request.identify(&bad_len).is_none());
    }

    #[test]
    fn ipmi_validates_asf_presence_pong_tag_and_length() {
        let request = Request::with_ids(Protocol::Ipmi, [0x42, 0, 0, 0, 0, 0, 0, 0]);
        assert!(request.identify(&request.bytes).is_none());

        let mut pong = vec![
            0x06,
            0x00,
            0xff,
            0x06,
            0x00,
            0x00,
            0x11,
            0xbe,
            0x40,
            request.ids[0],
            0x00,
            0x10,
        ];
        pong.extend_from_slice(&[
            0x00, 0x00, 0x11, 0xbe, 0, 0, 0, 0, 0x81, 0x00, 0, 0, 0, 0, 0, 0,
        ]);
        let parsed = request.identify(&pong).unwrap();
        assert_eq!(parsed["ipmi_supported"], true);

        let mut wrong_tag = pong.clone();
        wrong_tag[9] ^= 1;
        assert!(request.identify(&wrong_tag).is_none());
        assert!(request.identify(&pong[..27]).is_none());
    }

    #[test]
    fn cldap_correlates_message_id_and_rejects_mismatch() {
        let request = Request::with_ids(Protocol::Cldap, [0x51, 0x02, 0x03, 0x04, 0, 0, 0, 0]);
        assert!(request.identify(&request.bytes).is_none());

        let done = message(
            0x30,
            &[
                &message(0x02, &[&request.ids[..4]]),
                &message(0x65, &[&[0x0a, 1, 0], &[0x04, 0], &[0x04, 0]]),
            ],
        );
        let parsed = request.identify(&done).unwrap();
        assert_eq!(parsed["confirmation"], "root_dse_search_done");
        assert_eq!(parsed["result_code"], 0);

        let entry = message(
            0x30,
            &[
                &message(0x02, &[&request.ids[..4]]),
                &message(0x64, &[&[0x04, 0], &[0x30, 0]]),
            ],
        );
        assert_eq!(
            request.identify(&entry).unwrap()["confirmation"],
            "root_dse_search_entry"
        );

        // Concatenated SearchResultEntry + SearchResultDone in a single UDP datagram (AD / Samba).
        let mut combined = entry.clone();
        combined.extend_from_slice(&done);
        let parsed_combined = request.identify(&combined).unwrap();
        assert_eq!(
            parsed_combined["confirmation"],
            "root_dse_search_entry_and_done"
        );
        assert_eq!(parsed_combined["result_code"], 0);

        // Concatenated with trailing garbage rejected.
        let mut trailing = combined.clone();
        trailing.push(0x00);
        assert!(request.identify(&trailing).is_none());

        // Concatenated with mismatched second messageID rejected.
        let mut wrong_second = entry.clone();
        let mut bad_done = done.clone();
        bad_done[4] ^= 1;
        wrong_second.extend_from_slice(&bad_done);
        assert!(request.identify(&wrong_second).is_none());

        let mut wrong_id = done.clone();
        wrong_id[4] ^= 1;
        assert!(request.identify(&wrong_id).is_none());
    }

    #[test]
    fn l2tp_correlates_assigned_tunnel_id_and_avp_framing() {
        let request = Request::with_ids(Protocol::L2tp, [0x33, 0x44, 0, 0, 0, 0, 0, 0]);
        assert!(request.identify(&request.bytes).is_none());

        let reply = vec![
            0xc8,
            0x02,
            0x00,
            20, // Control, Length, Seq, v2, len=20
            request.ids[0],
            request.ids[1],
            0x00,
            0x00, // Tunnel ID matches, Session=0
            0x00,
            0x00,
            0x00,
            0x01, // Ns=0, Nr=1
            0x80,
            0x08,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x02, // Message Type = SCCRP (2)
        ];
        let parsed = request.identify(&reply).unwrap();
        assert_eq!(parsed["message_type"], "sccrp");

        let mut wrong_tid = reply.clone();
        wrong_tid[4] ^= 1;
        assert!(request.identify(&wrong_tid).is_none());

        let mut wrong_nr = reply.clone();
        wrong_nr[11] = 0;
        assert!(request.identify(&wrong_nr).is_none());
    }
}
