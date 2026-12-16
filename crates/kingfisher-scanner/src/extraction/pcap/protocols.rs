//! What the reassembled streams and datagrams say: HTTP messages (chunked, gzip and deflate
//! bodies decoded) and the credentials that protocols carry in fields with no keyword of their own.
use std::{borrow::Cow, io::Read};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

/// A credential field: `<field> = "<value>"` followed by where it was seen.
pub(super) struct Credential {
    pub field: String,
    pub value: String,
    pub detail: String,
}

fn credential(field: &str, value: &[u8], detail: String) -> Option<Credential> {
    let value = printable(value);
    (!value.trim().is_empty()).then(|| Credential { field: field.to_owned(), value, detail })
}

/// Text for a line: control characters become spaces and a quote is escaped.
fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace('"', "\\\"")
}

// ---------------------------------------------------------------------------------------------
// BER (SNMP, LDAP)

/// One BER element: its tag, its content and what follows it.
fn ber(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let first = *data.get(1)?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = data.get(2..2 + count)?;
        (bytes.iter().fold(0usize, |length, &byte| (length << 8) | usize::from(byte)), 2 + count)
    };
    let end = header.checked_add(length)?;
    Some((tag, data.get(header..end)?, data.get(end..)?))
}

/// The community string of an SNMPv1 or v2c datagram (SNMPv3 has none).
pub(super) fn snmp(sport: u16, dport: u16, payload: &[u8]) -> Option<Credential> {
    if ![sport, dport].iter().any(|port| matches!(port, 161 | 162)) {
        return None;
    }
    let (0x30, message, _) = ber(payload)? else { return None };
    let (0x02, version, rest) = ber(message)? else { return None };
    let version = match version {
        [0] => "SNMPv1",
        [1] => "SNMPv2c",
        _ => return None,
    };
    let (0x04, community, rest) = ber(rest)? else { return None };
    let (pdu, _, _) = ber(rest)?;
    let kind = match pdu {
        0xa0 => "GetRequest",
        0xa1 => "GetNextRequest",
        0xa2 => "Response",
        0xa3 => "SetRequest",
        0xa4 => "Trap",
        0xa5 => "GetBulkRequest",
        0xa6 => "InformRequest",
        0xa7 => "SNMPv2-Trap",
        _ => return None,
    };
    credential("snmp.community", community, format!("{version} {kind}"))
}

/// The password of every LDAP simple bind of a stream (an empty one is an anonymous bind).
fn ldap(stream: &[u8]) -> Vec<Credential> {
    let mut found = Vec::new();
    let mut rest = stream;
    for _ in 0..64 {
        let Some((0x30, message, next)) = ber(rest) else { break };
        rest = next;
        let Some((0x02, _, after_id)) = ber(message) else { break };
        // A bind request: version, name, then the context tag 0 of a simple password.
        let Some((0x60, bind, _)) = ber(after_id) else { continue };
        let Some((0x02, _, after_version)) = ber(bind) else { continue };
        let Some((0x04, name, after_name)) = ber(after_version) else { continue };
        let Some((0x80, password, _)) = ber(after_name) else { continue };
        let detail = format!("simple bind, dn=\"{}\"", printable(name));
        found.extend(credential("ldap.simple_bind.password", password, detail));
    }
    found
}

// ---------------------------------------------------------------------------------------------
// MQTT

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([length[0], length[1]])))
    }

    fn varint(&mut self) -> Option<usize> {
        let mut value = 0usize;
        for shift in [0, 7, 14, 21] {
            let byte = self.u8()?;
            value |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
}

/// The user name and password of an MQTT CONNECT packet.
fn mqtt(stream: &[u8]) -> Vec<Credential> {
    let parse = || -> Option<Vec<Credential>> {
        let mut packet = Reader(stream);
        if packet.u8()? != 0x10 {
            return None;
        }
        let length = packet.varint()?;
        // A capture may end inside the packet: read what is there.
        let mut body = Reader(&packet.0[..length.min(packet.0.len())]);
        if !matches!(body.string()?, b"MQTT" | b"MQIsdp") {
            return None;
        }
        let level = body.u8()?;
        let flags = body.u8()?;
        body.take(2)?;
        let skip_properties = |body: &mut Reader| -> Option<()> {
            if level == 5 {
                let size = body.varint()?;
                body.take(size)?;
            }
            Some(())
        };
        skip_properties(&mut body)?;
        let client = body.string()?;
        if flags & 0x04 != 0 {
            skip_properties(&mut body)?;
            body.string()?;
            body.string()?;
        }
        let detail = format!("client id=\"{}\"", printable(client));
        let mut found = Vec::new();
        if flags & 0x80 != 0 {
            found.extend(credential("mqtt.username", body.string()?, detail.clone()));
        }
        if flags & 0x40 != 0 {
            found.extend(credential("mqtt.password", body.string()?, detail));
        }
        Some(found)
    };
    parse().unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// Clear-text commands (FTP, POP3, IMAP, SMTP)

fn service(sport: u16, dport: u16) -> &'static str {
    let on = |port| sport == port || dport == port;
    if on(21) {
        "ftp"
    } else if on(110) {
        "pop3"
    } else if on(143) {
        "imap"
    } else if on(25) || on(587) {
        "smtp"
    } else {
        "text"
    }
}

fn is_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(256)];
    !head.is_empty() && head.iter().all(|&byte| matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
}

fn decoded(line: &str) -> Option<Vec<u8>> {
    STANDARD.decode(line.trim()).ok()
}

/// An IMAP argument: a quoted string or an atom, and what follows it.
fn argument(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if let Some(quoted) = text.strip_prefix('"') {
        let end = quoted.find('"')?;
        Some((&quoted[..end], &quoted[end + 1..]))
    } else {
        let end = text.find(' ').unwrap_or(text.len());
        (end > 0).then(|| (&text[..end], &text[end..]))
    }
}

enum Auth {
    None,
    Plain,
    LoginUser,
    LoginPassword(String),
}

fn commands(sport: u16, dport: u16, stream: &[u8]) -> Vec<Credential> {
    if !is_text(stream) {
        return Vec::new();
    }
    let service = service(sport, dport);
    let mut found = Vec::new();
    let mut user: Option<String> = None;
    let mut auth = Auth::None;
    for line in String::from_utf8_lossy(stream).lines().take(4096) {
        let line = line.trim();
        match std::mem::replace(&mut auth, Auth::None) {
            Auth::Plain => {
                found.extend(plain(line));
                continue;
            }
            Auth::LoginUser => {
                auth = Auth::LoginPassword(
                    decoded(line).map(|name| printable(&name)).unwrap_or_default(),
                );
                continue;
            }
            Auth::LoginPassword(name) => {
                if let Some(password) = decoded(line) {
                    found.extend(credential(
                        "smtp.password",
                        &password,
                        format!("AUTH LOGIN, user=\"{name}\""),
                    ));
                }
                continue;
            }
            Auth::None => {}
        }
        let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
        if command.eq_ignore_ascii_case("USER") {
            user = Some(printable(rest.trim().as_bytes()));
        } else if command.eq_ignore_ascii_case("PASS")
            && let Some(name) = user.take()
        {
            found.extend(credential(
                &format!("{service}.password"),
                rest.trim().as_bytes(),
                format!("user=\"{name}\""),
            ));
        } else if command.eq_ignore_ascii_case("AUTH") {
            let (mechanism, inline) = rest.split_once(' ').unwrap_or((rest, ""));
            if mechanism.eq_ignore_ascii_case("PLAIN") {
                if inline.trim().is_empty() {
                    auth = Auth::Plain;
                } else {
                    found.extend(plain(inline));
                }
            } else if mechanism.eq_ignore_ascii_case("LOGIN") {
                if inline.trim().is_empty() {
                    auth = Auth::LoginUser;
                } else {
                    auth = Auth::LoginPassword(
                        decoded(inline).map(|name| printable(&name)).unwrap_or_default(),
                    );
                }
            }
        } else if let Some((verb, arguments)) = rest.split_once(' ')
            && verb == "LOGIN"
            && (1..=16).contains(&command.len())
            && command.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && let Some((name, after)) = argument(arguments)
            && let Some((password, after)) = argument(after)
            && after.trim().is_empty()
        {
            found.extend(credential(
                "imap.password",
                password.as_bytes(),
                format!("user=\"{}\"", printable(name.as_bytes())),
            ));
        }
    }
    found
}

/// SMTP `AUTH PLAIN`: base64 of `authzid NUL authcid NUL password`.
fn plain(line: &str) -> Option<Credential> {
    let bytes = decoded(line)?;
    let mut parts = bytes.split(|&byte| byte == 0);
    let (_, name, password) = (parts.next()?, parts.next()?, parts.next()?);
    credential("smtp.password", password, format!("AUTH PLAIN, user=\"{}\"", printable(name)))
}

/// Every credential a reassembled stream carries.
pub(super) fn stream_credentials(sport: u16, dport: u16, stream: &[u8]) -> Vec<Credential> {
    let mut found = ldap(stream);
    found.extend(mqtt(stream));
    found.extend(commands(sport, dport, stream));
    found
}

// ---------------------------------------------------------------------------------------------
// HTTP

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

fn is_http(stream: &[u8]) -> bool {
    stream.starts_with(b"HTTP/1.") || METHODS.iter().any(|method| stream.starts_with(method))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Identity,
    Gzip,
    Deflate,
}

/// The stream with every message's body decoded: `Transfer-Encoding: chunked` removed and
/// `Content-Encoding: gzip` or `deflate` expanded, all of them together to at most `max_decoded`
/// bytes (a body past it stays encoded). `None` when the stream is not HTTP.
pub(super) fn http(stream: &[u8], max_decoded: Option<usize>) -> Option<Vec<u8>> {
    if !is_http(stream) {
        return None;
    }
    let mut budget = max_decoded;
    let mut out = Vec::with_capacity(stream.len());
    let mut at = 0;
    while at < stream.len() {
        let rest = &stream[at..];
        let Some(head_end) = find(rest, b"\r\n\r\n") else {
            out.extend_from_slice(rest);
            break;
        };
        let head = &rest[..head_end];
        let response = head.starts_with(b"HTTP/");
        let mut length = None;
        let mut chunked = false;
        let mut encoding = Encoding::Identity;
        for line in head.split(|&byte| byte == b'\n').skip(1) {
            let line = String::from_utf8_lossy(line);
            let Some((name, value)) = line.split_once(':') else { continue };
            let value = value.trim().to_ascii_lowercase();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse::<usize>().ok(),
                "transfer-encoding" => chunked = value.contains("chunked"),
                "content-encoding" if value.contains("gzip") => encoding = Encoding::Gzip,
                "content-encoding" if value.contains("deflate") => encoding = Encoding::Deflate,
                _ => {}
            }
        }
        let body_start = head_end + 4;
        let available = &rest[body_start..];
        let (body, used): (Cow<[u8]>, usize) = if chunked {
            let (body, used) = dechunk(available);
            (Cow::Owned(body), used)
        } else if let Some(length) = length {
            let used = length.min(available.len());
            (Cow::Borrowed(&available[..used]), used)
        } else if response {
            (Cow::Borrowed(available), available.len())
        } else {
            (Cow::Borrowed(&available[..0]), 0)
        };
        out.extend_from_slice(head);
        out.extend_from_slice(b"\r\n\r\n");
        let expanded = if budget == Some(0) { None } else { inflate(encoding, &body, budget) };
        match expanded {
            Some(expanded) => {
                budget = budget.map(|left| left.saturating_sub(expanded.len()));
                out.extend_from_slice(&expanded);
            }
            None => out.extend_from_slice(&body),
        }
        out.push(b'\n');
        at += body_start + used;
    }
    Some(out)
}

/// The data of a chunked body and how many bytes it took; a body that is cut off ends early.
fn dechunk(data: &[u8]) -> (Vec<u8>, usize) {
    let mut body = Vec::new();
    let mut at = 0;
    while let Some(line_end) = data[at..].iter().position(|&byte| byte == b'\n') {
        let line = String::from_utf8_lossy(&data[at..at + line_end]);
        let size = line.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size, 16) else { break };
        at += line_end + 1;
        if size == 0 {
            // The trailers end at an empty line.
            while let Some(end) = data[at..].iter().position(|&byte| byte == b'\n') {
                let empty = data[at..at + end].trim_ascii().is_empty();
                at += end + 1;
                if empty {
                    break;
                }
            }
            break;
        }
        let end = at.saturating_add(size).min(data.len());
        body.extend_from_slice(&data[at..end]);
        at = end;
        // The CRLF that follows the chunk data.
        at = (at + 2).min(data.len());
    }
    (body, at)
}

fn inflate(encoding: Encoding, data: &[u8], max: Option<usize>) -> Option<Vec<u8>> {
    let limit = max.map_or(u64::MAX, |max| max as u64);
    let mut out = Vec::new();
    match encoding {
        Encoding::Identity => return None,
        // A damaged stream still gives what was decoded before the damage.
        Encoding::Gzip => {
            let _ = GzDecoder::new(data).take(limit).read_to_end(&mut out);
        }
        Encoding::Deflate => {
            let _ = ZlibDecoder::new(data).take(limit).read_to_end(&mut out);
            if out.is_empty() {
                let _ = DeflateDecoder::new(data).take(limit).read_to_end(&mut out);
            }
        }
    }
    (!out.is_empty()).then_some(out)
}
