use std::io::Write;

use flate2::{
    Compression,
    write::{GzEncoder, ZlibEncoder},
};

use super::*;
use crate::scan_control::{CancellationToken, ScanAborted};

const CLIENT: [u8; 4] = [10, 0, 0, 5];
const SERVER: [u8; 4] = [10, 0, 0, 20];

// ---------------------------------------------------------------------------------------------
// Writers: frames, then a capture file.

fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8, l4: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0];
    ip.extend((20 + l4.len() as u16).to_be_bytes());
    ip.extend([0, 1, 0, 0, 64, protocol, 0, 0]);
    ip.extend(src);
    ip.extend(dst);
    ip.extend(l4);
    ip
}

fn tcp_segment(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend(sport.to_be_bytes());
    tcp.extend(dport.to_be_bytes());
    tcp.extend(seq.to_be_bytes());
    tcp.extend(0u32.to_be_bytes());
    tcp.extend([5 << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
    tcp.extend(payload);
    tcp
}

fn udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend(sport.to_be_bytes());
    udp.extend(dport.to_be_bytes());
    udp.extend((8 + payload.len() as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(payload);
    udp
}

fn ethernet(ip: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    frame.extend(ip);
    frame
}

/// A data segment of the flow `CLIENT:sport -> SERVER:dport`.
fn segment(sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    ethernet(&ipv4(CLIENT, SERVER, 6, &tcp_segment(sport, dport, seq, 0x18, payload)))
}

fn syn(sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    ethernet(&ipv4(CLIENT, SERVER, 6, &tcp_segment(sport, dport, seq, 0x02, b"")))
}

fn classic(link: u32, frames: &[Vec<u8>], big: bool) -> Vec<u8> {
    let w32 = |value: u32| if big { value.to_be_bytes() } else { value.to_le_bytes() };
    let w16 = |value: u16| if big { value.to_be_bytes() } else { value.to_le_bytes() };
    let mut out = if big { vec![0xa1, 0xb2, 0xc3, 0xd4] } else { vec![0xd4, 0xc3, 0xb2, 0xa1] };
    out.extend(w16(2));
    out.extend(w16(4));
    out.extend(w32(0));
    out.extend(w32(0));
    out.extend(w32(65535));
    out.extend(w32(link));
    for frame in frames {
        out.extend(w32(1_700_000_000));
        out.extend(w32(0));
        out.extend(w32(frame.len() as u32));
        out.extend(w32(frame.len() as u32));
        out.extend(frame);
    }
    out
}

fn pcapng(link: u16, frames: &[Vec<u8>], big: bool) -> Vec<u8> {
    let w32 = |value: u32| if big { value.to_be_bytes() } else { value.to_le_bytes() };
    let w16 = |value: u16| if big { value.to_be_bytes() } else { value.to_le_bytes() };
    let block = |kind: u32, body: &[u8]| {
        let mut out = Vec::new();
        out.extend(w32(kind));
        out.extend(w32(12 + body.len() as u32));
        out.extend(body);
        out.extend(w32(12 + body.len() as u32));
        out
    };
    let mut section = Vec::new();
    section.extend(w32(0x1a2b_3c4d));
    section.extend(w16(1));
    section.extend(w16(0));
    section.extend([0xff; 8]);
    let mut out = Vec::new();
    // The section header type reads the same in both byte orders.
    out.extend(block(0, &section).iter().enumerate().map(|(index, &byte)| match index {
        0..4 => [0x0a, 0x0d, 0x0d, 0x0a][index],
        _ => byte,
    }));
    let mut interface = Vec::new();
    interface.extend(w16(link));
    interface.extend(w16(0));
    interface.extend(w32(65535));
    out.extend(block(1, &interface));
    for frame in frames {
        let mut packet = Vec::new();
        packet.extend(w32(0));
        packet.extend(w32(0));
        packet.extend(w32(0));
        packet.extend(w32(frame.len() as u32));
        packet.extend(w32(frame.len() as u32));
        packet.extend(frame);
        packet.resize(packet.len().next_multiple_of(4), 0);
        out.extend(block(6, &packet));
    }
    out
}

fn run(capture: &[u8]) -> Vec<(String, Vec<u8>)> {
    extract_pcap(capture, ResourceLimits::default(), &ScanControl::default()).unwrap()
}

fn text(out: &[(String, Vec<u8>)], name: &str) -> String {
    out.iter()
        .filter(|(part, _)| part == name)
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        .collect()
}

fn streams(out: &[(String, Vec<u8>)]) -> String {
    out.iter()
        .filter(|(name, _)| name.starts_with("pcap-streams"))
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        .collect()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        length @ 0..128 => out.push(length as u8),
        length => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    out.extend(body);
    out
}

// ---------------------------------------------------------------------------------------------
// Containers and link layers

#[test]
fn every_container_and_link_layer_gives_the_same_stream() {
    let request = b"GET /marker HTTP/1.1\r\nHost: x\r\n\r\n";
    let ip = ipv4(CLIENT, SERVER, 6, &tcp_segment(40000, 80, 1, 0x18, request));
    let mut vlan = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x81, 0x00, 0x00, 0x64, 8, 0];
    vlan.extend(&ip);
    let mut sll = vec![0, 0, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 8, 0];
    sll.extend(&ip);
    let mut sll2 = vec![8, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0];
    sll2.extend(&ip);
    let mut null = vec![2, 0, 0, 0];
    null.extend(&ip);
    let mut ipv6 = vec![0x60, 0, 0, 0];
    let mut tcp6 = vec![6, 0, 0, 0, 0, 0, 0, 0];
    tcp6.extend(tcp_segment(40000, 80, 1, 0x18, request));
    ipv6.extend((tcp6.len() as u16).to_be_bytes());
    ipv6.extend([0, 64]);
    ipv6.extend([0x20, 0x01, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ipv6.extend([0x20, 0x01, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    ipv6.extend(&tcp6);
    let mut ipv6_frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
    ipv6_frame.extend(&ipv6);

    let captures = [
        classic(1, &[ethernet(&ip)], false),
        classic(1, &[ethernet(&ip)], true),
        // The high bits of the link type give the length of the frame check sequence.
        classic(1 | 0x2000_0000, &[ethernet(&ip)], false),
        classic(1, &[vlan], false),
        classic(113, &[sll], false),
        classic(276, &[sll2], false),
        classic(101, std::slice::from_ref(&ip), false),
        classic(0, &[null], false),
        classic(1, &[ipv6_frame], false),
        pcapng(1, &[ethernet(&ip)], false),
        pcapng(1, &[ethernet(&ip)], true),
    ];
    for (index, capture) in captures.iter().enumerate() {
        let out = run(capture);
        assert!(streams(&out).contains("GET /marker HTTP/1.1"), "capture {index}: {out:?}");
    }
}

#[test]
fn ethernet_padding_and_ip_fragments_are_not_data() {
    let mut padded =
        ethernet(&ipv4(CLIENT, SERVER, 6, &tcp_segment(1, 2, 1, 0x18, b"short payload")));
    padded.extend([0xaa; 6]);
    let mut fragment = ipv4(CLIENT, SERVER, 6, &tcp_segment(3, 4, 1, 0x18, b"fragment payload"));
    fragment[6] = 0x20;
    let out = run(&classic(1, &[padded, ethernet(&fragment)], false));
    let streams = streams(&out);
    assert!(streams.contains("short payload\n"));
    assert!(out.iter().all(|(_, bytes)| !bytes.contains(&0xaa)));
    assert!(!streams.contains("fragment payload"));
}

#[test]
fn something_that_is_not_a_capture_is_an_error_and_damage_does_not_panic() {
    let none = || extract_pcap(b"", ResourceLimits::default(), &ScanControl::default());
    assert!(none().is_err());
    assert!(
        extract_pcap(b"GET / HTTP/1.1", ResourceLimits::default(), &ScanControl::default())
            .is_err()
    );

    let frames = [syn(1, 2, 7), segment(1, 2, 8, b"password = Truncated-Value-1\r\n")];
    for capture in [classic(1, &frames, false), pcapng(1, &frames, false), pcapng(1, &frames, true)]
    {
        for cut in 0..capture.len() {
            let _ =
                extract_pcap(&capture[..cut], ResourceLimits::default(), &ScanControl::default());
        }
        // A capture cut inside its last frame keeps the frames before it.
        let cut = &capture[..capture.len() - 3];
        let kept = extract_pcap(cut, ResourceLimits::default(), &ScanControl::default()).unwrap();
        assert!(kept.is_empty() || streams(&kept).contains("# tcp"));
    }
    // A frame length that points past the end of the file.
    let mut huge = classic(1, &frames, false);
    huge[24 + 8..24 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(extract_pcap(&huge, ResourceLimits::default(), &ScanControl::default()).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Reassembly

#[test]
fn a_header_cut_in_three_segments_out_of_order_with_a_retransmission_is_whole() {
    let request = b"GET /x HTTP/1.1\r\nAuthorization: Basic ZmFrZXVzZXI6RmFrZVNwbGl0QmFzaWNQdy0yMDI2IQ==\r\n\r\n";
    let (first, rest) = request.split_at(30);
    let (second, third) = rest.split_at(20);
    let frames = [
        syn(40001, 80, 999),
        segment(40001, 80, 1000 + 30 + 20, third),
        segment(40002, 8081, 1, b"GET /health HTTP/1.1\r\n\r\n"),
        segment(40001, 80, 1000, first),
        segment(40001, 80, 1000, first),
        segment(40001, 80, 1000 + 30, second),
        segment(40001, 80, 1000 + 30 + 20, third),
    ];
    let out = run(&classic(1, &frames, false));
    let streams = streams(&out);
    assert!(streams.contains(std::str::from_utf8(request).unwrap().trim_end()));
    assert_eq!(streams.matches("Authorization").count(), 1);
    assert!(streams.contains("GET /health HTTP/1.1"));
}

#[test]
fn a_stream_without_its_handshake_and_a_hole_are_read() {
    let frames = [
        segment(5000, 21, 90_000, b"USER fakeftp\r\n"),
        // The segment between them was not captured.
        segment(5000, 21, 90_000 + 14 + 40, b"PASS FakeFtpPassw0rd-7\r\n"),
    ];
    let out = run(&classic(1, &frames, false));
    assert!(streams(&out).contains("USER fakeftp\r\n\nPASS FakeFtpPassw0rd-7"));
    assert!(text(&out, CREDENTIALS_NAME).contains("ftp.password = \"FakeFtpPassw0rd-7\""));
}

#[test]
fn sequence_numbers_that_wrap_stay_in_order() {
    let frames = [
        syn(1, 2, u32::MAX - 2),
        segment(1, 2, 0, b"after the wrap\n"),
        segment(1, 2, u32::MAX - 1, b"ab"),
    ];
    assert!(streams(&run(&classic(1, &frames, false))).contains("abafter the wrap"));
}

#[test]
fn tls_flows_are_skipped_and_identical_streams_are_written_once() {
    let tls = [0x16, 3, 1, 0, 5, 1, 2, 3, 4, 5];
    let poll = b"GET /health HTTP/1.1\r\n\r\n";
    let frames = [segment(1, 443, 1, &tls), segment(2, 80, 1, poll), segment(3, 80, 1, poll)];
    let out = run(&classic(1, &frames, false));
    let streams = streams(&out);
    assert!(!streams.contains(":443"));
    assert_eq!(streams.matches("GET /health").count(), 1);
}

// ---------------------------------------------------------------------------------------------
// HTTP

#[test]
fn a_gzip_body_a_chunked_gzip_body_and_a_deflate_body_are_decoded() {
    let json = br#"{"client_secret":"fake_gzip_client_secret_Zx81kQ7mP2vL9aTn4cRw"}"#;
    let body = gzip(json);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend(&body);

    let mut chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
    for chunk in body.chunks(7) {
        chunked.extend(format!("{:x}\r\n", chunk.len()).bytes());
        chunked.extend(chunk);
        chunked.extend(b"\r\n");
    }
    chunked.extend(b"0\r\n\r\n");

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(b"deflated password = Fake-Deflate-Pw-1").unwrap();
    let zlib = zlib.finish().unwrap();
    let mut deflated = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
        zlib.len()
    )
    .into_bytes();
    deflated.extend(&zlib);

    for (index, stream) in [response, chunked, deflated].iter().enumerate() {
        let out = run(&classic(1, &[segment(80, 5000, 1, stream)], false));
        let streams = streams(&out);
        let expected = if index == 2 {
            "Fake-Deflate-Pw-1"
        } else {
            "fake_gzip_client_secret_Zx81kQ7mP2vL9aTn4cRw"
        };
        assert!(streams.contains(expected), "stream {index}: {streams:?}");
    }
}

#[test]
fn pipelined_messages_and_a_message_without_its_end_are_kept() {
    let mut stream = b"POST /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello".to_vec();
    stream.extend(b"GET /second HTTP/1.1\r\nX-Token: abc\r\n\r\n");
    stream.extend(b"GET /cut HTTP/1.1\r\nX-Partial: yes");
    let out = run(&classic(1, &[segment(1, 80, 1, &stream)], false));
    let streams = streams(&out);
    for expected in ["hello", "GET /second", "X-Token: abc", "X-Partial: yes"] {
        assert!(streams.contains(expected), "missing {expected}");
    }
}

#[test]
fn a_gzip_bomb_is_cut_at_the_body_limit() {
    let body = gzip(&vec![b'a'; 4 * 1024 * 1024]);
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend(&body);
    let capture = classic(1, &[segment(80, 5000, 1, &response)], false);

    let limits = Limits { body: 1000, ..LIMITS };
    let out =
        extract_with_limits(&capture, ResourceLimits::default(), &ScanControl::default(), limits)
            .unwrap();
    assert!(streams(&out).len() < 2000);
    let all = extract_with_limits(
        &capture,
        ResourceLimits { unlimited: true },
        &ScanControl::default(),
        limits,
    )
    .unwrap();
    assert!(streams(&all).len() > 4 * 1024 * 1024);
}

#[test]
fn the_decode_budget_is_shared_by_the_messages_of_a_stream() {
    let body = gzip(&vec![b'a'; 4 * 1024 * 1024]);
    let mut stream = Vec::new();
    for _ in 0..20 {
        stream.extend(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes(),
        );
        stream.extend(&body);
    }
    let frames: Vec<Vec<u8>> = stream
        .chunks(1400)
        .enumerate()
        .map(|(index, chunk)| segment(80, 5000, 1 + (index * 1400) as u32, chunk))
        .collect();
    let capture = classic(1, &frames, false);
    let limits = Limits { body: 5000, stream: 10 * 1024 * 1024, ..LIMITS };
    let out =
        extract_with_limits(&capture, ResourceLimits::default(), &ScanControl::default(), limits)
            .unwrap();
    // 20 bombs of 4 MiB each would be 80 MiB: one decoded body fills the budget, the rest stay encoded.
    assert!(streams(&out).len() < stream.len() + 6000);
}

#[test]
fn one_byte_segments_are_charged_for_their_entries() {
    let frames: Vec<Vec<u8>> = (0..2000u32).map(|n| segment(1, 2, 1 + n, b"x")).collect();
    let capture = classic(1, &frames, false);
    let limits = Limits { reassembly: 10_000, ..LIMITS };
    let out =
        extract_with_limits(&capture, ResourceLimits::default(), &ScanControl::default(), limits)
            .unwrap();
    let kept = streams(&out).matches('x').count();
    assert!(kept > 100 && kept <= 10_000 / SEGMENT_OVERHEAD, "kept {kept}");
}

// ---------------------------------------------------------------------------------------------
// Credentials

#[test]
fn snmp_communities_of_v1_and_v2c_are_found_and_v3_is_not() {
    let message = |version: u8, port: (u16, u16), pdu: u8| {
        let pdu = ber(pdu, &[ber(2, &[1]), ber(2, &[0]), ber(2, &[10]), ber(0x30, &[])].concat());
        let body = [ber(2, &[version]), ber(4, b"fakeComm77x"), pdu].concat();
        let datagram = udp_datagram(port.0, port.1, &ber(0x30, &body));
        ethernet(&ipv4(CLIENT, SERVER, 17, &datagram))
    };
    let out = run(&classic(
        1,
        &[
            message(1, (50161, 161), 0xa5),
            message(0, (50162, 161), 0xa0),
            message(3, (50163, 161), 0xa0),
            message(1, (50164, 9999), 0xa0),
        ],
        false,
    ));
    let credentials = text(&out, CREDENTIALS_NAME);
    assert!(credentials.contains(
        "snmp.community = \"fakeComm77x\"  # 10.0.0.5:50161 -> 10.0.0.20:161 SNMPv2c GetBulkRequest\n"
    ));
    assert!(credentials.contains("# 10.0.0.5:50162 -> 10.0.0.20:161 SNMPv1 GetRequest\n"));
    assert_eq!(credentials.lines().count(), 2);
}

#[test]
fn ldap_binds_give_the_password_unless_they_are_anonymous() {
    let bind = |name: &[u8], password: &[u8]| {
        let request = ber(0x60, &[ber(2, &[3]), ber(4, name), ber(0x80, password)].concat());
        ber(0x30, &[ber(2, &[1]), request].concat())
    };
    let search = ber(0x30, &[ber(2, &[2]), ber(0x63, b"search")].concat());
    let stream =
        [bind(b"cn=svc-fake,dc=example,dc=test", b"FakeLdapBindPw-42"), search, bind(b"", b"")]
            .concat();
    let out = run(&classic(1, &[segment(40005, 389, 1, &stream)], false));
    let credentials = text(&out, CREDENTIALS_NAME);
    assert!(credentials.contains(
        "ldap.simple_bind.password = \"FakeLdapBindPw-42\"  # 10.0.0.5:40005 -> 10.0.0.20:389 simple bind, dn=\"cn=svc-fake,dc=example,dc=test\""
    ));
    assert_eq!(credentials.lines().count(), 1);
}

#[test]
fn mqtt_connect_gives_the_user_name_and_password_for_versions_3_and_5() {
    let string =
        |value: &[u8]| [(value.len() as u16).to_be_bytes().to_vec(), value.to_vec()].concat();
    let connect = |level: u8, flags: u8, rest: &[u8]| {
        let mut body = string(b"MQTT");
        body.extend([level, flags, 0, 60]);
        if level == 5 {
            body.push(0);
        }
        body.extend(rest);
        [vec![0x10, body.len() as u8], body].concat()
    };
    let credentials = [string(b"cid"), string(b"fakemqtt"), string(b"FakeMqttPassw0rd-5")].concat();
    let will = [
        string(b"cid"),
        string(b"will/topic"),
        string(b"bye"),
        string(b"fakemqtt"),
        string(b"FakeMqttPassw0rd-5"),
    ]
    .concat();
    for (level, flags, rest) in [(4, 0xc2, &credentials), (5, 0xc2, &credentials), (4, 0xc6, &will)]
    {
        let out = run(&classic(1, &[segment(40008, 1883, 1, &connect(level, flags, rest))], false));
        let found = text(&out, CREDENTIALS_NAME);
        assert!(found.contains("mqtt.username = \"fakemqtt\""), "{level} {flags}: {found}");
        assert!(
            found.contains("mqtt.password = \"FakeMqttPassw0rd-5\""),
            "{level} {flags}: {found}"
        );
    }
}

#[test]
fn clear_text_logins_of_ftp_pop3_imap_and_smtp_are_found() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let plain = STANDARD.encode(b"\0fakeuser\0FakePlain-Pw-1");
    let cases: [(u16, String, &str); 6] = [
        (
            21,
            "USER fakeftp\r\nPASS FakeFtpPassw0rd-7\r\n".into(),
            "ftp.password = \"FakeFtpPassw0rd-7\"  # 10.0.0.5:1 -> 10.0.0.20:21 user=\"fakeftp\"",
        ),
        (
            110,
            "USER fakepop\r\nPASS FakePopPassw0rd-9\r\n".into(),
            "pop3.password = \"FakePopPassw0rd-9\"",
        ),
        (
            143,
            "a001 LOGIN \"fake user\" \"Fake Imap Pw-3\"\r\n".into(),
            "imap.password = \"Fake Imap Pw-3\"  # 10.0.0.5:1 -> 10.0.0.20:143 user=\"fake user\"",
        ),
        (
            25,
            format!("EHLO x\r\nAUTH PLAIN {plain}\r\n"),
            "smtp.password = \"FakePlain-Pw-1\"  # 10.0.0.5:1 -> 10.0.0.20:25 AUTH PLAIN, user=\"fakeuser\"",
        ),
        (587, format!("AUTH PLAIN\r\n{plain}\r\n"), "smtp.password = \"FakePlain-Pw-1\""),
        (
            587,
            format!(
                "AUTH LOGIN\r\n{}\r\n{}\r\n",
                STANDARD.encode("fakeuser"),
                STANDARD.encode("FakeLogin-Pw-2")
            ),
            "smtp.password = \"FakeLogin-Pw-2\"  # 10.0.0.5:1 -> 10.0.0.20:587 AUTH LOGIN, user=\"fakeuser\"",
        ),
    ];
    for (port, stream, expected) in cases {
        let out = run(&classic(1, &[segment(1, port, 1, stream.as_bytes())], false));
        let found = text(&out, CREDENTIALS_NAME);
        assert!(found.contains(expected), "port {port}: {found}");
    }
    // Binary data that happens to contain the words is not a login.
    let out = run(&classic(1, &[segment(1, 9, 1, b"\x00\x01PASS secret-value\r\n")], false));
    assert!(text(&out, CREDENTIALS_NAME).is_empty());
}

#[test]
fn prose_that_uses_the_command_words_is_not_a_login() {
    let prose =
        b"Please PASS the salt\r\ntag LOGIN now and go\r\nA1 LOGIN \"u\" \"p\" and more\r\n\
                  A2 login user secret-1\r\nPASS without a user\r\n";
    let out = run(&classic(1, &[segment(1, 9, 1, prose)], false));
    assert!(text(&out, CREDENTIALS_NAME).is_empty(), "{}", text(&out, CREDENTIALS_NAME));
    // A USER line pairs with one PASS only.
    let out = run(&classic(
        1,
        &[segment(1, 21, 1, b"USER u\r\nPASS first-pw-1\r\nPASS second-pw-2\r\n")],
        false,
    ));
    let found = text(&out, CREDENTIALS_NAME);
    assert!(found.contains("first-pw-1") && !found.contains("second-pw-2"));
}

#[test]
fn a_credential_with_a_quote_or_a_control_character_stays_on_one_line() {
    let out = run(&classic(1, &[segment(1, 21, 1, b"USER u\r\nPASS ab\"cd\tef\r\n")], false));
    assert_eq!(text(&out, CREDENTIALS_NAME).lines().count(), 1);
    assert!(text(&out, CREDENTIALS_NAME).contains("ab\\\"cd ef"));
}

// ---------------------------------------------------------------------------------------------
// Limits and control

fn many_flows(count: u16, payload: &[u8]) -> Vec<u8> {
    let frames: Vec<Vec<u8>> = (0..count)
        .map(|n| segment(1000 + n, 80, 1, &[payload, n.to_string().as_bytes()].concat()))
        .collect();
    classic(1, &frames, false)
}

#[test]
fn the_limits_bound_what_is_kept_and_no_limits_lifts_them() {
    let control = ScanControl::default();
    let capture = many_flows(50, b"GET /distinct HTTP/1.1\r\nX-Number: ");
    let all = ResourceLimits { unlimited: true };
    let limited = ResourceLimits::default();

    let by_flows =
        extract_with_limits(&capture, limited, &control, Limits { flows: 10, ..LIMITS }).unwrap();
    assert_eq!(streams(&by_flows).matches("# tcp").count(), 10);
    let unlimited =
        extract_with_limits(&capture, all, &control, Limits { flows: 10, ..LIMITS }).unwrap();
    assert_eq!(streams(&unlimited).matches("# tcp").count(), 50);

    let by_reassembly =
        extract_with_limits(&capture, limited, &control, Limits { reassembly: 400, ..LIMITS })
            .unwrap();
    assert!(streams(&by_reassembly).matches("# tcp").count() < 50);

    let by_stream = extract_with_limits(
        &classic(1, &[segment(1, 80, 1, b"0123456789"), segment(1, 80, 11, b"abcdefghij")], false),
        limited,
        &control,
        Limits { stream: 10, ..LIMITS },
    )
    .unwrap();
    assert!(
        streams(&by_stream).contains("0123456789") && !streams(&by_stream).contains("abcdefghij")
    );

    let limits = Limits { output: 1500, part: 600, ..LIMITS };
    let by_output = extract_with_limits(&capture, limited, &control, limits).unwrap();
    assert!(by_output.len() >= 2 && by_output[0].0 == "pcap-streams.txt");
    assert_eq!(by_output[1].0, "pcap-streams-2.txt");
    assert!(by_output.iter().map(|(_, part)| part.len()).sum::<usize>() <= 1500);
    let by_output = extract_with_limits(&capture, all, &control, limits).unwrap();
    assert_eq!(streams(&by_output).matches("# tcp").count(), 50);
}

#[test]
fn a_cancelled_scan_stops_extraction() {
    let token = CancellationToken::default();
    token.cancel();
    let control = ScanControl::default().with_cancellation(token);
    let capture = many_flows(3, b"GET / HTTP/1.1\r\n");
    let error = extract_pcap(&capture, ResourceLimits::default(), &control).unwrap_err();
    assert!(error.is::<ScanAborted>());
}

#[test]
fn the_credential_lines_have_a_strict_budget() {
    let frames: Vec<Vec<u8>> = (0..10_000u16)
        .map(|n| segment(1000 + n, 21, 1, format!("USER u\r\nPASS {n:0>2000}\r\n").as_bytes()))
        .collect();
    let capture = classic(1, &frames, false);
    let error =
        extract_pcap(&capture, ResourceLimits::default(), &ScanControl::default()).unwrap_err();
    assert!(error.is::<ExtractionLimitExceeded>());
    assert!(
        extract_pcap(&capture, ResourceLimits { unlimited: true }, &ScanControl::default()).is_ok()
    );
}
