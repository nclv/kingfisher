use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use assert_cmd::prelude::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use predicates::prelude::*;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

// The credentials of the fixture are split over TCP segments, gzip-compressed or binary protocol
// fields, so only the text written from the reassembled capture can match these rules.
const RULES: &str = r#"rules:
  - name: Capture credential
    id: test.pcap.credential
    pattern: '(?i)(?:password|community)[ \t]*=[ \t]*"([^"\r\n]{8,64})"'
    min_entropy: 0.0
    confidence: low
  - name: Capture basic authorization
    id: test.pcap.basic
    pattern: '(?i)authorization:[ \t]*basic[ \t]+([A-Za-z0-9+/=]{16,})'
    min_entropy: 0.0
    confidence: low
  - name: Capture client secret
    id: test.pcap.client_secret
    pattern: '(?i)client_secret"[ \t]*:[ \t]*"([^"\r\n]{8,64})"'
    min_entropy: 0.0
    confidence: low
"#;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join("pcap").join("credentials.pcap")
}

fn basic(user: &str, password: &str) -> String {
    STANDARD.encode(format!("{user}:{password}"))
}

fn scan(target: &Path, rules: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args(["scan", target.to_str().unwrap(), "--rules-path", rules.to_str().unwrap()])
        .args(["--load-builtins=false", "--confidence=low", "--format", "json"])
        .args(["--no-validate", "--no-update-check"])
        .args(extra)
        .assert()
}

fn rules_file(dir: &Path) -> anyhow::Result<PathBuf> {
    let rules = dir.join("rules.yml");
    fs::write(&rules, RULES)?;
    Ok(rules)
}

/// The credentials of the fixture, and whether the rules above match them in a raw scan of the
/// file (a login line has no `password = "..."` form there, a compressed body no text at all).
const EXPECTED: [(&str, bool); 8] = [
    // Split over two segments, with a segment of another flow in between.
    ("FakeSplitBasicPw-2026!", false),
    ("FakeProxyPassw0rd-88", true),
    ("fake_gzip_client_secret_Zx81kQ7mP2vL9aTn4cRw", false),
    ("fakeComm77x", false),
    ("FakeLdapBindPw-42", false),
    ("FakeFtpPassw0rd-7", false),
    ("FakePopPassw0rd-9", false),
    ("FakeMqttPassw0rd-5", false),
];

/// The value as a finding shows it: HTTP Basic credentials are reported in base64.
fn shown(value: &str) -> String {
    match value {
        "FakeSplitBasicPw-2026!" => basic("fakeuser", value),
        "FakeProxyPassw0rd-88" => basic("fakeproxy", value),
        _ => value.to_owned(),
    }
}

#[test]
fn finds_credentials_that_travel_in_a_capture() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rules = rules_file(dir.path())?;
    // The name says nothing: the header does.
    let capture = dir.path().join("trace.bin");
    fs::copy(fixture(), &capture)?;

    let mut assert = scan(&capture, &rules, &[]).code(200);
    for (value, _) in EXPECTED {
        assert = assert.stdout(predicate::str::contains(shown(value)));
    }
    assert
        .stdout(predicate::str::contains("pcap-credentials.txt"))
        .stdout(predicate::str::contains("pcap-streams.txt"));

    // Without extraction only the raw bytes are scanned: just the contiguous header is there.
    let mut raw = scan(&capture, &rules, &["--no-extract-archives"]).code(200);
    for (value, visible) in EXPECTED {
        let found = predicate::str::contains(shown(value));
        raw = raw.stdout(if visible { found.boxed() } else { found.not().boxed() });
    }
    Ok(())
}

#[test]
fn capture_text_is_scanned_even_with_no_binary() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rules = rules_file(dir.path())?;
    let capture = dir.path().join("trace.pcap");
    fs::copy(fixture(), &capture)?;

    scan(&capture, &rules, &["--no-binary"])
        .code(200)
        .stdout(predicate::str::contains("fakeComm77x"))
        .stdout(predicate::str::contains(shown("FakeSplitBasicPw-2026!")));
    Ok(())
}

#[test]
fn finds_credentials_in_a_capture_inside_a_zip() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rules = rules_file(dir.path())?;
    let archive = dir.path().join("support-ticket.zip");
    let mut zip = ZipWriter::new(fs::File::create(&archive)?);
    zip.start_file(
        "proxy terminal.pcap",
        SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
    )?;
    zip.write_all(&fs::read(fixture())?)?;
    zip.finish()?;

    scan(&archive, &rules, &[])
        .code(200)
        .stdout(predicate::str::contains("fakeComm77x"))
        .stdout(predicate::str::contains("fake_gzip_client_secret_Zx81kQ7mP2vL9aTn4cRw"))
        .stdout(predicate::str::contains("proxy terminal.pcap"));
    Ok(())
}

#[test]
fn a_truncated_capture_does_not_fail_the_scan() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rules = rules_file(dir.path())?;
    let bytes = fs::read(fixture())?;
    for (name, cut) in
        [("header.pcap", 24), ("half.pcap", bytes.len() / 2), ("odd.pcap", bytes.len() - 7)]
    {
        let path = dir.path().join(name);
        fs::write(&path, &bytes[..cut])?;
        scan(&path, &rules, &[]).code(predicate::in_iter([0, 200]));
    }
    Ok(())
}

#[test]
fn a_file_that_only_looks_like_a_capture_is_scanned_as_raw_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rules = rules_file(dir.path())?;
    let fake = dir.path().join("notes.txt");
    let mut bytes = vec![0x0a, 0x0d, 0x0d, 0x0a];
    bytes.extend(b"not a capture\npassword = \"Plain-Text-Pw-1\"\n");
    fs::write(&fake, bytes)?;

    scan(&fake, &rules, &[]).code(200).stdout(predicate::str::contains("Plain-Text-Pw-1"));
    Ok(())
}
