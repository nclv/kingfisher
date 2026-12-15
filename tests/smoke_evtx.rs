use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use assert_cmd::prelude::*;
use predicates::prelude::*;
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

// Event data is UTF-16LE inside binary XML, so the text has no `password = value` form in the
// raw bytes; only the strings extracted from the log can match this rule.
const RULE: &str = r#"rules:
  - name: Event log password
    id: test.evtx.password
    pattern: '(?i)password[ \t]*=[ \t]*([^\s"]{8,64})'
    min_entropy: 0.0
    confidence: low
"#;

const SECRET: &str = "Fake-Evtx-Pa55w0rd-2026!";

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A stand-in for an event log: the magic and records whose strings start on both even and
/// odd offsets, as the token bytes of binary XML make them do. It is not a valid evtx file.
fn event_log() -> Vec<u8> {
    let mut data = b"ElfFile\0".to_vec();
    for n in 0..60 {
        data.extend_from_slice(&[0x2a, 0x2a, 0xff, 0x7f]);
        if n % 2 == 0 {
            data.push(0x0f);
        }
        let message = match n {
            20 => format!("login ok, password = {SECRET} for store {n}"),
            40 => "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.ZmFrZXNpZ25hdHVyZQ".to_owned(),
            _ => format!("Dynamics store event {n} processed request in {}ms", n * 7),
        };
        data.extend(utf16(&message));
        data.extend_from_slice(&[0x02, 0x01, 0x05]);
    }
    data
}

fn scan(target: &Path, rule: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    Command::new(assert_cmd::cargo::cargo_bin!("kingfisher"))
        .args(["scan", target.to_str().unwrap(), "--rules-path", rule.to_str().unwrap()])
        .args(["--load-builtins=false", "--confidence=low", "--format", "json"])
        .args(["--no-validate", "--no-update-check"])
        .args(extra)
        .assert()
}

fn rule_file(dir: &Path) -> anyhow::Result<PathBuf> {
    let rule = dir.join("rule.yml");
    fs::write(&rule, RULE)?;
    Ok(rule)
}

#[test]
fn finds_credentials_in_an_event_log() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    // The name says nothing: the header does.
    let log = dir.path().join("application.bin");
    fs::write(&log, event_log())?;

    scan(&log, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("evtx-strings.txt"));

    scan(&log, &rule, &["--no-extract-archives"])
        .success()
        .stdout(predicate::str::contains(SECRET).not());

    scan(&log, &rule, &["--no-binary"]).code(200).stdout(predicate::str::contains(SECRET));
    Ok(())
}

#[test]
fn finds_credentials_in_an_event_log_inside_a_zip() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let archive = dir.path().join("app-logs.zip");
    let mut zip = ZipWriter::new(fs::File::create(&archive)?);
    zip.start_file(
        "POS_App_logs.evtx",
        SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
    )?;
    zip.write_all(&event_log())?;
    zip.finish()?;

    scan(&archive, &rule, &[])
        .code(200)
        .stdout(predicate::str::contains(SECRET))
        .stdout(predicate::str::contains("POS_App_logs.evtx"))
        .stdout(predicate::str::contains("evtx-strings.txt"));
    Ok(())
}

#[test]
fn a_truncated_event_log_does_not_fail_the_scan() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let log = event_log();
    for (name, cut) in [("header.evtx", 8), ("odd.evtx", log.len() / 2 + 1)] {
        let path = dir.path().join(name);
        fs::write(&path, &log[..cut])?;
        scan(&path, &rule, &[]).code(predicate::in_iter([0, 200]));
    }
    Ok(())
}

#[test]
fn a_file_that_only_looks_like_a_log_is_scanned_as_raw_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let rule = rule_file(dir.path())?;
    let fake = dir.path().join("notes.txt");
    fs::write(&fake, "ElfFile is the header of an event log\npassword = Plain-Text-Pw-1\n")?;

    scan(&fake, &rule, &[]).code(200).stdout(predicate::str::contains("Plain-Text-Pw-1"));
    Ok(())
}
