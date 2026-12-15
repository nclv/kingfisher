//! Windows event log (evtx) extraction. The log is read as bytes, never interpreted.
//!
//! Event data is stored as UTF-16LE inside binary XML, where a string starts at any byte offset,
//! so a scan of the raw bytes sees nothing, and decoding the whole file from one offset sees only
//! the strings that happen to be aligned. This module writes every run of UTF-16LE characters,
//! at either alignment, one per line, which the keyword and token rules match as plain text.
use std::{
    fs::File,
    hash::{Hash, Hasher},
};

use anyhow::{Context, Result, bail};
use rustc_hash::{FxHashSet, FxHasher};

pub use crate::archive::EVTX_MAGIC;
use crate::{ScanControl, archive::limits::ResourceLimits};

pub const STRINGS_NAME: &str = "evtx-strings.txt";

/// Shorter strings carry no credential on their own; one that does is part of a longer run.
const MIN_STRING_CHARS: usize = 6;
/// Cooperative-cancellation granularity, in bytes of the log read.
const CONTROL_INTERVAL: usize = 16 * 1024 * 1024;

/// Output budget. The text of a log is mostly distinct (timestamps, identifiers), so it can come
/// close to half the size of the log; it is cut into parts that are scanned one by one, and it
/// stops at the total, with a warning. Past `seen` distinct lines, repeats are no longer dropped.
#[derive(Clone, Copy)]
struct Budget {
    total: usize,
    part: usize,
    seen: usize,
}

const BUDGET: Budget =
    Budget { total: 256 * 1024 * 1024, part: 64 * 1024 * 1024, seen: 8 * 1024 * 1024 };

/// A longer run is split, so that a log of printable text cannot make one huge string.
const MAX_RUN_UNITS: usize = 1024 * 1024;

fn part_name(index: usize) -> String {
    if index == 0 { STRINGS_NAME.to_owned() } else { format!("evtx-strings-{}.txt", index + 1) }
}

pub fn has_evtx_magic(data: &[u8]) -> bool {
    data.starts_with(EVTX_MAGIC)
}

/// Extract from a log on disk. The file is mapped, never read into memory.
pub fn extract_evtx_file(
    file: &File,
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    // SAFETY: the mapping is read-only and dropped before returning; the caller owns the file.
    let mapped = unsafe { memmap2::Mmap::map(file) }.context("Failed to map the event log")?;
    extract_evtx(&mapped, resources, control)
}

/// Extract the UTF-16LE strings of an event log as `evtx-strings.txt` (then `evtx-strings-2.txt`
/// and so on for a long log), left out when there are none. A truncated or damaged log is read
/// as far as it goes.
pub fn extract_evtx(
    data: &[u8],
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_with_budget(data, resources, control, BUDGET)
}

fn extract_with_budget(
    data: &[u8],
    resources: ResourceLimits,
    control: &ScanControl,
    budget: Budget,
) -> Result<Vec<(String, Vec<u8>)>> {
    if !has_evtx_magic(data) {
        bail!("not a Windows event log");
    }
    control.check()?;
    let total_cap = resources.limit(budget.total);
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut total = 0;
    let mut seen = FxHashSet::default();
    let mut text = String::new();
    let mut full = false;

    let mut at = 0;
    let mut next_check = CONTROL_INTERVAL;
    while at + 1 < data.len() {
        if at >= next_check {
            control.check()?;
            next_check = at + CONTROL_INTERVAL;
        }
        if !is_unit(data[at], data[at + 1]) {
            at += 1;
            continue;
        }
        let start = at;
        while at + 1 < data.len()
            && at - start < 2 * MAX_RUN_UNITS
            && is_unit(data[at], data[at + 1])
        {
            at += 2;
        }
        text.clear();
        text.extend(
            data[start..at]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|unit| char::from(unit[0]))
                .filter(|&unit| unit != '\r'),
        );
        let line = text.trim();
        if line.chars().count() < MIN_STRING_CHARS {
            continue;
        }
        let mut hasher = FxHasher::default();
        line.hash(&mut hasher);
        if seen.len() < budget.seen && !seen.insert(hasher.finish()) {
            continue;
        }
        if total_cap.is_some_and(|cap| total + line.len() + 1 > cap) {
            full = true;
            break;
        }
        if parts
            .last()
            .is_none_or(|part| !part.is_empty() && part.len() + line.len() + 1 > budget.part)
        {
            parts.push(Vec::new());
        }
        let part = parts.last_mut().expect("a part was just pushed");
        part.extend_from_slice(line.as_bytes());
        part.push(b'\n');
        total += line.len() + 1;
    }
    if full {
        tracing::warn!(
            "The UTF-16 strings of an event log exceed {} MiB; the rest is not scanned \
             (--no-limits lifts the limit)",
            budget.total / (1024 * 1024)
        );
    }
    control.check()?;
    Ok(parts.into_iter().enumerate().map(|(index, part)| (part_name(index), part)).collect())
}

/// One UTF-16LE code unit of text: printable ASCII or Latin-1, or a tab or line break.
fn is_unit(low: u8, high: u8) -> bool {
    high == 0 && matches!(low, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0xff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_control::{CancellationToken, ScanAborted};

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Strings laid out the way binary XML does, with token bytes between them, so that some
    /// start on an odd offset.
    fn log(strings: &[&str]) -> Vec<u8> {
        let mut data = EVTX_MAGIC.to_vec();
        data.extend_from_slice(&[0x01, 0x0f, 0x00, 0xff, 0x7f]);
        for (index, text) in strings.iter().enumerate() {
            if index % 2 == 1 {
                data.push(0x05);
            }
            data.extend(utf16(text));
            data.extend_from_slice(&[0x02, 0x01, 0x00, 0x0c]);
        }
        data
    }

    fn strings(data: &[u8], resources: ResourceLimits) -> Result<String> {
        let entries = extract_evtx(data, resources, &ScanControl::default())?;
        Ok(entries.into_iter().map(|(_, bytes)| String::from_utf8(bytes).unwrap()).collect())
    }

    #[test]
    fn strings_are_found_at_either_alignment() -> Result<()> {
        let text = strings(
            &log(&[
                "login ok, password = Fake-Evtx-Pa55w0rd-2026!",
                "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.ZmFrZXNpZ25hdHVyZQ",
                "connection string Server=db;User Id=app;Password=Another-Fake-1!;",
            ]),
            ResourceLimits::default(),
        )?;
        for expected in [
            "login ok, password = Fake-Evtx-Pa55w0rd-2026!",
            "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.ZmFrZXNpZ25hdHVyZQ",
            "Password=Another-Fake-1!;",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        Ok(())
    }

    #[test]
    fn the_whole_file_decoded_from_one_offset_misses_what_this_finds() {
        let data = log(&["first string here", "second string here"]);
        let aligned = String::from_utf16_lossy(
            &data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect::<Vec<_>>(),
        );
        assert!(aligned.contains("first string here") != aligned.contains("second string here"));
        let text = strings(&data, ResourceLimits::default()).unwrap();
        assert!(text.contains("first string here") && text.contains("second string here"));
    }

    #[test]
    fn short_runs_binary_noise_and_repeats_are_left_out() -> Result<()> {
        let mut data =
            log(&["abcde", "password=abc", "repeated message text", "repeated message text"]);
        data.extend_from_slice(&[0x41; 64]);
        data.extend_from_slice(&[0x00, 0x00, 0x42, 0x00, 0x00]);
        let text = strings(&data, ResourceLimits::default())?;
        assert!(!text.contains("abcde"));
        assert!(text.contains("password=abc"));
        assert_eq!(text.matches("repeated message text").count(), 1);
        assert!(text.lines().all(|line| line.chars().count() >= MIN_STRING_CHARS));
        Ok(())
    }

    #[test]
    fn latin1_text_and_line_breaks_are_kept() -> Result<()> {
        let text = strings(
            &log(&["mot de passe = pässwörd-42\r\nsecond line of the message\r\n"]),
            ResourceLimits::default(),
        )?;
        assert!(text.contains("pässwörd-42\nsecond line of the message"));
        assert!(!text.contains('\r'));
        Ok(())
    }

    #[test]
    fn a_log_without_strings_gives_nothing_and_a_truncated_one_does_not_panic() -> Result<()> {
        assert!(strings(EVTX_MAGIC, ResourceLimits::default())?.is_empty());
        let data = log(&["password = Truncated-Value-1"]);
        for cut in 0..data.len() {
            let _ = strings(&data[..cut.max(EVTX_MAGIC.len())], ResourceLimits::default())?;
        }
        // Cutting the log anywhere must not panic or lose the intact string before the cut.
        assert!(strings(&data[..data.len() - 3], ResourceLimits::default())?.contains("password"));
        Ok(())
    }

    #[test]
    fn something_that_is_not_an_event_log_is_an_error() {
        assert!(strings(b"ElfChnk\0 password = not a log", ResourceLimits::default()).is_err());
        assert!(strings(b"", ResourceLimits::default()).is_err());
    }

    #[test]
    fn a_long_log_is_cut_into_parts_and_stops_at_the_total_unless_limits_are_lifted() -> Result<()>
    {
        let lines: Vec<String> =
            (0..200).map(|n| format!("distinct log message number {n:04}")).collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let data = log(&refs);
        let budget = Budget { total: 1000, part: 300, seen: usize::MAX };
        let control = ScanControl::default();

        let cut = extract_with_budget(&data, ResourceLimits::default(), &control, budget)?;
        assert!(cut.len() >= 3);
        assert_eq!(cut[0].0, "evtx-strings.txt");
        assert_eq!(cut[1].0, "evtx-strings-2.txt");
        assert!(cut.iter().all(|(_, part)| part.len() <= budget.part));
        assert!(cut.iter().map(|(_, part)| part.len()).sum::<usize>() <= budget.total);
        let text: String = cut.iter().map(|(_, part)| String::from_utf8_lossy(part)).collect();
        assert!(text.starts_with("distinct log message number 0000"));
        assert!(!text.contains("0199"));

        let all = extract_with_budget(&data, ResourceLimits { unlimited: true }, &control, budget)?;
        let text: String = all.iter().map(|(_, part)| String::from_utf8_lossy(part)).collect();
        assert!(text.contains("0199"));
        assert_eq!(text.lines().count(), 200);
        Ok(())
    }

    #[test]
    fn a_very_long_run_is_split_and_the_dedup_set_is_bounded() -> Result<()> {
        let mut data = EVTX_MAGIC.to_vec();
        let text: String = "abcdefg".chars().cycle().take(3_000_000).collect();
        data.extend(utf16(&text));
        let control = ScanControl::default();
        let split = extract_with_budget(&data, ResourceLimits::default(), &control, BUDGET)?;
        let lines: Vec<&[u8]> =
            split[0].1.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|line| line.len() <= MAX_RUN_UNITS));

        let log =
            log(&["first first", "second second", "third third", "third third", "third third"]);
        let budget = Budget { seen: 2, ..BUDGET };
        let kept = extract_with_budget(&log, ResourceLimits::default(), &control, budget)?;
        let text = String::from_utf8_lossy(&kept[0].1);
        assert_eq!(text.matches("first first").count(), 1);
        assert_eq!(text.matches("third third").count(), 3);
        Ok(())
    }

    #[test]
    fn a_cancelled_scan_stops_extraction() {
        let token = CancellationToken::default();
        token.cancel();
        let control = ScanControl::default().with_cancellation(token);
        let error =
            extract_evtx(&log(&["password = Cancelled-1"]), ResourceLimits::default(), &control)
                .unwrap_err();
        assert!(error.is::<ScanAborted>());
    }
}
