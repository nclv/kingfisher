//! Packet capture (pcap, pcapng) extraction. The capture is parsed, never replayed.
//!
//! A credential in a capture is rarely readable in the raw bytes: a TCP stream is cut into
//! segments by the TCP and IP headers and mixed with other flows, a body may be gzip, and
//! SNMP, LDAP and MQTT fields are binary with no keyword next to them. This module
//! reassembles every TCP flow and writes it as text (`pcap-streams.txt`, HTTP bodies decoded),
//! and writes the credentials of the protocols above in the shape the keyword rules match
//! (`pcap-credentials.txt`):
//!
//! ```text
//! snmp.community = "value"  # 10.0.0.5:50161 -> 10.0.0.20:161 SNMPv2c GetBulkRequest
//! ```
//!
//! TLS flows are skipped (nothing in them can be read), fragments and tunnels are not
//! reassembled, and 802.11 captures are not read.
mod capture;
mod protocols;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    hash::{Hash, Hasher},
    net::IpAddr,
};

use anyhow::{Context, Result};
use rustc_hash::{FxHashSet, FxHasher};

use self::{
    capture::{Packet, TCP_SYN, Transport, decode, for_each_frame},
    protocols::Credential,
};
use super::ExtractionLimitExceeded;
pub use crate::archive::has_pcap_magic;
use crate::{ScanControl, archive::limits::ResourceLimits};

pub const STREAMS_NAME: &str = "pcap-streams.txt";
pub const CREDENTIALS_NAME: &str = "pcap-credentials.txt";

/// What a hostile or very large capture can make the extractor keep or write.
#[derive(Clone, Copy)]
struct Limits {
    /// Bytes kept of one direction of one flow.
    stream: usize,
    /// Bytes kept of all flows together, before they are written.
    reassembly: usize,
    flows: usize,
    /// Text written for the streams, in parts of at most `part` bytes.
    output: usize,
    part: usize,
    /// Decoded HTTP bodies of one stream are cut at this size together.
    body: usize,
}

const LIMITS: Limits = Limits {
    stream: 1024 * 1024,
    reassembly: 128 * 1024 * 1024,
    flows: 100_000,
    output: 128 * 1024 * 1024,
    part: 64 * 1024 * 1024,
    body: 16 * 1024 * 1024,
};

/// The cost of a segment beyond its bytes: its map entry and its buffer.
const SEGMENT_OVERHEAD: usize = 64;
/// The credential lines are strict: exceeding this is an error, never a partial list.
const MAX_CREDENTIAL_BYTES: usize = 16 * 1024 * 1024;
/// Cooperative-cancellation granularity, in packets.
const CONTROL_INTERVAL: u32 = 4096;

/// Extract from a capture on disk. The file is mapped, never read into memory.
pub fn extract_pcap_file(
    file: &File,
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    // SAFETY: the mapping is read-only and dropped before returning; the caller owns the file.
    let mapped = unsafe { memmap2::Mmap::map(file) }.context("Failed to map the capture")?;
    extract_pcap(&mapped, resources, control)
}

/// Extract the reassembled streams (`pcap-streams.txt`, then `pcap-streams-2.txt` and so on for a
/// long capture) and the credential lines (`pcap-credentials.txt`); either is left out when
/// empty. A truncated or damaged capture is read as far as it goes.
pub fn extract_pcap(
    data: &[u8],
    resources: ResourceLimits,
    control: &ScanControl,
) -> Result<Vec<(String, Vec<u8>)>> {
    extract_with_limits(data, resources, control, LIMITS)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
}

/// One direction of one TCP connection.
struct Stream {
    key: FlowKey,
    /// Sequence number of the first byte; offsets are relative to it.
    base: Option<u32>,
    segments: BTreeMap<i64, Vec<u8>>,
    stored: usize,
    /// A TLS flow: nothing in it is readable, so nothing of it is kept.
    skipped: bool,
    /// More data came than `Limits::stream` keeps.
    cut: bool,
}

impl Stream {
    /// The bytes in order; a retransmission is dropped and a hole is marked by a line break.
    fn assemble(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.stored.min(LIMITS.stream));
        let mut next: Option<i64> = None;
        for (&offset, data) in &self.segments {
            let end = offset.saturating_add(data.len() as i64);
            match next {
                None => out.extend_from_slice(data),
                Some(next) if end <= next => continue,
                Some(next) if offset <= next => {
                    out.extend_from_slice(&data[(next - offset) as usize..])
                }
                Some(_) => {
                    out.push(b'\n');
                    out.extend_from_slice(data);
                }
            }
            next = Some(end);
        }
        out
    }
}

fn looks_like_tls(payload: &[u8]) -> bool {
    matches!(payload, [0x14..=0x17, 3, 0..=4, ..])
}

#[derive(Clone, Copy)]
struct Caps {
    stream: Option<usize>,
    reassembly: Option<usize>,
    flows: Option<usize>,
}

#[derive(Default)]
struct State {
    // Keys come from the capture: a randomly keyed hasher keeps crafted flows from colliding.
    flows: HashMap<FlowKey, usize>,
    streams: Vec<Stream>,
    stored: usize,
    credentials: BTreeSet<String>,
    credential_bytes: usize,
    flows_full: bool,
    reassembly_full: bool,
    cut: usize,
}

impl State {
    fn packet(&mut self, packet: Packet<'_>, caps: Caps, resources: ResourceLimits) -> Result<()> {
        let Packet { src, dst, transport } = packet;
        match transport {
            Transport::Udp { sport, dport, payload } => {
                if let Some(found) = protocols::snmp(sport, dport, payload) {
                    self.credential(found, (src, sport), (dst, dport), resources)?;
                }
            }
            Transport::Tcp { sport, dport, seq, flags, payload } => {
                let syn = flags & TCP_SYN != 0;
                if payload.is_empty() && !syn {
                    return Ok(());
                }
                let key = FlowKey { src, sport, dst, dport };
                let index = match self.flows.get(&key) {
                    Some(&index) => index,
                    None => {
                        if caps.flows.is_some_and(|cap| self.streams.len() >= cap) {
                            self.flows_full = true;
                            return Ok(());
                        }
                        self.streams.push(Stream {
                            key,
                            base: None,
                            segments: BTreeMap::new(),
                            stored: 0,
                            skipped: false,
                            cut: false,
                        });
                        self.flows.insert(key, self.streams.len() - 1);
                        self.streams.len() - 1
                    }
                };
                let stream = &mut self.streams[index];
                if syn {
                    // The SYN takes one sequence number.
                    stream.base.get_or_insert(seq.wrapping_add(1));
                    return Ok(());
                }
                if stream.skipped {
                    return Ok(());
                }
                if stream.segments.is_empty() && looks_like_tls(payload) {
                    stream.skipped = true;
                    return Ok(());
                }
                if caps.stream.is_some_and(|cap| stream.stored >= cap) {
                    if !stream.cut {
                        self.cut += 1;
                        stream.cut = true;
                    }
                    return Ok(());
                }
                if caps.reassembly.is_some_and(|cap| self.stored + payload.len() > cap) {
                    self.reassembly_full = true;
                    return Ok(());
                }
                let base = *stream.base.get_or_insert(seq);
                let offset = i64::from(seq.wrapping_sub(base) as i32);
                if stream.segments.get(&offset).is_some_and(|old| old.len() >= payload.len()) {
                    return Ok(());
                }
                let replaced = stream.segments.insert(offset, payload.to_vec());
                // A segment costs its bytes and the entry that holds them, so that a capture
                // of one-byte segments cannot take more memory than its limit says.
                let charge = payload.len() + replaced.as_ref().map_or(SEGMENT_OVERHEAD, |_| 0)
                    - replaced.map_or(0, |old| old.len());
                stream.stored += charge;
                self.stored += charge;
            }
        }
        Ok(())
    }

    fn credential(
        &mut self,
        found: Credential,
        from: (IpAddr, u16),
        to: (IpAddr, u16),
        resources: ResourceLimits,
    ) -> Result<()> {
        let line = format!(
            "{} = \"{}\"  # {}:{} -> {}:{} {}",
            found.field, found.value, from.0, from.1, to.0, to.1, found.detail
        );
        let line = format!("{}\n", line.trim_end());
        let size = line.len();
        if self.credentials.insert(line) {
            self.credential_bytes += size;
            if resources.exceeds(self.credential_bytes, MAX_CREDENTIAL_BYTES) {
                return Err(ExtractionLimitExceeded::Bytes.into());
            }
        }
        Ok(())
    }
}

/// The text written for the streams, cut into parts that are scanned one by one.
struct Parts {
    parts: Vec<Vec<u8>>,
    total: usize,
    cap: Option<usize>,
    part: usize,
    full: bool,
}

impl Parts {
    fn push(&mut self, chunk: &[u8]) {
        if self.full {
            return;
        }
        if self.cap.is_some_and(|cap| self.total + chunk.len() > cap) {
            self.full = true;
            return;
        }
        if self
            .parts
            .last()
            .is_none_or(|part| !part.is_empty() && part.len() + chunk.len() > self.part)
        {
            self.parts.push(Vec::new());
        }
        if let Some(part) = self.parts.last_mut() {
            part.extend_from_slice(chunk);
        }
        self.total += chunk.len();
    }
}

fn part_name(index: usize) -> String {
    if index == 0 { STREAMS_NAME.to_owned() } else { format!("pcap-streams-{}.txt", index + 1) }
}

fn extract_with_limits(
    data: &[u8],
    resources: ResourceLimits,
    control: &ScanControl,
    limits: Limits,
) -> Result<Vec<(String, Vec<u8>)>> {
    control.check()?;
    let caps = Caps {
        stream: resources.limit(limits.stream),
        reassembly: resources.limit(limits.reassembly),
        flows: resources.limit(limits.flows),
    };
    let mut state = State::default();
    let mut packets = 0u32;
    for_each_frame(data, &mut |link, frame| {
        packets = packets.wrapping_add(1);
        if packets.is_multiple_of(CONTROL_INTERVAL) {
            control.check()?;
        }
        if let Some(packet) = decode(link, frame) {
            state.packet(packet, caps, resources)?;
        }
        Ok(())
    })?;

    let mut parts = Parts {
        parts: Vec::new(),
        total: 0,
        cap: resources.limit(limits.output),
        part: limits.part,
        full: false,
    };
    let mut seen = FxHashSet::default();
    for stream in std::mem::take(&mut state.streams) {
        control.check()?;
        let bytes = stream.assemble();
        let mut hasher = FxHasher::default();
        bytes.hash(&mut hasher);
        // The same request repeated (a poll, a health check) is written once.
        if bytes.is_empty() || !seen.insert(hasher.finish()) {
            continue;
        }
        let FlowKey { src, sport, dst, dport } = stream.key;
        for found in protocols::stream_credentials(sport, dport, &bytes) {
            state.credential(found, (src, sport), (dst, dport), resources)?;
        }
        let decoded = protocols::http(&bytes, resources.limit(limits.body));
        let mut chunk = format!("# tcp {src}:{sport} -> {dst}:{dport}\n").into_bytes();
        chunk.extend_from_slice(decoded.as_deref().unwrap_or(&bytes));
        chunk.push(b'\n');
        parts.push(&chunk);
    }
    control.check()?;

    if state.flows_full {
        tracing::warn!(
            "A packet capture holds more than {} TCP flows; the others are not read \
             (--no-limits lifts the limit)",
            limits.flows
        );
    }
    if state.reassembly_full {
        tracing::warn!(
            "A packet capture holds more than {} MiB of TCP data to reassemble; the rest is not \
             read (--no-limits lifts the limit)",
            limits.reassembly / (1024 * 1024)
        );
    }
    if parts.full {
        tracing::warn!(
            "The reassembled streams of a packet capture exceed {} MiB; the rest is not scanned \
             (--no-limits lifts the limit)",
            limits.output / (1024 * 1024)
        );
    }
    if state.cut > 0 {
        tracing::debug!(
            "{} TCP streams of a packet capture are longer than {} KiB and were cut",
            state.cut,
            limits.stream / 1024
        );
    }

    let mut out = Vec::new();
    if !state.credentials.is_empty() {
        out.push((
            CREDENTIALS_NAME.to_owned(),
            state.credentials.into_iter().collect::<String>().into_bytes(),
        ));
    }
    out.extend(parts.parts.into_iter().enumerate().map(|(index, part)| (part_name(index), part)));
    Ok(out)
}

#[cfg(test)]
mod tests;
