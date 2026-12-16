//! Capture containers (classic pcap, pcapng) and the link, IP and transport headers inside them.
//! Every read is bounds-checked: a damaged or truncated capture ends the walk, it never panics.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};

use crate::archive::has_pcap_magic;

pub(super) const TCP_SYN: u8 = 0x02;

pub(super) enum Transport<'a> {
    Tcp { sport: u16, dport: u16, seq: u32, flags: u8, payload: &'a [u8] },
    Udp { sport: u16, dport: u16, payload: &'a [u8] },
}

pub(super) struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub transport: Transport<'a>,
}

const LINK_NULL: u32 = 0;
const LINK_ETHERNET: u32 = 1;
const LINK_RAW: u32 = 101;
const LINK_SLL: u32 = 113;
const LINK_SLL2: u32 = 276;

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize, big: bool) -> Option<u32> {
    let bytes: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
}

fn u16_at(data: &[u8], at: usize, big: bool) -> Option<u16> {
    let bytes: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(if big { u16::from_be_bytes(bytes) } else { u16::from_le_bytes(bytes) })
}

/// Call `frame(link_type, bytes)` for every captured frame. A record that is cut off or does not
/// parse ends the walk without an error: what was read before it is still returned.
pub(super) fn for_each_frame(
    data: &[u8],
    frame: &mut dyn FnMut(u32, &[u8]) -> Result<()>,
) -> Result<()> {
    if !has_pcap_magic(data) {
        bail!("not a packet capture");
    }
    if data.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        pcapng(data, frame)
    } else {
        classic(data, frame)
    }
}

fn classic(data: &[u8], frame: &mut dyn FnMut(u32, &[u8]) -> Result<()>) -> Result<()> {
    // The magic is written in the byte order of the machine that wrote the file.
    let big =
        data.starts_with(&[0xa1, 0xb2, 0xc3, 0xd4]) || data.starts_with(&[0xa1, 0xb2, 0x3c, 0x4d]);
    let Some(network) = u32_at(data, 20, big) else { bail!("truncated capture header") };
    // The high bits of the link type carry the frame check sequence length.
    let link = network & 0x0fff_ffff;
    let mut at = 24;
    while let (Some(included), Some(start)) = (u32_at(data, at + 8, big), at.checked_add(16)) {
        let Some(end) = start.checked_add(included as usize) else { break };
        let Some(bytes) = data.get(start..end) else { break };
        frame(link, bytes)?;
        at = end;
    }
    Ok(())
}

fn pcapng(data: &[u8], frame: &mut dyn FnMut(u32, &[u8]) -> Result<()>) -> Result<()> {
    let mut at = 0;
    let mut big = false;
    let mut links: Vec<u32> = Vec::new();
    while let Some(raw_type) = data.get(at..at + 4) {
        if raw_type == [0x0a, 0x0d, 0x0d, 0x0a] {
            // Section header: the byte-order magic tells how the section is written.
            big = match data.get(at + 8..at + 12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => false,
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => true,
                _ => break,
            };
            links.clear();
        }
        let (Some(kind), Some(total)) = (u32_at(data, at, big), u32_at(data, at + 4, big)) else {
            break;
        };
        let total = total as usize;
        if total < 12 || !total.is_multiple_of(4) {
            break;
        }
        let Some(block) = at.checked_add(total).and_then(|end| data.get(at + 8..end - 4)) else {
            break;
        };
        match kind {
            // Interface description.
            1 => {
                let Some(link) = u16_at(block, 0, big) else { break };
                links.push(u32::from(link));
            }
            // Enhanced packet.
            6 => {
                let (Some(interface), Some(captured)) =
                    (u32_at(block, 0, big), u32_at(block, 12, big))
                else {
                    break;
                };
                let Some(bytes) =
                    (captured as usize).checked_add(20).and_then(|end| block.get(20..end))
                else {
                    break;
                };
                if let Some(&link) = links.get(interface as usize) {
                    frame(link, bytes)?;
                }
            }
            // Simple packet: interface 0, the original length bounds the data.
            3 => {
                let (Some(original), Some(&link)) = (u32_at(block, 0, big), links.first()) else {
                    break;
                };
                let rest = block.get(4..).unwrap_or_default();
                frame(link, &rest[..rest.len().min(original as usize)])?;
            }
            // Obsolete packet block.
            2 => {
                let (Some(interface), Some(captured)) =
                    (u16_at(block, 0, big), u32_at(block, 12, big))
                else {
                    break;
                };
                let Some(bytes) =
                    (captured as usize).checked_add(20).and_then(|end| block.get(20..end))
                else {
                    break;
                };
                if let Some(&link) = links.get(usize::from(interface)) {
                    frame(link, bytes)?;
                }
            }
            _ => {}
        }
        at += total;
    }
    Ok(())
}

/// The TCP or UDP segment of a frame, or `None` for anything else (other link types, ARP,
/// fragments, other protocols).
pub(super) fn decode(link: u32, frame: &[u8]) -> Option<Packet<'_>> {
    let ip = match link {
        LINK_ETHERNET => {
            let mut kind = be16(frame, 12)?;
            let mut at = 14;
            // 802.1Q and 802.1ad tags.
            while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
                kind = be16(frame, at + 2)?;
                at += 4;
            }
            if !matches!(kind, 0x0800 | 0x86dd) {
                return None;
            }
            frame.get(at..)?
        }
        LINK_SLL => {
            if !matches!(be16(frame, 14)?, 0x0800 | 0x86dd) {
                return None;
            }
            frame.get(16..)?
        }
        LINK_SLL2 => {
            if !matches!(be16(frame, 0)?, 0x0800 | 0x86dd) {
                return None;
            }
            frame.get(20..)?
        }
        // Raw IP (101, and the older numbers 12 and 14), or a BSD loopback header.
        LINK_RAW | 12 | 14 => frame,
        LINK_NULL => frame.get(4..)?,
        _ => return None,
    };
    ip_packet(ip)
}

fn ip_packet(ip: &[u8]) -> Option<Packet<'_>> {
    let (src, dst, protocol, segment) = match ip.first()? >> 4 {
        4 => {
            let header = usize::from(ip[0] & 0x0f) * 4;
            if header < 20 || ip.len() < header {
                return None;
            }
            // A fragment is not the start of a whole segment.
            if be16(ip, 6)? & 0x3fff != 0 {
                return None;
            }
            let total = usize::from(be16(ip, 2)?);
            // The total length drops the padding of short Ethernet frames.
            let end = if total >= header { total.min(ip.len()) } else { ip.len() };
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(12..16)?).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(ip.get(16..20)?).ok()?);
            (IpAddr::V4(src), IpAddr::V4(dst), ip[9], ip.get(header..end)?)
        }
        6 => {
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(ip.get(8..24)?).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(ip.get(24..40)?).ok()?);
            let length = usize::from(be16(ip, 4)?);
            let mut segment = ip.get(40..)?;
            segment = &segment[..length.min(segment.len())];
            let mut next = ip[6];
            // Hop-by-hop, routing and destination options, then a fragment header.
            while matches!(next, 0 | 43 | 44 | 60) {
                let following = *segment.first()?;
                if next == 44 {
                    if be16(segment, 2)? & 0xfff9 != 0 {
                        return None;
                    }
                    segment = segment.get(8..)?;
                } else {
                    let size = (usize::from(*segment.get(1)?) + 1) * 8;
                    segment = segment.get(size..)?;
                }
                next = following;
            }
            (IpAddr::V6(src), IpAddr::V6(dst), next, segment)
        }
        _ => return None,
    };
    let transport = match protocol {
        6 => {
            let sport = be16(segment, 0)?;
            let dport = be16(segment, 2)?;
            let seq = u32_at(segment, 4, true)?;
            let offset = usize::from(*segment.get(12)? >> 4) * 4;
            if offset < 20 {
                return None;
            }
            Transport::Tcp {
                sport,
                dport,
                seq,
                flags: *segment.get(13)?,
                payload: segment.get(offset..)?,
            }
        }
        17 => {
            let length = usize::from(be16(segment, 4)?);
            let end = if length >= 8 { length.min(segment.len()) } else { segment.len() };
            Transport::Udp {
                sport: be16(segment, 0)?,
                dport: be16(segment, 2)?,
                payload: segment.get(8..end)?,
            }
        }
        _ => return None,
    };
    Some(Packet { src, dst, transport })
}
