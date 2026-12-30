//! Readers for pcap and pcapng files. Both are parsed from memory so the browser can use them.

use crate::packet::{Packet, TCP, ip_offset, locate, transport};

#[derive(Debug, PartialEq, Eq)]
pub enum CaptureError {
    NotACapture,
    Unsupported(&'static str),
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotACapture => write!(f, "this is not a pcap or pcapng file"),
            Self::Unsupported(what) => write!(f, "unsupported capture: {what}"),
        }
    }
}

impl std::error::Error for CaptureError {}

/// What a capture held, including what could not be used, so callers can report it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub packets: u64,
    /// Not TCP or UDP over IP, a later fragment, or too short to parse.
    pub skipped: u64,
    /// The file ended in the middle of a record.
    pub truncated: bool,
}

#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, b: &[u8], at: usize) -> Option<u16> {
        let v = b.get(at..at + 2)?.try_into().ok()?;
        Some(if self.big { u16::from_be_bytes(v) } else { u16::from_le_bytes(v) })
    }
    fn u32(self, b: &[u8], at: usize) -> Option<u32> {
        let v = b.get(at..at + 4)?.try_into().ok()?;
        Some(if self.big { u32::from_be_bytes(v) } else { u32::from_le_bytes(v) })
    }
}

/// What a packet carried, as far as the capture kept it.
#[derive(Clone, Copy, Debug)]
pub struct Body<'a> {
    /// TCP sequence number of the first byte, zero for UDP.
    pub seq: u32,
    pub bytes: &'a [u8],
}

fn decode(link: u16, frame: &[u8]) -> Option<(Packet, Body<'_>)> {
    let at = match link {
        1 => ip_offset(frame)?,
        // BSD loopback puts a 4-byte address family first.
        0 | 108 => 4,
        12 | 14 | 101 | 228 | 229 => 0,
        // Linux "any" device, versions 1 and 2.
        113 => 16,
        276 => 20,
        _ => return None,
    };
    let ip = frame.get(at..)?;
    let found = locate(ip)?;
    let b = ip.get(found.offset..)?;
    let packet = transport(b, &found)?;
    let (header, seq) = if packet.proto == TCP {
        (usize::from(b[12] >> 4) * 4, u32::from_be_bytes(b[4..8].try_into().ok()?))
    } else {
        (8, 0)
    };
    // Short Ethernet frames are padded, so trust the length in the headers.
    let kept = b.get(header..).unwrap_or(&[]);
    let bytes = &kept[..kept.len().min(usize::from(packet.payload))];
    Some((packet, Body { seq, bytes }))
}

/// Call `on_packet(timestamp_ns, packet, body)` for every usable packet in `file`.
pub fn read(
    file: &[u8],
    on_packet: impl FnMut(u64, Packet, Body),
) -> Result<Summary, CaptureError> {
    match file.get(..4) {
        Some([0x0a, 0x0d, 0x0d, 0x0a]) => read_pcapng(file, on_packet),
        Some(m) => {
            let (big, nanos) = match m {
                [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
                [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
                [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
                [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
                _ => return Err(CaptureError::NotACapture),
            };
            read_pcap(file, Endian { big }, nanos, on_packet)
        }
        None => Err(CaptureError::NotACapture),
    }
}

fn read_pcap(
    file: &[u8],
    e: Endian,
    nanos: bool,
    mut on_packet: impl FnMut(u64, Packet, Body),
) -> Result<Summary, CaptureError> {
    let link = e.u32(file, 20).ok_or(CaptureError::NotACapture)? as u16;
    let mut sum = Summary::default();
    let mut at = 24;
    while at < file.len() {
        let record = (|| {
            let frac = u64::from(e.u32(file, at + 4)?) * if nanos { 1 } else { 1000 };
            let ts = u64::from(e.u32(file, at)?) * 1_000_000_000 + frac;
            let len = e.u32(file, at + 8)? as usize;
            Some((ts, file.get(at + 16..(at + 16).checked_add(len)?)?))
        })();
        let Some((ts, frame)) = record else {
            sum.truncated = true;
            break;
        };
        at += 16 + frame.len();
        count(&mut sum, link, ts, frame, &mut on_packet);
    }
    Ok(sum)
}

fn count(
    sum: &mut Summary,
    link: u16,
    ts: u64,
    frame: &[u8],
    f: &mut impl FnMut(u64, Packet, Body),
) {
    sum.packets += 1;
    match decode(link, frame) {
        Some((p, body)) => f(ts, p, body),
        None => sum.skipped += 1,
    }
}

struct Interface {
    link: u16,
    /// Ticks per second.
    rate: u64,
}

fn read_pcapng(
    file: &[u8],
    mut on_packet: impl FnMut(u64, Packet, Body),
) -> Result<Summary, CaptureError> {
    let mut e = Endian { big: false };
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut sum = Summary::default();
    let mut at = 0;
    while at < file.len() {
        // A section header sets the byte order for everything until the next one.
        if file.get(at..at + 4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            e = match file.get(at + 8..at + 12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => Endian { big: false },
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => Endian { big: true },
                _ => return Err(CaptureError::NotACapture),
            };
            interfaces.clear();
        }
        let block = (|| {
            let kind = e.u32(file, at)?;
            let len = e.u32(file, at + 4)? as usize;
            if len < 12 || !len.is_multiple_of(4) {
                return None;
            }
            Some((kind, len, file.get(at + 8..at.checked_add(len)?.checked_sub(4)?)?))
        })();
        let Some((kind, len, body)) = block else {
            sum.truncated = true;
            break;
        };
        at += len;
        match kind {
            1 => interfaces.push(Interface {
                link: e.u16(body, 0).ok_or(CaptureError::Unsupported("damaged interface"))?,
                rate: interface_rate(e, body.get(8..).unwrap_or(&[])),
            }),
            6 => {
                let packet = (|| {
                    let i = interfaces.get(e.u32(body, 0)? as usize)?;
                    let ticks = u64::from(e.u32(body, 4)?) << 32 | u64::from(e.u32(body, 8)?);
                    let size = e.u32(body, 12)? as usize;
                    let ns = u128::from(ticks) * 1_000_000_000 / u128::from(i.rate);
                    Some((i.link, ns as u64, body.get(20..20usize.checked_add(size)?)?))
                })();
                match packet {
                    Some((link, ts, frame)) => count(&mut sum, link, ts, frame, &mut on_packet),
                    None => {
                        sum.packets += 1;
                        sum.skipped += 1;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(sum)
}

fn interface_rate(e: Endian, mut options: &[u8]) -> u64 {
    while let (Some(code), Some(len)) = (e.u16(options, 0), e.u16(options, 2)) {
        if code == 9
            && let Some(&r) = options.get(4)
        {
            let base: u64 = if r & 0x80 == 0 { 10 } else { 2 };
            return base.checked_pow(u32::from(r & 0x7f)).unwrap_or(1_000_000);
        }
        let next = 4 + usize::from(len).div_ceil(4) * 4;
        match options.get(next..) {
            Some(rest) if code != 0 => options = rest,
            _ => break,
        }
    }
    1_000_000
}
