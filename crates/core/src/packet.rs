//! Minimal, bounds-checked parsing of IP packets into the few fields the model needs.

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// Encrypted web traffic, over TCP or QUIC. The model has learned nothing else.
pub const HTTPS: u16 = 443;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// One endpoint of a connection. IPv4 addresses are stored in IPv4-mapped IPv6 form.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    pub addr: [u8; 16],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub proto: u8,
    /// Transport payload length taken from the headers, so truncated captures stay correct.
    pub payload: u16,
    /// TCP flags, or zero for UDP.
    pub flags: u8,
}

impl Packet {
    #[inline(always)]
    pub fn is_https(&self) -> bool {
        self.src.port == HTTPS || self.dst.port == HTTPS
    }

    /// Whether the server sent this, judged from this packet alone.
    #[inline(always)]
    pub fn from_server(&self) -> bool {
        // A SYN-ACK is only ever sent by the server.
        self.flags & (SYN | ACK) == SYN | ACK
            || self.src.port == HTTPS && self.dst.port != HTTPS && self.flags & SYN == 0
    }
}

#[inline(always)]
fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Where the transport header starts, and what the IP header said about it.
#[derive(Clone, Copy)]
pub struct Located {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub proto: u8,
    /// Offset of the TCP or UDP header from the start of the parsed bytes.
    pub offset: usize,
    /// Length of the transport header and payload together.
    pub len: usize,
}

/// Parse an Ethernet frame, skipping up to two VLAN tags.
pub fn parse_ethernet(frame: &[u8]) -> Option<Packet> {
    let at = ip_offset(frame)?;
    parse_ip(frame.get(at..)?)
}

pub fn parse_ip(b: &[u8]) -> Option<Packet> {
    let l = locate(b)?;
    transport(b.get(l.offset..)?, &l)
}

/// Offset of the IP header in an Ethernet frame.
#[inline(always)]
pub fn ip_offset(frame: &[u8]) -> Option<usize> {
    let mut at = 12;
    for _ in 0..3 {
        match be16(frame, at)? {
            0x8100 | 0x88a8 => at += 4,
            0x0800 | 0x86dd => return Some(at + 2),
            _ => return None,
        }
    }
    None
}

/// Read the IP header. Split from [`transport`] so the kernel can fetch each part separately,
/// which the eBPF verifier needs because the second part starts at a variable offset.
#[inline(always)]
pub fn locate(b: &[u8]) -> Option<Located> {
    match b.first()? >> 4 {
        4 => locate_v4(b),
        6 => locate_v6(b),
        _ => None,
    }
}

#[inline(always)]
fn locate_v4(b: &[u8]) -> Option<Located> {
    let offset = usize::from(b[0] & 0x0f) * 4;
    let total = usize::from(be16(b, 2)?);
    // Later fragments carry no transport header, so they cannot be assigned to a connection.
    if offset < 20 || be16(b, 6)? & 0x1fff != 0 {
        return None;
    }
    let mapped = |at: usize| -> Option<[u8; 16]> {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..].copy_from_slice(b.get(at..at + 4)?);
        Some(a)
    };
    let len = total.checked_sub(offset)?;
    Some(Located { src: mapped(12)?, dst: mapped(16)?, proto: *b.get(9)?, offset, len })
}

#[inline(always)]
fn locate_v6(b: &[u8]) -> Option<Located> {
    let addr = |at: usize| -> Option<[u8; 16]> { b.get(at..at + 16)?.try_into().ok() };
    let (src, dst) = (addr(8)?, addr(24)?);
    let mut len = usize::from(be16(b, 4)?);
    let mut proto = *b.get(6)?;
    let mut offset = 40;
    // Hop-by-hop, routing and destination options can precede the transport header.
    for _ in 0..4 {
        match proto {
            0 | 43 | 60 => {
                // The mask keeps every read inside 128 bytes in a way the eBPF verifier can see.
                // Headers that really go further are refused just below.
                let (next, size) = (*b.get(offset & 127)?, *b.get((offset + 1) & 127)?);
                if offset > 126 {
                    return None;
                }
                let size = (usize::from(size) + 1) * 8;
                proto = next;
                offset += size;
                len = len.checked_sub(size)?;
            }
            _ => break,
        }
    }
    Some(Located { src, dst, proto, offset, len })
}

/// Read the TCP or UDP header at the start of `b`.
#[inline(always)]
pub fn transport(b: &[u8], l: &Located) -> Option<Packet> {
    let (header, flags) = match l.proto {
        TCP => (usize::from(*b.get(12)? >> 4) * 4, *b.get(13)?),
        UDP => (8, 0),
        _ => return None,
    };
    if l.proto == TCP && header < 20 {
        return None;
    }
    Some(Packet {
        src: Endpoint { addr: l.src, port: be16(b, 0)? },
        dst: Endpoint { addr: l.dst, port: be16(b, 2)? },
        proto: l.proto,
        payload: l.len.checked_sub(header)?.min(usize::from(u16::MAX)) as u16,
        flags,
    })
}
