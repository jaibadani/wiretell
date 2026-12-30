//! Minimal, bounds-checked parsing of IP packets into the few fields the model needs.

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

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

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Parse an Ethernet frame, skipping up to two VLAN tags.
pub fn parse_ethernet(frame: &[u8]) -> Option<Packet> {
    let mut at = 12;
    for _ in 0..3 {
        match be16(frame, at)? {
            0x8100 | 0x88a8 => at += 4,
            0x0800 | 0x86dd => return parse_ip(frame.get(at + 2..)?),
            _ => return None,
        }
    }
    None
}

pub fn parse_ip(b: &[u8]) -> Option<Packet> {
    match b.first()? >> 4 {
        4 => parse_v4(b),
        6 => parse_v6(b),
        _ => None,
    }
}

fn parse_v4(b: &[u8]) -> Option<Packet> {
    let header = usize::from(b[0] & 0x0f) * 4;
    let total = usize::from(be16(b, 2)?);
    // Later fragments carry no transport header, so they cannot be assigned to a connection.
    if header < 20 || be16(b, 6)? & 0x1fff != 0 {
        return None;
    }
    let mapped = |at: usize| -> Option<[u8; 16]> {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..].copy_from_slice(b.get(at..at + 4)?);
        Some(a)
    };
    transport(b.get(header..)?, *b.get(9)?, mapped(12)?, mapped(16)?, total.checked_sub(header)?)
}

fn parse_v6(b: &[u8]) -> Option<Packet> {
    let addr = |at: usize| -> Option<[u8; 16]> { b.get(at..at + 16)?.try_into().ok() };
    let (src, dst) = (addr(8)?, addr(24)?);
    let mut len = usize::from(be16(b, 4)?);
    let mut next = *b.get(6)?;
    let mut at = 40;
    // Hop-by-hop, routing and destination options can precede the transport header.
    for _ in 0..4 {
        match next {
            0 | 43 | 60 => {
                let size = (usize::from(*b.get(at + 1)?) + 1) * 8;
                next = *b.get(at)?;
                at += size;
                len = len.checked_sub(size)?;
            }
            _ => break,
        }
    }
    transport(b.get(at..)?, next, src, dst, len)
}

fn transport(b: &[u8], proto: u8, src: [u8; 16], dst: [u8; 16], len: usize) -> Option<Packet> {
    let (header, flags) = match proto {
        TCP => (usize::from(*b.get(12)? >> 4) * 4, *b.get(13)?),
        UDP => (8, 0),
        _ => return None,
    };
    if proto == TCP && header < 20 {
        return None;
    }
    Some(Packet {
        src: Endpoint { addr: src, port: be16(b, 0)? },
        dst: Endpoint { addr: dst, port: be16(b, 2)? },
        proto,
        payload: len.checked_sub(header)?.min(usize::from(u16::MAX)) as u16,
        flags,
    })
}
