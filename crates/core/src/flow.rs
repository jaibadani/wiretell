//! Per-connection state: the first packets of a flow, and the integer features built from them.

/// Packets remembered per flow. Matches the length of the sequences in the CESNET datasets.
pub const MAX_PACKETS: usize = 30;

/// Packets that carry payload, in arrival order. Handshake and pure ACK packets are skipped, as
/// they are in the training data.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowState {
    pub last_ns: u64,
    pub size: [u16; MAX_PACKETS],
    /// Milliseconds since the previous payload packet, capped at 65535. The first entry is zero.
    pub gap_ms: [u16; MAX_PACKETS],
    /// Bit `i` is set when packet `i` went from client to server.
    pub up: u32,
    pub len: u32,
}

impl Default for FlowState {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowState {
    pub const fn new() -> Self {
        Self { last_ns: 0, size: [0; MAX_PACKETS], gap_ms: [0; MAX_PACKETS], up: 0, len: 0 }
    }

    pub const fn is_full(&self) -> bool {
        self.len as usize >= MAX_PACKETS
    }

    /// Record a packet. Returns true if it was stored, false if it had no payload or did not fit.
    #[inline(always)]
    pub fn push(&mut self, ts_ns: u64, payload: u16, up: bool) -> bool {
        let i = self.len as usize;
        if payload == 0 || i >= MAX_PACKETS {
            return false;
        }
        if i > 0 {
            let ms = ts_ns.saturating_sub(self.last_ns) / 1_000_000;
            self.gap_ms[i] = if ms > 0xffff { 0xffff } else { ms as u16 };
        }
        self.size[i] = payload;
        self.up |= (up as u32) << i;
        self.last_ns = ts_ns;
        self.len += 1;
        true
    }

    /// Build a state from recorded arrays, as found in datasets.
    pub fn from_parts(size: &[u16], gap_ms: &[u16], up: &[bool]) -> Self {
        let n = size.len().min(gap_ms.len()).min(up.len()).min(MAX_PACKETS);
        let mut s = Self::new();
        s.size[..n].copy_from_slice(&size[..n]);
        s.gap_ms[..n].copy_from_slice(&gap_ms[..n]);
        s.up = up[..n].iter().enumerate().fold(0, |bits, (i, &u)| bits | (u as u32) << i);
        s.len = n as u32;
        s
    }
}

/// Features the model may use. Everything is an integer so the kernel can compute it.
///
/// Layout: signed sizes (positive is client to server), then gaps, then eight running totals.
pub const N_TOTALS: usize = 8;
pub const N_FEATURES: usize = 2 * MAX_PACKETS + N_TOTALS;

pub const TOTAL_NAMES: [&str; N_TOTALS] = [
    "packets",
    "packets_up",
    "bytes_up",
    "bytes_down",
    "max_up",
    "max_down",
    "turns",
    "elapsed_ms",
];

/// Compute features from the first `prefix` packets only, so early decisions never peek ahead.
#[inline(always)]
pub fn features(s: &FlowState, prefix: usize, out: &mut [i32; N_FEATURES]) {
    let (mut up_n, mut up_b, mut down_b, mut up_max, mut down_max, mut turns, mut ms) =
        (0i32, 0i32, 0i32, 0i32, 0i32, 0i32, 0i32);
    let mut n = 0i32;
    let mut prev = false;
    let mut i = 0;
    while i < MAX_PACKETS {
        let live = i < prefix && i < s.len as usize;
        let (mut signed, mut gap) = (0, 0);
        if live {
            let size = s.size[i] as i32;
            gap = s.gap_ms[i] as i32;
            let up = (s.up >> i) & 1 == 1;
            if up {
                signed = size;
                up_n += 1;
                up_b += size;
                if size > up_max {
                    up_max = size;
                }
            } else {
                signed = -size;
                down_b += size;
                if size > down_max {
                    down_max = size;
                }
            }
            if i > 0 && up != prev {
                turns += 1;
            }
            prev = up;
            ms += gap;
            n += 1;
        }
        out[i] = signed;
        out[MAX_PACKETS + i] = gap;
        i += 1;
    }
    let totals = [n, up_n, up_b, down_b, up_max, down_max, turns, ms];
    let mut t = 0;
    while t < N_TOTALS {
        out[2 * MAX_PACKETS + t] = totals[t];
        t += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_empty_packets_and_measures_gaps_between_payloads() {
        let mut s = FlowState::new();
        assert!(!s.push(0, 0, true));
        assert!(s.push(5_000_000, 517, true));
        assert!(!s.push(6_000_000, 0, false));
        assert!(s.push(17_900_000, 1460, false));
        assert_eq!((s.len, s.gap_ms[0], s.gap_ms[1], s.up), (2, 0, 12, 0b01));
    }

    #[test]
    fn stops_at_capacity_and_caps_long_gaps() {
        let mut s = FlowState::new();
        for i in 0..40u64 {
            s.push(i * 100_000_000_000, 10, true);
        }
        assert!(s.is_full());
        assert_eq!(s.gap_ms[1], 0xffff);
    }

    #[test]
    fn prefix_features_ignore_later_packets() {
        let long = FlowState::from_parts(&[517, 1460, 900], &[0, 12, 1], &[true, false, false]);
        let short = FlowState::from_parts(&[517, 1460], &[0, 12], &[true, false]);
        let (mut a, mut b) = ([0; N_FEATURES], [0; N_FEATURES]);
        features(&long, 2, &mut a);
        features(&short, MAX_PACKETS, &mut b);
        assert_eq!(a, b);
        assert_eq!(&a[..3], &[517, -1460, 0]);
        assert_eq!(&a[60..], &[2, 1, 517, 1460, 517, 1460, 1, 12]);
    }
}
