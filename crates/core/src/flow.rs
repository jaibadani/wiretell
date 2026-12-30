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

/// Features the model uses. Everything is an integer so the kernel can compute it.
///
/// Packets are counted from the server's first answer, so a longer greeting from the client does
/// not shift everything else. In order: the server's packets, the client's packets after that
/// answer, signed bytes per turn (all that one side sends before the other speaks), gaps, packets
/// per size bin for each side, the greeting's packets and bytes, the wait for the first answer, and
/// eight totals.
pub const N_DOWN: usize = 14;
pub const N_UP: usize = 10;
pub const N_TURNS: usize = 10;
pub const N_GAPS: usize = 10;
pub const N_BINS: usize = 5;
pub const N_TOTALS: usize = 8;

const UP: usize = N_DOWN;
const TURNS: usize = UP + N_UP;
const GAPS: usize = TURNS + N_TURNS;
const DOWN_BINS: usize = GAPS + N_GAPS;
const UP_BINS: usize = DOWN_BINS + N_BINS;
const HELLO: usize = UP_BINS + N_BINS;
const TOTALS: usize = HELLO + 3;
pub const N_FEATURES: usize = TOTALS + N_TOTALS;

/// Compute features from the first `prefix` packets only, so early decisions never peek ahead.
///
/// The counters live in `out` rather than in local variables. In the kernel `out` is a map value,
/// whose contents the verifier does not track, so paths through the loop merge again instead of
/// multiplying.
#[inline(always)]
pub fn features(s: &FlowState, prefix: usize, out: &mut [i32; N_FEATURES]) {
    const PACKETS: usize = TOTALS;
    const PACKETS_UP: usize = TOTALS + 1;
    const BYTES_UP: usize = TOTALS + 2;
    const BYTES_DOWN: usize = TOTALS + 3;
    const MAX_UP: usize = TOTALS + 4;
    const MAX_DOWN: usize = TOTALS + 5;
    const CHANGES: usize = TOTALS + 6;
    const ELAPSED: usize = TOTALS + 7;

    let mut i = 0;
    while i < N_FEATURES {
        // Volatile, or the compiler turns this into a call the kernel does not have.
        // SAFETY: `i` is in bounds.
        unsafe { core::ptr::write_volatile(&mut out[i], 0) };
        i += 1;
    }
    let mut i = 0;
    while i < MAX_PACKETS && i < prefix && i < s.len as usize {
        let size = s.size[i] as i32;
        let gap = s.gap_ms[i] as i32;
        let up = (s.up >> i) & 1 == 1;
        if i < N_GAPS {
            out[GAPS + i] = gap;
        }
        if i > 0 && up != ((s.up >> (i - 1)) & 1 == 1) {
            out[CHANGES] += 1;
        }
        let turn = small(out[CHANGES]);
        if turn < N_TURNS {
            out[TURNS + turn] += if up { size } else { -size };
        }
        out[PACKETS] += 1;
        out[ELAPSED] += gap;
        // Packets the server has sent so far.
        let answers = out[PACKETS] - 1 - out[PACKETS_UP];
        if up {
            if answers == 0 {
                out[HELLO] += 1;
                out[HELLO + 1] += size;
            } else {
                let nth = small(out[PACKETS_UP] - out[HELLO]);
                if nth < N_UP {
                    out[UP + nth] = size;
                }
                count(out, UP_BINS, size);
            }
            out[PACKETS_UP] += 1;
            out[BYTES_UP] += size;
            if size > out[MAX_UP] {
                out[MAX_UP] = size;
            }
        } else {
            if answers == 0 {
                out[HELLO + 2] = gap;
            }
            let nth = small(answers);
            if nth < N_DOWN {
                out[nth] = size;
            }
            count(out, DOWN_BINS, size);
            out[BYTES_DOWN] += size;
            if size > out[MAX_DOWN] {
                out[MAX_DOWN] = size;
            }
        }
        i += 1;
    }
}

/// Turn a counter, which never passes 30, into an index the eBPF verifier can follow.
///
/// The read is volatile because the compiler would otherwise see that the mask changes nothing and
/// drop it, and the verifier would no longer know that the index is small.
#[inline(always)]
fn small(counter: i32) -> usize {
    // SAFETY: the pointer comes from a live local variable.
    unsafe { core::ptr::read_volatile(&counter) as usize & 31 }
}

/// Count a packet in one of five size bins. Packets of 1200 bytes and more are left out.
#[inline(always)]
fn count(out: &mut [i32; N_FEATURES], base: usize, size: i32) {
    let bin = if size < 50 {
        0
    } else if size < 100 {
        1
    } else if size < 200 {
        2
    } else if size < 600 {
        3
    } else if size < 1200 {
        4
    } else {
        return;
    };
    out[base + bin] += 1;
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
        assert_eq!(&a[..2], &[1460, 0]);
        assert_eq!(&a[TURNS..TURNS + 3], &[517, -1460, 0]);
        assert_eq!(&a[HELLO..], &[1, 517, 12, 2, 1, 517, 1460, 517, 1460, 1, 12]);
    }

    #[test]
    fn a_longer_greeting_does_not_shift_what_follows() {
        let old = FlowState::from_parts(&[517, 1460, 80], &[0, 12, 1], &[true, false, true]);
        let new = FlowState::from_parts(
            &[1448, 320, 1460, 80],
            &[0, 0, 12, 1],
            &[true, true, false, true],
        );
        let (mut a, mut b) = ([0; N_FEATURES], [0; N_FEATURES]);
        features(&old, MAX_PACKETS, &mut a);
        features(&new, MAX_PACKETS, &mut b);
        assert_eq!(a[..TURNS], b[..TURNS]);
        assert_eq!(b[TURNS..TURNS + 4], [1768, -1460, 80, 0]);
    }
}
