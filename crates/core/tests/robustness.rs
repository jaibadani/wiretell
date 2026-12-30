//! Captures come from strangers in the browser demo, so damaged input must never panic.

use wiretell_core::capture::{CaptureError, read};
use wiretell_core::packet::parse_ethernet;
use wiretell_core::table::{Limits, flows_from_capture};

/// Small deterministic generator, so failures can be reproduced without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn udp_frame(payload: u16) -> Vec<u8> {
    let mut f = vec![0; 12];
    f.extend([0x08, 0x00, 0x45, 0]);
    f.extend((28 + payload).to_be_bytes());
    f.extend([0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    f.extend([0x30, 0x39, 0x01, 0xbb]);
    f.extend((8 + payload).to_be_bytes());
    f.extend([0, 0]);
    f.extend(vec![0; payload as usize]);
    f
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    out.extend([0; 8]);
    out.extend(65535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        out.extend((i as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((f.len() as u32).to_le_bytes());
        out.extend((f.len() as u32).to_le_bytes());
        out.extend(f);
    }
    out
}

#[test]
fn rejects_other_files() {
    assert_eq!(read(b"%PDF-1.7", |_, _, _| {}), Err(CaptureError::NotACapture));
    assert_eq!(read(b"", |_, _, _| {}), Err(CaptureError::NotACapture));
}

#[test]
fn every_truncation_of_a_capture_is_handled() {
    let file = pcap(&[udp_frame(100), udp_frame(5)]);
    for cut in 24..file.len() {
        let (flows, summary) = flows_from_capture(&file[..cut], Limits::default()).unwrap();
        assert!(flows.len() <= 1);
        assert!(summary.packets <= 2);
    }
    let (flows, summary) = flows_from_capture(&file, Limits::default()).unwrap();
    assert_eq!((flows[0].state.size[0], flows[0].state.size[1]), (100, 5));
    assert!(!summary.truncated);
}

#[test]
fn random_and_corrupted_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let good = pcap(&[udp_frame(300), udp_frame(20), udp_frame(1)]);
    let ng = [0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a];
    for _ in 0..20_000 {
        let n = (rng.next() % 200) as usize;
        let noise = rng.bytes(n);
        let _ = parse_ethernet(&noise);
        let _ = read(&[&ng[..], &noise].concat(), |_, _, _| {});
        let mut bad = good.clone();
        for _ in 0..4 {
            let at = (rng.next() as usize) % bad.len();
            bad[at] = rng.next() as u8;
        }
        let _ = flows_from_capture(&bad, Limits::default());
    }
}
