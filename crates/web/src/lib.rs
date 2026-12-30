//! Browser build of Wiretell. Three exported functions pass bytes through WebAssembly memory, so
//! the page needs no generated glue code.

use std::net::Ipv6Addr;

use serde::Serialize;
use wiretell_core::flow::{N_FEATURES, features};
use wiretell_core::hello::app_of;
use wiretell_core::model::{Forest, MAX_CLASSES, Tally, predict};
use wiretell_core::packet::Endpoint;
use wiretell_core::table::{Flow, Limits, flows_from_capture};

/// More rows than anyone reads, and enough to freeze a page.
const MAX_FLOWS: usize = 2_000;

#[derive(Serialize)]
struct Report<'a> {
    apps: &'a [String],
    /// Connections in the file, including any beyond `flows`.
    total: usize,
    /// Connections left out because they are not encrypted web traffic, such as name lookups.
    other_ports: usize,
    packets: u64,
    skipped: u64,
    truncated: bool,
    flows: Vec<Row>,
}

#[derive(Serialize)]
struct Row {
    client: String,
    server: String,
    proto: u8,
    start_ms: u64,
    duration_ms: u64,
    bytes_up: u64,
    bytes_down: u64,
    /// Payload sizes, positive from client to server.
    size: Vec<i32>,
    gap_ms: Vec<u16>,
    class: u8,
    known: bool,
    /// False when the connection was already open when the capture began, so there is no answer.
    opening_seen: bool,
    /// Site name the browser sent in the clear, and the app it belongs to. The model sees neither.
    site: Option<String>,
    truth: Option<&'static str>,
    confidence: u16,
    /// Packets the model needed.
    packets: u32,
    /// Share of the vote each app had after each packet, in thousandths.
    votes: Vec<Vec<u16>>,
}

fn show(e: &Endpoint) -> String {
    let ip = Ipv6Addr::from(e.addr);
    match ip.to_ipv4_mapped() {
        Some(v4) => format!("{v4}:{}", e.port),
        None => format!("[{ip}]:{}", e.port),
    }
}

fn row(model: &Forest, f: &Flow, first_ns: u64) -> Option<Row> {
    let d = model.decide(&f.state, true)?;
    let n = f.state.len as usize;
    let votes = (1..=n)
        .map(|prefix| {
            let mut x = [0; N_FEATURES];
            features(&f.state, prefix, &mut x);
            let mut tally = Tally::default();
            predict(model, model.trees, &x, &mut tally);
            let sum: u32 = tally.votes.iter().map(|&v| u32::from(v)).sum();
            tally.votes[..model.classes.len().min(MAX_CLASSES)]
                .iter()
                .map(|&v| (u32::from(v) * 1000 / sum.max(1)) as u16)
                .collect()
        })
        .collect();
    Some(Row {
        client: show(&f.client),
        server: show(&f.server),
        proto: f.proto,
        start_ms: f.first_ns.saturating_sub(first_ns) / 1_000_000,
        duration_ms: f.last_ns.saturating_sub(f.first_ns) / 1_000_000,
        bytes_up: f.payload_up,
        bytes_down: f.payload_down,
        size: (0..n)
            .map(|i| {
                let s = i32::from(f.state.size[i]);
                if f.state.up >> i & 1 == 1 { s } else { -s }
            })
            .collect(),
        gap_ms: f.state.gap_ms[..n].to_vec(),
        class: d.verdict.class,
        known: d.known && f.opening_seen,
        opening_seen: f.opening_seen,
        site: f.hello.name().map(str::to_owned),
        truth: f.hello.name().and_then(app_of),
        confidence: model.chance(d.verdict.confidence),
        packets: d.packets,
        votes,
    })
}

/// Classify every connection in a capture. The answer is JSON, `{"error": …}` if it fails.
pub fn report(capture: &[u8], model: &[u8]) -> String {
    let run = || -> Result<String, String> {
        let model = Forest::parse(model)?;
        let (flows, summary) =
            flows_from_capture(capture, Limits::default()).map_err(|e| e.to_string())?;
        let (web, rest): (Vec<_>, Vec<_>) =
            flows.iter().filter(|f| f.state.len > 0).partition(|f| f.is_https());
        let first = flows.iter().map(|f| f.first_ns).min().unwrap_or(0);
        let report = Report {
            apps: &model.classes,
            total: web.len(),
            other_ports: rest.len(),
            packets: summary.packets,
            skipped: summary.skipped,
            truncated: summary.truncated,
            flows: web.iter().filter_map(|f| row(&model, f, first)).take(MAX_FLOWS).collect(),
        };
        serde_json::to_string(&report).map_err(|e| e.to_string())
    };
    run().unwrap_or_else(|e| serde_json::json!({ "error": e }).to_string())
}

/// Reserve `len` bytes for the page to write into. Free them with [`release`].
#[unsafe(no_mangle)]
pub extern "C" fn reserve(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// # Safety
/// `at` and `len` must come from one [`reserve`] or [`classify`] call, and be released once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn release(at: *mut u8, len: usize) {
    // SAFETY: the caller returns exactly what `reserve` or `classify` handed out.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(at, len)) });
}

/// Classify a capture. Returns the address of the JSON answer in the high half and its length in
/// the low half.
///
/// # Safety
/// Both ranges must be readable for the whole call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn classify(
    capture: *const u8,
    capture_len: usize,
    model: *const u8,
    model_len: usize,
) -> u64 {
    // SAFETY: guaranteed by the caller.
    let (capture, model) = unsafe {
        (
            std::slice::from_raw_parts(capture, capture_len),
            std::slice::from_raw_parts(model, model_len),
        )
    };
    let out = report(capture, model).into_bytes().into_boxed_slice();
    let len = out.len();
    (Box::into_raw(out).cast::<u8>() as usize as u64) << 32 | len as u64
}
