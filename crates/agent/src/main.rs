#[cfg(target_os = "linux")]
mod kernel;

use std::io::{BufWriter, Write};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use wiretell_core::flow::{FlowState, MAX_PACKETS, N_FEATURES, features};
use wiretell_core::hello::app_of;
use wiretell_core::model::{Decision, Forest, Verdict};
use wiretell_core::packet::Endpoint;
use wiretell_core::table::{Flow, Limits, flows_from_capture};
#[cfg(target_os = "linux")]
use wiretell_core::wire::Key;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Turn a pcap or pcapng file into one JSON object per flow
    Flows {
        file: PathBuf,
        /// Seconds of silence that end a flow
        #[arg(long, default_value_t = 65)]
        idle: u64,
        /// Seconds after which a busy flow is split
        #[arg(long, default_value_t = 300)]
        active: u64,
        /// Also print model features built from the first N packets
        #[arg(long, value_name = "N")]
        features: Option<usize>,
    },
    /// Name the app behind every flow in a capture file
    Classify {
        file: PathBuf,
        #[arg(long, default_value = "models/apps.wtm")]
        model: PathBuf,
    },
    /// Confirm that Python, Rust and the kernel give identical answers on recorded flows
    #[cfg(target_os = "linux")]
    Check {
        /// File written by `wiretell-ml export`
        flows: PathBuf,
        #[arg(long, default_value = "models/apps.wtm")]
        model: PathBuf,
        /// Compiled kernel program
        #[arg(long, default_value = KERNEL_OBJECT)]
        object: PathBuf,
        /// Skip the kernel, which needs root
        #[arg(long)]
        no_kernel: bool,
    },
    /// Watch an interface from inside the kernel (needs root)
    #[cfg(target_os = "linux")]
    Live {
        interface: String,
        #[arg(long, default_value = "models/apps.wtm")]
        model: PathBuf,
        #[arg(long, default_value = KERNEL_OBJECT)]
        object: PathBuf,
        /// Drop traffic of this app. Meant for isolated test networks
        #[arg(long)]
        block: Option<String>,
        /// Confidence needed before blocking, in percent
        #[arg(long, default_value_t = 90)]
        block_confidence: u16,
        /// Stop after this many seconds
        #[arg(long)]
        seconds: Option<u64>,
        /// Recompute every kernel answer outside the kernel and stop on any difference
        #[arg(long)]
        verify: bool,
    },
    /// Time the kernel program on this machine (needs root)
    #[cfg(target_os = "linux")]
    Bench {
        flows: PathBuf,
        #[arg(long, default_value = "models/apps.wtm")]
        model: PathBuf,
        #[arg(long, default_value = KERNEL_OBJECT)]
        object: PathBuf,
    },
}

#[cfg(target_os = "linux")]
const KERNEL_OBJECT: &str = "crates/ebpf/target/bpfel-unknown-none/release/wiretell-ebpf";

#[derive(Serialize)]
struct FlowRow<'a> {
    client: String,
    server: String,
    proto: u8,
    start_ns: u64,
    duration_ms: u64,
    packets_up: u64,
    packets_down: u64,
    payload_up: u64,
    payload_down: u64,
    size: &'a [u16],
    gap_ms: &'a [u16],
    up: Vec<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    features: Option<Vec<i32>>,
}

fn show(e: &Endpoint) -> String {
    let ip = Ipv6Addr::from(e.addr);
    match ip.to_ipv4_mapped() {
        Some(v4) => format!("{v4}:{}", e.port),
        None => format!("[{ip}]:{}", e.port),
    }
}

impl<'a> FlowRow<'a> {
    fn new(f: &'a Flow, prefix: Option<usize>) -> Self {
        let n = f.state.len as usize;
        Self {
            client: show(&f.client),
            server: show(&f.server),
            proto: f.proto,
            start_ns: f.first_ns,
            duration_ms: (f.last_ns - f.first_ns) / 1_000_000,
            packets_up: f.packets_up,
            packets_down: f.packets_down,
            payload_up: f.payload_up,
            payload_down: f.payload_down,
            size: &f.state.size[..n],
            gap_ms: &f.state.gap_ms[..n],
            up: (0..n).map(|i| f.state.up >> i & 1 == 1).collect(),
            features: prefix.map(|p| {
                let mut x = [0; N_FEATURES];
                features(&f.state, p, &mut x);
                x.to_vec()
            }),
        }
    }
}

fn load_model(path: &Path) -> Result<Forest> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Forest::parse(&bytes).map_err(|e| anyhow!("{}: {e}", path.display()))
}

#[derive(Serialize)]
struct Answer<'a> {
    client: String,
    server: String,
    proto: u8,
    /// `None` when the model does not recognise the app.
    app: Option<&'a str>,
    /// Closest known app, even when it was not close enough.
    nearest: &'a str,
    /// Measured chance that an answer like this one is right.
    confidence: f32,
    /// Site name the client sent in the clear. The model does not see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    site: Option<&'a str>,
    /// The app that site belongs to, to check the guess against.
    #[serde(skip_serializing_if = "Option::is_none")]
    truth: Option<&'static str>,
    /// Packets seen before answering.
    packets: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    blocked: bool,
    /// Payload sizes, positive from client to server.
    size: Vec<i32>,
    gap_ms: &'a [u16],
}

impl<'a> Answer<'a> {
    fn new(
        m: &'a Forest,
        (client, server): (&Endpoint, &Endpoint),
        proto: u8,
        state: &'a FlowState,
        d: Decision,
    ) -> Self {
        let n = state.len as usize;
        let nearest = m.classes.get(usize::from(d.verdict.class)).map_or("?", String::as_str);
        Self {
            client: show(client),
            server: show(server),
            proto,
            app: d.known.then_some(nearest),
            nearest,
            confidence: f32::from(m.chance(d.verdict.confidence)) / 1000.0,
            site: None,
            truth: None,
            packets: d.packets,
            blocked: false,
            size: (0..n)
                .map(|i| i32::from(state.size[i]) * if state.up >> i & 1 == 1 { 1 } else { -1 })
                .collect(),
            gap_ms: &state.gap_ms[..n],
        }
    }
}

fn classify(file: &Path, model: &Path) -> Result<()> {
    let model = load_model(model)?;
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    let (flows, _) = flows_from_capture(&bytes, Limits::default())?;
    let mut out = BufWriter::new(std::io::stdout().lock());
    let mut other = 0;
    for f in flows.iter().filter(|f| f.state.len > 0) {
        if !f.is_https() {
            other += 1;
            continue;
        }
        let Some(mut d) = model.decide(&f.state, true) else { continue };
        d.known &= f.opening_seen;
        let mut a = Answer::new(&model, (&f.client, &f.server), f.proto, &f.state, d);
        a.site = f.hello.name();
        a.truth = a.site.and_then(app_of);
        serde_json::to_writer(&mut out, &a)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    if other > 0 {
        eprintln!("left out {other} connections that are not encrypted web traffic (port 443)");
    }
    Ok(())
}

/// Recorded flows with the answers Python gave: a count, then for each flow 30 signed sizes
/// (`i16`), 30 gaps (`u16`), a length, a class and a confidence (`u16` each).
#[cfg(target_os = "linux")]
fn read_expected(path: &Path) -> Result<Vec<(FlowState, Verdict)>> {
    const ROW: usize = MAX_PACKETS * 4 + 6;
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let (rows, rest) = bytes.as_chunks::<ROW>();
    if !rest.is_empty() {
        bail!("{} is cut short", path.display());
    }
    let word = |r: &[u8; ROW], i: usize| u16::from_le_bytes([r[2 * i], r[2 * i + 1]]);
    Ok(rows
        .iter()
        .map(|r| {
            let n = usize::from(word(r, 2 * MAX_PACKETS));
            let signed: Vec<i16> = (0..n).map(|i| word(r, i) as i16).collect();
            let size: Vec<u16> = signed.iter().map(|s| s.unsigned_abs()).collect();
            let gap: Vec<u16> = (0..n).map(|i| word(r, MAX_PACKETS + i)).collect();
            let up: Vec<bool> = signed.iter().map(|&s| s > 0).collect();
            let class = word(r, 2 * MAX_PACKETS + 1) as u8;
            let confidence = word(r, 2 * MAX_PACKETS + 2);
            (FlowState::from_parts(&size, &gap, &up), Verdict { class, confidence })
        })
        .collect())
}

#[cfg(target_os = "linux")]
fn check(flows: &Path, model: &Path, object: Option<&Path>) -> Result<()> {
    let model = load_model(model)?;
    let expected = read_expected(flows)?;
    let states: Vec<FlowState> = expected.iter().map(|e| e.0).collect();
    let compare = |name: &str, got: Vec<Option<Verdict>>| -> Result<()> {
        let wrong = got.iter().zip(&expected).filter(|(g, e)| **g != Some(e.1)).count();
        println!("{name}: {} of {} answers match Python", got.len() - wrong, got.len());
        if wrong > 0 {
            bail!("{name} disagrees with Python on {wrong} flows");
        }
        Ok(())
    };
    let ours = states
        .iter()
        .map(|s| {
            let mut x = [0; N_FEATURES];
            features(s, MAX_PACKETS, &mut x);
            model.predict(&x)
        })
        .collect();
    compare("Rust", ours)?;
    if let Some(object) = object {
        let mut kernel = kernel::Kernel::load(object, &model, None)?;
        compare("Kernel", kernel.check(&states)?)?;
    }
    Ok(())
}

/// Seconds of silence after which an undecided connection is answered from what it sent.
#[cfg(target_os = "linux")]
const QUIET: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
struct Watch {
    model: Forest,
    kernel: kernel::Kernel,
    seconds: Option<u64>,
    verify: bool,
}

#[cfg(target_os = "linux")]
impl Watch {
    fn run(mut self, interface: &str) -> Result<()> {
        let mut events = self.kernel.events()?;
        let mut flows = self.kernel.flows()?;
        self.kernel.attach(interface)?;
        eprintln!("watching {interface}");
        let end = self.seconds.map(|s| Instant::now() + Duration::from_secs(s));
        let mut swept = Instant::now();
        let mut out = std::io::stdout().lock();
        while end.is_none_or(|e| Instant::now() < e) {
            while let Some(record) = events.next() {
                let Some(e) = kernel::read_event(&record) else { continue };
                let d = Decision {
                    verdict: e.verdict(),
                    known: e.known == 1,
                    packets: u32::from(e.packets),
                };
                if self.verify {
                    let ours = self.model.decide(&e.state, true);
                    if ours != Some(d) {
                        bail!("the kernel said {d:?}, this program says {ours:?}");
                    }
                }
                self.print(&mut out, &e.key, e.client_is_a == 1, &e.state, d, e.blocked == 1)?;
            }
            if swept.elapsed() > QUIET / 5 {
                swept = Instant::now();
                for (key, slot) in flows.take_quiet(QUIET) {
                    if let Some(d) = self.model.decide(&slot.state, true) {
                        self.print(&mut out, &key, slot.client_is_a == 1, &slot.state, d, false)?;
                    }
                }
            }
            out.flush()?;
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn print(
        &self,
        out: &mut impl Write,
        key: &Key,
        client_is_a: bool,
        state: &FlowState,
        d: Decision,
        blocked: bool,
    ) -> Result<()> {
        let ends = if client_is_a { (&key.a, &key.b) } else { (&key.b, &key.a) };
        let mut answer = Answer::new(&self.model, ends, key.proto as u8, state, d);
        answer.blocked = blocked;
        serde_json::to_writer(&mut *out, &answer)?;
        Ok(out.write_all(b"\n")?)
    }
}

#[cfg(target_os = "linux")]
fn bench(flows: &Path, model: &Path, object: &Path) -> Result<()> {
    let model = load_model(model)?;
    let states: Vec<FlowState> = read_expected(flows)?.into_iter().map(|e| e.0).take(500).collect();
    let mut kernel = kernel::Kernel::load(object, &model, None)?;

    let mut total = Duration::ZERO;
    for s in &states {
        total += kernel.time_check(s, 200)?;
    }
    println!("classify one flow, in kernel: {:?}", total / states.len() as u32);

    let start = Instant::now();
    let mut used = 0u64;
    for _ in 0..200 {
        for s in &states {
            let mut x = [0; N_FEATURES];
            features(s, MAX_PACKETS, &mut x);
            used += model.predict(&x).map_or(0, |v| u64::from(v.confidence));
        }
    }
    std::hint::black_box(used);
    println!("classify one flow, outside:   {:?}", start.elapsed() / (200 * states.len() as u32));

    // An empty UDP datagram is tracked but never stored, so this is the cost every packet pays.
    let mut frame = vec![0u8; 60];
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14] = 0x45;
    frame[17] = 28;
    frame[23] = 17;
    frame[36..38].copy_from_slice(&443u16.to_be_bytes());
    frame[39] = 8;
    frame[42] = 0xc0; // looks like the start of a QUIC connection
    println!("track one packet, in kernel:  {:?}", kernel.time_packet(&frame, 1_000_000)?);
    Ok(())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Classify { file, model } => classify(&file, &model)?,
        #[cfg(target_os = "linux")]
        Command::Check { flows, model, object, no_kernel } => {
            check(&flows, &model, (!no_kernel).then_some(object.as_path()))?;
        }
        #[cfg(target_os = "linux")]
        Command::Live { interface, model, object, block, block_confidence, seconds, verify } => {
            let model = load_model(&model)?;
            let block = block
                .map(|app| {
                    let class = model.classes.iter().position(|c| *c == app);
                    let class = class.with_context(|| format!("the model does not know {app}"))?;
                    let confidence = model
                        .share_for(block_confidence.min(100) * 10)
                        .context("the model is never that sure, so nothing would be blocked")?;
                    Ok::<_, anyhow::Error>(kernel::Block { class, confidence })
                })
                .transpose()?;
            let kernel = kernel::Kernel::load(&object, &model, block)?;
            Watch { model, kernel, seconds, verify }.run(&interface)?;
        }
        #[cfg(target_os = "linux")]
        Command::Bench { flows, model, object } => bench(&flows, &model, &object)?,
        Command::Flows { file, idle, active, features } => {
            let bytes =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let limits =
                Limits { idle_ns: idle * 1_000_000_000, active_ns: active * 1_000_000_000 };
            let (flows, summary) = flows_from_capture(&bytes, limits)?;
            let mut out = BufWriter::new(std::io::stdout().lock());
            for f in &flows {
                serde_json::to_writer(&mut out, &FlowRow::new(f, features))?;
                out.write_all(b"\n")?;
            }
            out.flush()?;
            eprintln!(
                "{} flows from {} packets ({} skipped){}",
                flows.len(),
                summary.packets,
                summary.skipped,
                if summary.truncated { ", file is truncated" } else { "" }
            );
        }
    }
    Ok(())
}
