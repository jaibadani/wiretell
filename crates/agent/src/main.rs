use std::io::{BufWriter, Write};
use std::net::Ipv6Addr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use wiretell_core::packet::Endpoint;
use wiretell_core::table::{Flow, Limits, flows_from_capture};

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
    },
}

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
}

fn show(e: &Endpoint) -> String {
    let ip = Ipv6Addr::from(e.addr);
    match ip.to_ipv4_mapped() {
        Some(v4) => format!("{v4}:{}", e.port),
        None => format!("[{ip}]:{}", e.port),
    }
}

impl<'a> From<&'a Flow> for FlowRow<'a> {
    fn from(f: &'a Flow) -> Self {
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
        }
    }
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Flows { file, idle, active } => {
            let bytes =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            let limits =
                Limits { idle_ns: idle * 1_000_000_000, active_ns: active * 1_000_000_000 };
            let (flows, summary) = flows_from_capture(&bytes, limits)?;
            let mut out = BufWriter::new(std::io::stdout().lock());
            for f in &flows {
                serde_json::to_writer(&mut out, &FlowRow::from(f))?;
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
