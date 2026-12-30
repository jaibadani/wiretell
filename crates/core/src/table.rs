//! Groups packets into flows, using the same rules as the exporter behind the CESNET datasets.

use std::collections::HashMap;

use crate::flow::FlowState;
use crate::packet::{ACK, Endpoint, FIN, Packet, RST, SYN};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// A flow with no packets for this long has ended.
    pub idle_ns: u64,
    /// A flow is split after this long, even if it is still busy.
    pub active_ns: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { idle_ns: 65_000_000_000, active_ns: 300_000_000_000 }
    }
}

#[derive(Clone, Debug)]
pub struct Flow {
    pub client: Endpoint,
    pub server: Endpoint,
    pub proto: u8,
    pub first_ns: u64,
    pub last_ns: u64,
    /// All packets, including those without payload.
    pub packets_up: u64,
    pub packets_down: u64,
    pub payload_up: u64,
    pub payload_down: u64,
    pub state: FlowState,
    /// Bit 0: client sent FIN. Bit 1: server sent FIN.
    fins: u8,
}

type Key = (Endpoint, Endpoint, u8);

#[derive(Default)]
pub struct FlowTable {
    limits: Limits,
    live: HashMap<Key, Flow>,
    last_sweep: u64,
}

impl FlowTable {
    pub fn new(limits: Limits) -> Self {
        Self { limits, ..Self::default() }
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Add a packet. Flows that ended are handed to `done`. Returns the flow the packet joined.
    pub fn push(&mut self, ts: u64, p: &Packet, mut done: impl FnMut(Flow)) -> &Flow {
        if ts.saturating_sub(self.last_sweep) > self.limits.idle_ns / 4 {
            self.last_sweep = ts;
            self.sweep(ts, &mut done);
        }
        let key = if p.src <= p.dst { (p.src, p.dst, p.proto) } else { (p.dst, p.src, p.proto) };
        let syn = p.flags & (SYN | ACK) == SYN;
        if let Some(old) = self.live.get(&key) {
            // A new SYN after a close reuses the ports for a different connection.
            let reused = syn && (old.fins != 0 || old.state.len > 0);
            if self.expired(old, ts) || reused {
                done(self.live.remove(&key).expect("just found"));
            }
        }
        let flow = self.live.entry(key).or_insert_with(|| {
            // If the capture missed the SYN, a SYN-ACK still shows which side is the server.
            let from_server = p.flags & (SYN | ACK) == SYN | ACK;
            let (client, server) = if from_server { (p.dst, p.src) } else { (p.src, p.dst) };
            Flow {
                client,
                server,
                proto: p.proto,
                first_ns: ts,
                last_ns: ts,
                packets_up: 0,
                packets_down: 0,
                payload_up: 0,
                payload_down: 0,
                state: FlowState::new(),
                fins: 0,
            }
        });
        let up = p.src == flow.client;
        flow.last_ns = flow.last_ns.max(ts);
        if up {
            flow.packets_up += 1;
            flow.payload_up += u64::from(p.payload);
        } else {
            flow.packets_down += 1;
            flow.payload_down += u64::from(p.payload);
        }
        if p.flags & FIN != 0 {
            flow.fins |= if up { 1 } else { 2 };
        }
        if p.flags & RST != 0 {
            flow.fins = 3;
        }
        flow.state.push(ts, p.payload, up);
        flow
    }

    fn expired(&self, f: &Flow, now: u64) -> bool {
        now.saturating_sub(f.last_ns) > self.limits.idle_ns
            || now.saturating_sub(f.first_ns) > self.limits.active_ns
    }

    fn sweep(&mut self, now: u64, done: &mut impl FnMut(Flow)) {
        let limits = self.limits;
        let ended = self.live.extract_if(|_, f| {
            now.saturating_sub(f.last_ns) > limits.idle_ns
                || now.saturating_sub(f.first_ns) > limits.active_ns
        });
        ended.for_each(|(_, f)| done(f));
    }

    /// End every remaining flow, oldest first.
    pub fn finish(self) -> Vec<Flow> {
        let mut rest: Vec<Flow> = self.live.into_values().collect();
        rest.sort_by_key(|f| (f.first_ns, f.client));
        rest
    }
}

/// Read a whole capture file into flows, ordered by start time.
pub fn flows_from_capture(
    file: &[u8],
    limits: Limits,
) -> Result<(Vec<Flow>, crate::capture::Summary), crate::capture::CaptureError> {
    let mut table = FlowTable::new(limits);
    let mut out = Vec::new();
    let summary = crate::capture::read(file, |ts, p| {
        table.push(ts, &p, |f| out.push(f));
    })?;
    out.extend(table.finish());
    out.sort_by_key(|f| (f.first_ns, f.client));
    Ok((out, summary))
}
