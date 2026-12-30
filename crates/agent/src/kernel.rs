//! Loads the kernel program, fills its maps with a model, and reads its decisions.

use std::ffi::CString;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aya::maps::{Array, HashMap, MapData, ProgramArray, RingBuf};
use aya::programs::{SchedClassifier, TcAttachType, TestRun, TestRunOptions, tc};
use aya::{Ebpf, EbpfLoader, Pod};
use wiretell_core::flow::FlowState;
use wiretell_core::model::{Forest, Node, Verdict, Votes};
use wiretell_core::wire::{Event, Key, MAX_EXITS, Settings, Slot};

/// aya only accepts plain-data types it knows to be safe to copy as bytes.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct Raw<T>(T);

// SAFETY: every wrapped type is `repr(C)`, made of integers, and has no uninitialised padding that
// the kernel would read.
unsafe impl Pod for Raw<Node> {}
unsafe impl Pod for Raw<Settings> {}
unsafe impl Pod for Raw<Key> {}
unsafe impl Pod for Raw<Slot> {}

pub struct Kernel {
    bpf: Ebpf,
    /// Keeps the second stage reachable from the first. The kernel empties it on close.
    stages: Option<ProgramArray<MapData>>,
}

pub struct Block {
    pub class: usize,
    pub confidence: u16,
}

impl Kernel {
    pub fn load(object: &Path, model: &Forest, block: Option<Block>) -> Result<Self> {
        if model.exits.len() > MAX_EXITS {
            bail!(
                "the kernel program supports {MAX_EXITS} exits, this model has {}",
                model.exits.len()
            );
        }
        let bytes = std::fs::read(object)
            .with_context(|| format!("reading {}. Build it with `make ebpf`", object.display()))?;
        let mut bpf = EbpfLoader::new()
            .map_max_entries("NODES", model.nodes.len() as u32)
            .map_max_entries("VOTES", model.votes.len() as u32)
            .load(&bytes)
            .context("loading the kernel program")?;

        let mut nodes: Array<_, Raw<Node>> = map(&mut bpf, "NODES")?.try_into()?;
        for (i, n) in model.nodes.iter().enumerate() {
            nodes.set(i as u32, &Raw(*n), 0)?;
        }
        let mut votes: Array<_, Votes> = map(&mut bpf, "VOTES")?.try_into()?;
        for (i, v) in model.votes.iter().enumerate() {
            votes.set(i as u32, v, 0)?;
        }
        let mut s = Settings {
            trees: model.trees as u32,
            exits: model.exits.len() as u32,
            known: model.known.into(),
            other: model.other.map_or(0, |c| u32::from(c) + 1),
            idle_ns: 65_000_000_000,
            ..Settings::default()
        };
        for (i, &(packets, confidence)) in model.exits.iter().enumerate() {
            s.exit_packets[i] = packets;
            s.exit_confidence[i] = confidence.into();
        }
        if let Some(b) = block {
            s.block = b.class as u32 + 1;
            s.block_confidence = b.confidence.into();
        }
        let mut settings: Array<_, Raw<Settings>> = map(&mut bpf, "SETTINGS")?.try_into()?;
        settings.set(0, &Raw(s), 0)?;
        Ok(Self { bpf, stages: None })
    }

    fn program(&mut self, name: &str) -> Result<&mut SchedClassifier> {
        let program = self.bpf.program_mut(name).with_context(|| format!("no program {name}"))?;
        Ok(program.try_into()?)
    }

    /// Load both stages of the live program and connect them.
    fn load_live(&mut self) -> Result<()> {
        if self.stages.is_some() {
            return Ok(());
        }
        let map = self.bpf.take_map("STAGES").context("no STAGES map")?;
        let mut stages = ProgramArray::try_from(map)?;
        let answer = self.program("answer")?;
        answer.load().context("the kernel verifier rejected the inference stage")?;
        stages.set(0, answer.fd()?, 0)?;
        self.program("wiretell")?
            .load()
            .context("the kernel verifier rejected the tracking stage")?;
        self.stages = Some(stages);
        Ok(())
    }

    /// Watch both directions of `interface`. Detaches when `self` is dropped.
    pub fn attach(&mut self, interface: &str) -> Result<()> {
        let name = CString::new(interface).context("bad interface name")?;
        let interface = name.as_c_str();
        // Fails harmlessly when the queueing discipline already exists.
        let _ = tc::qdisc_add_clsact(interface);
        self.load_live()?;
        let p = self.program("wiretell")?;
        p.attach(interface, TcAttachType::Ingress)?;
        p.attach(interface, TcAttachType::Egress)?;
        Ok(())
    }

    pub fn events(&mut self) -> Result<RingBuf<MapData>> {
        Ok(RingBuf::try_from(self.bpf.take_map("EVENTS").context("no EVENTS map")?)?)
    }

    pub fn flows(&mut self) -> Result<Flows> {
        Ok(Flows(HashMap::try_from(self.bpf.take_map("FLOWS").context("no FLOWS map")?)?))
    }

    /// Mean time the kernel spends classifying `flow`.
    pub fn time_check(&mut self, flow: &FlowState, repeat: u32) -> Result<Duration> {
        let p = self.program("check")?;
        if p.fd().is_err() {
            p.load()?;
        }
        time(p, &check_frame(flow), repeat)
    }

    /// Mean time the kernel spends on one more packet of a connection.
    pub fn time_packet(&mut self, frame: &[u8], repeat: u32) -> Result<Duration> {
        self.load_live()?;
        time(self.program("wiretell")?, frame, repeat)
    }

    /// Push recorded flows through the kernel's inference path, without any interface.
    pub fn check(&mut self, flows: &[FlowState]) -> Result<Vec<Option<Verdict>>> {
        let p = self.program("check")?;
        p.load().context("the kernel verifier rejected the check program")?;
        flows
            .iter()
            .map(|f| {
                let frame = check_frame(f);
                let opts = TestRunOptions { data_in: Some(&frame), ..TestRunOptions::default() };
                let code = p.test_run(opts)?.return_value as i32;
                Ok((code >= 0)
                    .then_some(Verdict { class: (code >> 16) as u8, confidence: code as u16 }))
            })
            .collect()
    }
}

fn time(p: &SchedClassifier, frame: &[u8], repeat: u32) -> Result<Duration> {
    let opts = TestRunOptions { data_in: Some(frame), repeat, ..TestRunOptions::default() };
    Ok(p.test_run(opts)?.duration)
}

/// A frame whose body is a flow state, as the kernel's `check` program expects.
fn check_frame(f: &FlowState) -> Vec<u8> {
    // SAFETY: `FlowState` is `repr(C)` integers with no padding.
    let body =
        unsafe { std::slice::from_raw_parts((&raw const *f).cast::<u8>(), size_of::<FlowState>()) };
    [&[0u8; 14][..], body].concat()
}

/// The kernel's live flow table.
pub struct Flows(HashMap<MapData, Raw<Key>, Raw<Slot>>);

impl Flows {
    /// Remove connections that went quiet before the kernel could decide, and return them.
    ///
    /// The kernel only runs when a packet arrives, so it cannot notice silence by itself.
    pub fn take_quiet(&mut self, idle: Duration) -> Vec<(Key, Slot)> {
        let now = monotonic_ns();
        let quiet: Vec<_> = self
            .0
            .iter()
            .filter_map(Result::ok)
            .map(|(k, s)| (k.0, s.0))
            .filter(|(_, s)| {
                s.decided == 0 && now.saturating_sub(s.seen_ns) > idle.as_nanos() as u64
            })
            .collect();
        for (key, _) in &quiet {
            let _ = self.0.remove(&Raw(*key));
        }
        quiet
    }
}

/// The clock `bpf_ktime_get_ns` reads.
fn monotonic_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `t` is a valid place to write one timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn map<'a>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut aya::maps::Map> {
    bpf.map_mut(name).with_context(|| format!("no map {name}"))
}

/// Copy an event out of the ring buffer. Returns `None` if the record has the wrong size.
pub fn read_event(bytes: &[u8]) -> Option<Event> {
    // SAFETY: the length is checked, and `Event` is integers only, so any bytes are valid.
    (bytes.len() >= size_of::<Event>())
        .then(|| unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast()) })
}
