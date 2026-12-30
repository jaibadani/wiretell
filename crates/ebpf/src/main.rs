//! Kernel side of Wiretell.
//!
//! Attached to both directions of an interface, it tracks each connection's first packets, runs
//! the tree model as soon as an exit is reached, and reports the answer once. Parsing, features
//! and inference come from `wiretell-core`, the same code the agent and the browser use.
#![no_std]
#![no_main]

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{TC_ACT_PIPE, TC_ACT_SHOT};
use aya_ebpf::helpers::{bpf_ktime_get_ns, bpf_skb_load_bytes};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::{Array, LruHashMap, PerCpuArray, ProgramArray, RingBuf};
use aya_ebpf::programs::TcContext;
use wiretell_core::flow::{FlowState, MAX_PACKETS, N_FEATURES, features};
use wiretell_core::model::{MAX_CLASSES, Node, Nodes, Tally, Verdict, Votes, predict};
use wiretell_core::packet::{ACK, FIN, Packet, RST, SYN, TCP, ip_offset, locate, transport};
use wiretell_core::wire::{Event, Key, MAX_EXITS, Settings, Slot};

/// Ethernet with two VLAN tags.
const LINK: usize = 22;
/// An IPv6 header and its extension headers, as far as `locate` reads.
const IP: usize = 128;
/// The fixed part of a TCP header. UDP needs less.
const PORTS: usize = 20;

// The agent resizes these two to fit the model it loads.
#[map]
static NODES: Array<Node> = Array::with_max_entries(1, 0);
#[map]
static VOTES: Array<Votes> = Array::with_max_entries(1, 0);
#[map]
static SETTINGS: Array<Settings> = Array::with_max_entries(1, 0);
#[map]
static FLOWS: LruHashMap<Key, Slot> = LruHashMap::with_max_entries(65_536, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);
#[map]
/// Holds the second stage, `answer`, at index 0.
static STAGES: ProgramArray = ProgramArray::with_max_entries(1, 0);
#[map]
static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

/// The eBPF stack is 512 bytes, so anything large lives here.
#[repr(C)]
struct Scratch {
    link: [u8; LINK],
    ip: [u8; IP],
    ports: [u8; PORTS],
    x: [i32; N_FEATURES],
    tally: Tally,
    slot: Slot,
    key: Key,
    /// Confidence the second stage has to reach, in thousandths.
    needed: u32,
}

struct Maps;

impl Nodes for Maps {
    #[inline(always)]
    fn node(&self, at: u32) -> Option<Node> {
        NODES.get(at).copied()
    }
    #[inline(always)]
    fn add_votes(&self, leaf: u32, total: &mut [u16; MAX_CLASSES]) -> Option<()> {
        let votes = VOTES.get(leaf)?;
        let mut c = 0;
        while c < MAX_CLASSES {
            total[c] += votes[c] as u16;
            c += 1;
        }
        Some(())
    }
}

/// Classify the first `prefix` packets of `state`.
#[inline(always)]
fn classify(state: &FlowState, prefix: u32, trees: u32, s: *mut Scratch) -> Option<Verdict> {
    // SAFETY: `s` points at this CPU's scratch entry and nothing else holds a reference to it.
    let (x, tally) = unsafe { (&mut (*s).x, &mut (*s).tally) };
    let mut c = 0;
    while c < MAX_CLASSES {
        tally.votes[c] = 0;
        c += 1;
    }
    features(state, prefix as usize, x);
    predict(&Maps, trees as usize, x, tally)
}

#[classifier]
pub fn wiretell(ctx: TcContext) -> i32 {
    if track(&ctx).unwrap_or(false) { TC_ACT_SHOT } else { TC_ACT_PIPE }
}

/// Returns true when the packet must be dropped.
#[inline(always)]
fn track(ctx: &TcContext) -> Option<bool> {
    let s = SCRATCH.get_ptr_mut(0)?;
    let packet = read_packet(ctx, s)?;
    if !packet.is_https() {
        return None;
    }
    let settings = SETTINGS.get(0)?;
    let now = unsafe { bpf_ktime_get_ns() };

    let src_is_a = packet.src <= packet.dst;
    let (a, b) = if src_is_a { (packet.src, packet.dst) } else { (packet.dst, packet.src) };
    // SAFETY: see `classify`.
    let key = unsafe {
        (*s).key = Key { a, b, proto: packet.proto as u16 };
        &(*s).key
    };
    let opening = packet.flags & (SYN | ACK) == SYN;

    let slot = match FLOWS.get_ptr_mut(key) {
        // SAFETY: the pointer came from the map lookup just above.
        Some(p) if unsafe { fresh(&*p, now, opening, settings) } => p,
        _ => {
            // The model learned from openings, so a connection that was already open is left alone.
            // SAFETY: see `classify`.
            if !unsafe { opens(&packet, &(*s).ports) } {
                return None;
            }
            let from_server = packet.from_server();
            // Built in place, because a whole slot does not fit on the stack next to the rest.
            // SAFETY: a slot is plain integers, so all zeros is a valid value.
            unsafe {
                let new = &raw mut (*s).slot;
                core::ptr::write_bytes(new, 0, 1);
                (*new).seen_ns = now;
                (*new).client_is_a = (src_is_a != from_server) as u8;
                FLOWS.insert(key, &*new, 0).ok()?;
            }
            FLOWS.get_ptr_mut(key)?
        }
    };
    // SAFETY: map values stay valid for the whole program run.
    let slot = unsafe { &mut *slot };
    slot.seen_ns = now;

    if slot.decided == 0 {
        let up = src_is_a == (slot.client_is_a == 1);
        let stored = slot.state.push(now, packet.payload, up);
        let closing = packet.flags & (FIN | RST) != 0;
        if stored || closing {
            if let Some(needed) = answer_due(&slot.state, settings, closing) {
                // SAFETY: see `classify`.
                unsafe { (*s).needed = needed };
                // The verifier checks each program on its own, so splitting tracking from
                // inference keeps both well under its limit. A successful call never returns.
                let _ = unsafe { STAGES.tail_call(ctx, 0) };
            }
        }
    }
    Some(blocks(slot, settings))
}

/// Whether this packet can be the first of a connection.
#[inline(always)]
fn opens(packet: &Packet, header: &[u8; PORTS]) -> bool {
    if packet.proto == TCP {
        packet.flags & SYN != 0
    } else {
        // The first bit after the 8-byte UDP header marks the packets that open a QUIC connection.
        header[8] & 0x80 != 0
    }
}

#[inline(always)]
fn fresh(slot: &Slot, now: u64, opening: bool, settings: &Settings) -> bool {
    // An answered connection keeps its answer through a silence, or a blocked one would get free.
    let alive = slot.decided == 1 || now.saturating_sub(slot.seen_ns) <= settings.idle_ns;
    alive && !(opening && slot.state.len > 0)
}

#[inline(always)]
fn blocks(slot: &Slot, s: &Settings) -> bool {
    slot.decided == 1
        && slot.known == 1
        && s.block == slot.class as u32 + 1
        && slot.confidence as u32 >= s.block_confidence
}

/// Decide whether this packet calls for an answer, and how sure the model has to be.
#[inline(always)]
fn answer_due(state: &FlowState, settings: &Settings, closing: bool) -> Option<u32> {
    if state.len == 0 {
        return None;
    }
    // A full or closing flow is answered whatever the confidence.
    if closing || state.is_full() {
        return Some(0);
    }
    let mut i = 0;
    while i < MAX_EXITS {
        if (i as u32) < settings.exits && settings.exit_packets[i] == state.len {
            return Some(settings.exit_confidence[i]);
        }
        i += 1;
    }
    None
}

/// Second stage: run the model on the connection the first stage just updated.
#[classifier]
pub fn answer(_ctx: TcContext) -> i32 {
    if decide().unwrap_or(false) { TC_ACT_SHOT } else { TC_ACT_PIPE }
}

#[inline(always)]
fn decide() -> Option<bool> {
    let s = SCRATCH.get_ptr_mut(0)?;
    let settings = SETTINGS.get(0)?;
    // SAFETY: the first stage filled these on this CPU, and programs here cannot be preempted by
    // another run of themselves.
    let (key, needed) = unsafe { (&(*s).key, (*s).needed) };
    // SAFETY: map values stay valid for the whole program run.
    let slot = unsafe { &mut *FLOWS.get_ptr_mut(key)? };
    let len = slot.state.len;
    let v = classify(&slot.state, len, settings.trees, s)?;
    if (v.confidence as u32) < needed {
        return None;
    }
    slot.decided = 1;
    slot.class = v.class;
    slot.confidence = v.confidence;
    slot.known =
        (v.confidence as u32 >= settings.known && v.class as u32 + 1 != settings.other) as u8;
    if let Some(mut e) = EVENTS.reserve::<Event>(0) {
        let out = e.as_mut_ptr();
        // SAFETY: `out` is a reserved, correctly sized record, and every field is written.
        unsafe {
            (*out).key = *key;
            (*out).client_is_a = slot.client_is_a;
            (*out).class = v.class;
            (*out).known = slot.known;
            (*out).blocked = blocks(slot, settings) as u8;
            (*out).confidence = v.confidence;
            (*out).packets = len as u16;
            core::ptr::copy_nonoverlapping(&slot.state, &raw mut (*out).state, 1);
        }
        e.submit(0);
    }
    Some(blocks(slot, settings))
}

#[inline(always)]
fn read_packet(ctx: &TcContext, s: *mut Scratch) -> Option<Packet> {
    // SAFETY: see `classify`.
    let (link, ip, ports) = unsafe { (&mut (*s).link, &mut (*s).ip, &mut (*s).ports) };
    fetch(ctx, 0, link)?;
    let at = ip_offset(link)?;
    fetch(ctx, at, ip)?;
    let found = locate(ip)?;
    fetch(ctx, at + found.offset, ports)?;
    transport(ports, &found)
}

/// Fill `to` with packet bytes starting at `from`, padding with zeros if the packet ends first.
#[inline(always)]
fn fetch<const N: usize>(ctx: &TcContext, from: usize, to: &mut [u8; N]) -> Option<()> {
    to.fill(0);
    let left = ctx.len().checked_sub(from as u32)?;
    let len = if left > N as u32 { N as u32 } else { left };
    // Even an empty UDP packet has 8 bytes here. Also proves `len > 0` to the verifier.
    if len < 8 {
        return None;
    }
    load(ctx, from as u32, to.as_mut_ptr(), len)
}

/// Copy packet bytes. `to` must point at `len` writable bytes.
#[inline(always)]
fn load(ctx: &TcContext, from: u32, to: *mut u8, len: u32) -> Option<()> {
    // SAFETY: the verifier proves that `to` has room for `len` bytes before it loads the program.
    let failed = unsafe { bpf_skb_load_bytes(ctx.as_ptr().cast(), from, to.cast(), len) };
    (failed == 0).then_some(())
}

/// Test entry point: the packet body is a `FlowState`, the return value is its verdict.
///
/// Lets the agent push recorded flows through the exact kernel inference path and compare the
/// answers with Python. Never attached to an interface.
#[classifier]
pub fn check(ctx: TcContext) -> i32 {
    let run = || -> Option<i32> {
        let s = SCRATCH.get_ptr_mut(0)?;
        let settings = SETTINGS.get(0)?;
        // SAFETY: see `classify`. The state is plain integers, so any bytes are valid.
        let state = unsafe {
            let to = &raw mut (*s).slot.state;
            load(&ctx, 14, to.cast(), size_of::<FlowState>() as u32)?;
            &(*s).slot.state
        };
        let v = classify(state, MAX_PACKETS as u32, settings.trees, s)?;
        Some((v.class as i32) << 16 | v.confidence as i32)
    };
    run().unwrap_or(-1)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
