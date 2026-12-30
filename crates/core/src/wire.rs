//! Fixed-layout types that cross the boundary between the kernel program and the agent.

use crate::flow::FlowState;
use crate::model::Verdict;
use crate::packet::Endpoint;

pub const MAX_EXITS: usize = 4;

/// Both directions of a connection share this key: `a` is always the smaller endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub a: Endpoint,
    pub b: Endpoint,
    pub proto: u16,
}

/// What the kernel remembers about one connection.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slot {
    pub state: FlowState,
    pub seen_ns: u64,
    /// 1 when endpoint `a` is the client.
    pub client_is_a: u8,
    pub decided: u8,
    pub class: u8,
    pub known: u8,
    pub confidence: u16,
    pub pad: u16,
}

/// Model settings the agent writes before attaching.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Settings {
    pub trees: u32,
    pub exits: u32,
    pub exit_packets: [u32; MAX_EXITS],
    pub exit_confidence: [u32; MAX_EXITS],
    pub known: u32,
    /// The class for apps not on the list, plus one. Zero when the model has none.
    pub other: u32,
    /// Class to drop, plus one. Zero means never drop anything.
    pub block: u32,
    /// Refuse to block until this confidence is reached.
    pub block_confidence: u32,
    pub idle_ns: u64,
}

/// Sent to the agent once per decision.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub key: Key,
    pub client_is_a: u8,
    pub class: u8,
    pub known: u8,
    pub blocked: u8,
    pub confidence: u16,
    pub packets: u16,
    pub state: FlowState,
}

impl Event {
    pub const fn verdict(&self) -> Verdict {
        Verdict { class: self.class, confidence: self.confidence }
    }
}
