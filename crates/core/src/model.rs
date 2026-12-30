//! A forest of small decision trees with integer thresholds.
//!
//! Storage is behind [`Nodes`] so the same walk runs over a slice on the server and in the browser,
//! and over eBPF maps in the kernel.

use crate::flow::N_FEATURES;

/// Largest number of apps a model can hold.
pub const MAX_CLASSES: usize = 64;
pub const MAX_TREES: usize = 24;
/// No tree is deeper than this, which gives the eBPF verifier a fixed bound.
pub const MAX_DEPTH: usize = 28;

/// Keeps a damaged model file from asking for gigabytes.
pub const MAX_NODES: u32 = 1 << 20;

const LEAF: u16 = u16::MAX;

/// A split goes to node `next` when `x[feature] <= threshold`, otherwise to `next + 1`. A leaf has
/// `feature == u16::MAX` and keeps the index of its votes in `next`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub threshold: i32,
    pub next: u32,
    pub feature: u16,
    pub pad: u16,
}

/// How strongly a leaf votes for each app, out of 255.
pub type Votes = [u8; MAX_CLASSES];

pub trait Nodes {
    fn node(&self, at: u32) -> Option<Node>;
    fn add_votes(&self, leaf: u32, total: &mut [u16; MAX_CLASSES]) -> Option<()>;
}

/// Working memory for one prediction. The kernel keeps it in a map, not on the stack.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Tally {
    pub votes: [u16; MAX_CLASSES],
    top: u32,
    best: u32,
    sum: u32,
}

impl Default for Tally {
    fn default() -> Self {
        Self { votes: [0; MAX_CLASSES], top: 0, best: 0, sum: 0 }
    }
}

impl Tally {
    /// Find the winner and its share of the votes. Ties go to the lower class.
    ///
    /// The running values go through volatile memory on purpose. Held in registers, each of the 64
    /// comparisons would double the paths the eBPF verifier has to follow, and it gives up after a
    /// million instructions. It does not track values stored in a map, so the paths merge again.
    #[inline(always)]
    fn verdict(&mut self) -> Option<Verdict> {
        use core::ptr::{read_volatile, write_volatile};
        let mut c = 0;
        // SAFETY: all pointers come from live, aligned fields of `self`.
        unsafe {
            write_volatile(&mut self.top, 0);
            write_volatile(&mut self.best, 0);
            write_volatile(&mut self.sum, 0);
            while c < MAX_CLASSES {
                let v = self.votes[c] as u32;
                write_volatile(&mut self.sum, read_volatile(&self.sum) + v);
                if v > read_volatile(&self.top) {
                    write_volatile(&mut self.top, v);
                    write_volatile(&mut self.best, c as u32);
                }
                c += 1;
            }
            let (top, sum) = (read_volatile(&self.top), read_volatile(&self.sum));
            if sum == 0 {
                return None;
            }
            let class = read_volatile(&self.best) as u8;
            Some(Verdict { class, confidence: (top * 1000 / sum) as u16 })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub class: u8,
    /// Share of the votes the winner received, in thousandths.
    pub confidence: u16,
}

/// Run every tree and add up the votes. Tree `t` starts at node `t`, and `tally` must be zeroed.
#[inline(always)]
pub fn predict<S: Nodes>(
    store: &S,
    trees: usize,
    x: &[i32; N_FEATURES],
    tally: &mut Tally,
) -> Option<Verdict> {
    let mut t = 0;
    while t < MAX_TREES && t < trees {
        let mut at = t as u32;
        let mut depth = 0;
        while depth <= MAX_DEPTH {
            let node = store.node(at)?;
            if node.feature == LEAF {
                store.add_votes(node.next, &mut tally.votes)?;
                break;
            }
            let f = node.feature as usize;
            if f >= N_FEATURES {
                return None;
            }
            at = node.next.wrapping_add((x[f] > node.threshold) as u32);
            depth += 1;
        }
        t += 1;
    }
    tally.verdict()
}

#[cfg(feature = "std")]
pub use owned::*;

#[cfg(feature = "std")]
mod owned {
    use super::*;
    use crate::flow::{FlowState, features};

    /// A model loaded from the `.wtm` file written by the Python exporter.
    ///
    /// Layout, little endian: magic `WTM2`, then `u32` tree, node, leaf, class and exit counts,
    /// the threshold for calling a flow known (`u32`, thousandths), exits as `(u32 packets, u32
    /// confidence)`, 101 `u32` calibration values, nodes, leaf votes, and class names each ending
    /// in a newline.
    #[derive(Clone, Debug)]
    pub struct Forest {
        pub trees: usize,
        pub nodes: Vec<Node>,
        pub votes: Vec<Votes>,
        pub classes: Vec<String>,
        /// Decide after this many packets if confidence reaches this many thousandths.
        pub exits: Vec<(u32, u16)>,
        /// Below this confidence the final answer is "unknown".
        pub known: u16,
        /// The class that stands for every app not on the list, if the model has one.
        pub other: Option<u8>,
        /// Entry `i` is the measured chance, in thousandths, that a vote share of `i`% is right.
        pub calibration: Vec<u16>,
    }

    impl Nodes for Forest {
        fn node(&self, at: u32) -> Option<Node> {
            self.nodes.get(at as usize).copied()
        }
        fn add_votes(&self, leaf: u32, total: &mut [u16; MAX_CLASSES]) -> Option<()> {
            let votes = self.votes.get(leaf as usize)?;
            total.iter_mut().zip(votes).for_each(|(t, &v)| *t += u16::from(v));
            Some(())
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Decision {
        pub verdict: Verdict,
        pub known: bool,
        /// Packets seen when the decision was made.
        pub packets: u32,
    }

    impl Forest {
        pub fn parse(b: &[u8]) -> Result<Self, &'static str> {
            let mut at = 4;
            let mut word = || -> Result<u32, &'static str> {
                let v = b.get(at..at + 4).ok_or("model file is cut short")?;
                at += 4;
                Ok(u32::from_le_bytes(v.try_into().expect("four bytes")))
            };
            if b.get(..4) != Some(b"WTM2") {
                return Err("not a Wiretell model");
            }
            let [trees, n_nodes, n_votes, n_classes, n_exits, known] =
                [word()?, word()?, word()?, word()?, word()?, word()?];
            if trees as usize > MAX_TREES
                || n_classes as usize > MAX_CLASSES
                || n_nodes > MAX_NODES
                || n_votes > MAX_NODES
                || n_exits > 30
                || trees > n_nodes
            {
                return Err("model is larger than this version supports");
            }
            let mut exits = Vec::new();
            for _ in 0..n_exits {
                exits.push((word()?, word()? as u16));
            }
            let calibration =
                (0..=100).map(|_| Ok(word()? as u16)).collect::<Result<Vec<_>, &str>>()?;
            let mut nodes = Vec::with_capacity(n_nodes as usize);
            for _ in 0..n_nodes {
                let (threshold, next, feature) = (word()? as i32, word()?, word()? as u16);
                nodes.push(Node { threshold, next, feature, pad: 0 });
            }
            let raw = b.get(at..).ok_or("model file is cut short")?;
            let size = n_votes as usize * MAX_CLASSES;
            let votes = raw
                .get(..size)
                .ok_or("model file is cut short")?
                .as_chunks::<MAX_CLASSES>()
                .0
                .to_vec();
            let names = std::str::from_utf8(&raw[size..]).map_err(|_| "bad app names")?;
            let classes: Vec<String> = names.lines().map(str::to_owned).collect();
            if classes.len() != n_classes as usize {
                return Err("wrong number of app names");
            }
            Ok(Self {
                other: classes.iter().position(|c| c == "other").map(|c| c as u8),
                trees: trees as usize,
                nodes,
                votes,
                classes,
                exits,
                known: known as u16,
                calibration,
            })
        }

        /// Chance that an answer with this vote share is right, both in thousandths.
        pub fn chance(&self, share: u16) -> u16 {
            let share = u32::from(share.min(1000));
            let (at, part) = ((share / 10) as usize, share % 10);
            let low = u32::from(self.calibration[at]);
            let high = u32::from(self.calibration[(at + 1).min(100)]);
            ((low * (10 - part) + high * part) / 10) as u16
        }

        /// Smallest vote share whose answers are right with at least this chance.
        pub fn share_for(&self, chance: u16) -> Option<u16> {
            (0..=1000).find(|&s| self.chance(s) >= chance)
        }
        pub fn predict(&self, x: &[i32; N_FEATURES]) -> Option<Verdict> {
            predict(self, self.trees, x, &mut Tally::default())
        }

        /// Answer as early as the exits allow. Returns `None` while more packets are needed.
        /// `ended` forces an answer from whatever was seen.
        pub fn decide(&self, s: &FlowState, ended: bool) -> Option<Decision> {
            let mut x = [0; N_FEATURES];
            for &(packets, needed) in &self.exits {
                if s.len < packets {
                    break;
                }
                features(s, packets as usize, &mut x);
                let verdict = self.predict(&x)?;
                if verdict.confidence >= needed {
                    return Some(self.settle(verdict, packets));
                }
            }
            if s.len == 0 || !(ended || s.is_full()) {
                return None;
            }
            features(s, s.len as usize, &mut x);
            let verdict = self.predict(&x)?;
            Some(self.settle(verdict, s.len))
        }

        fn settle(&self, verdict: Verdict, packets: u32) -> Decision {
            let known = verdict.confidence >= self.known && Some(verdict.class) != self.other;
            Decision { verdict, known, packets }
        }
    }
}
