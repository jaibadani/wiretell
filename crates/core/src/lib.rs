//! The part of Wiretell that must behave identically everywhere.
//!
//! With default features off this crate is `no_std`, does not allocate and uses only integers, so
//! the same source compiles for the eBPF verifier, a normal server and WebAssembly.
#![cfg_attr(not(feature = "std"), no_std)]

pub mod flow;
pub mod model;
pub mod packet;
pub mod wire;

#[cfg(feature = "std")]
pub mod capture;
#[cfg(feature = "std")]
pub mod hello;
#[cfg(feature = "std")]
pub mod table;
