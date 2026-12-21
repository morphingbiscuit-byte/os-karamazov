//! Rust reader, verifier and scorer for Karamazov `.karamazovml` v1 models.
#![forbid(unsafe_code)]

pub mod drift;
pub mod features;
pub mod feedback;
pub mod forest;
pub mod model;
pub mod resource;
pub mod rng;
pub mod sha256;
pub mod sketch;
pub mod synth;
pub mod welford;

pub use model::{Header, LoadError, Model, Node, NUM_FEATURES};
pub use sha256::sha256;
pub use welford::Welford;
