//! Distroproof agent: claims test targets from the panel, runs the steps
//! the panel sends in a fresh, locked-down container per target, and
//! reports what happened as raw facts. Verdicts and explanations are made
//! on the panel. See README.md.

pub mod api;
pub mod archive;
pub mod config;
pub mod custom_image;
pub mod doctor;
pub mod elf;
pub mod executor;
pub mod guard;
pub mod journal;
pub mod oneshot;
pub mod sandbox;
pub mod stage;
pub mod telemetry;
pub mod timefmt;
pub mod version;
pub mod worker;

pub use distroproof_protocol as protocol;
