//! backdrill: restore CI for backups.
//!
//! Backing up is solved; proving recovery is not. backdrill restores real
//! snapshots on a schedule, checks that the data is usable, measures how
//! long it took, and records signed, hash-chained evidence an auditor can
//! verify without trusting backdrill's own dashboard.

pub mod anchor;
pub mod attest;
pub mod backend;
pub mod checks;
pub mod cleanpoint;
pub mod doctor;
pub mod drill;
pub mod evidence;
pub mod exec;
pub mod metrics;
pub mod policy;
pub mod rekor;
pub mod remote;
pub mod report;
pub mod select;
pub mod status;
pub mod tsa;
