//! Multi-Agent Time-Travel Debugger — core engine.
//!
//! Not a conversation log. An interception layer that sits between
//! agents and the outside world: causal ordering for concurrent
//! agents, a record/replay gateway for irreversible side effects,
//! content-addressed workspace snapshots, and an honest coverage map
//! of what was and was not observed.
//!
//! Built by Muse. Published at
//! https://github.com/Alen1115/multi-agent-time-travel-debugger

pub mod chaos;
pub mod clock;
pub mod coverage;
pub mod cow;
pub mod dag;
pub mod diff;
pub mod dpo;
pub mod dream;
pub mod effects;
pub mod exporter;
pub mod fingerprint;
pub mod identity;
pub mod mcp;
pub mod optimizer;
pub mod otel;
pub mod patch;
pub mod pgwire;
pub mod pins;
pub mod profiler;
pub mod progress;
pub mod proxy;
pub mod rediswire;
pub mod ring;
pub mod scheduler;
pub mod shield;
pub mod snapshot;
pub mod storage;
pub mod taint;
pub mod token;
pub mod txsandbox;
pub mod update;
pub mod util;
pub mod vclock;
