//! The Unseenkey daemon.
//!
//! Holds the unlocked vault in memory and serves a loopback-only HTTP API for
//! the CLI, the desktop app and (from M1.4) the broker routes. This crate is a
//! library so the `usk` binary can run it in-process (`usk daemon run`) and so
//! tests can start it on an ephemeral port.
//!
//! Security properties enforced here (see `docs/04-threat-model.md`):
//! - INV-6: any request carrying browser-origin headers is rejected.
//! - INV-3: management routes require the per-session bearer token.
//! - Plaintext never appears in logs; only method, path and status are logged.
//!
//! `unsafe` is denied everywhere except the reviewed [`platform`] module, which
//! subscribes to OS session-lock and suspend notifications and seals the
//! stay-ready key to the signed-in user.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod api;
pub mod callers;
pub mod config;
pub mod guard;
pub mod keytest;
pub mod logging;
pub mod mcp;
pub mod oauth;
pub mod paths;
pub mod platform;
pub mod projects;
pub mod proxy;
pub mod ready;
pub mod server;
pub mod state;
pub mod token;

pub use config::{Config, DaemonConfig};
pub use paths::VaultPaths;
pub use server::{serve, serve_with, Running, ServeError, ServeOptions};
