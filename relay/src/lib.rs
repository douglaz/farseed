//! farseed-relay: a self-hostable, authenticated WebSocket-to-TCP relay for the Farseed harness,
//! and its outbound reverse connector for machines behind NAT. See `docs/open-relay.md`.

pub mod agent;
pub mod auth;
#[path = "../../src/bolt11.rs"]
mod bolt11;
pub mod config;
pub mod net;
mod paid;
/// The harness's own AUTH code. Including the file, rather than depending on the harness crate,
/// keeps the relay buildable without the pinned specification the harness compiles in.
#[path = "../../src/relay_auth.rs"]
pub mod relay_auth;
pub mod server;
