//! farseed-relay: a self-hostable, authenticated WebSocket-to-TCP relay for the Farseed harness,
//! and its outbound reverse connector for machines behind NAT. See `docs/open-relay.md`.

pub mod agent;
pub mod auth;
pub mod config;
pub mod net;
pub mod server;
