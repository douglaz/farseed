pub(crate) mod check_batch;
pub mod completion;
pub mod connect;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "conversation turns are sent by the browser worker"
    )
)]
pub mod conversation;
pub mod devices;
pub mod files;
#[cfg(target_arch = "wasm32")]
pub(crate) mod health;
#[cfg(target_arch = "wasm32")]
pub(crate) mod held;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "the browser transport is not compiled on the host"
    )
)]
pub mod inference;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod key_renewal;
pub(crate) mod proposal;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "the provider adapter is driven by the dedicated browser worker"
    )
)]
pub mod provisioning;
pub(crate) mod question;
pub mod restore_points;
#[cfg(target_arch = "wasm32")]
pub(crate) mod rollback;
pub mod run;
pub(crate) mod standard_setup;
pub mod targets;
pub mod template;
#[cfg(target_arch = "wasm32")]
pub(crate) mod timings;
#[cfg(target_arch = "wasm32")]
pub(crate) mod web;

pub(crate) mod wait;

#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(dead_code, reason = "credit is driven by the browser worker")
)]
pub mod credit;
