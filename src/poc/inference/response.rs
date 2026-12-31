//! Preserve the protection inventory until a machine response leaves the worker.
use std::cell::Cell;

thread_local! {
    static COMMAND_RESPONSES: Cell<usize> = const { Cell::new(0) };
}

/// Each caller owns its reservation. This holds no store writer over transport waits.
pub(crate) struct CommandResponse;
impl CommandResponse {
    pub(crate) fn reserve() -> Self {
        COMMAND_RESPONSES.set(
            COMMAND_RESPONSES
                .get()
                .checked_add(1)
                .expect("command response count"),
        );
        Self
    }
}
impl Drop for CommandResponse {
    fn drop(&mut self) {
        COMMAND_RESPONSES.set(COMMAND_RESPONSES.get() - 1);
    }
}
pub(crate) fn response_pending() -> bool {
    COMMAND_RESPONSES.get() != 0
}

/// The server's page shows words of its own for exactly this sentence (`www/ui/rented.js`).
pub(crate) const PROVIDER_ENTRY_PENDING: &str =
    "Provider account entry refused: command response pending; retry after it completes.";

/// No provider account is entered or asked while a machine's response may still arrive.
pub(crate) fn provider_entry_ready() -> Result<(), String> {
    if response_pending() {
        return Err(PROVIDER_ENTRY_PENDING.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_entry_waits_for_every_command_response() {
        assert_eq!(provider_entry_ready(), Ok(()));
        let first = CommandResponse::reserve();
        let second = CommandResponse::reserve();
        drop(first);
        assert_eq!(provider_entry_ready(), Err(PROVIDER_ENTRY_PENDING.into()));
        drop(second);
        assert_eq!(provider_entry_ready(), Ok(()));
    }
}
