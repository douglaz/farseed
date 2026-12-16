//! Host-only fixture adapter. Mutations are reconcile-before-retry (`STA-5`): no mutation
//! response confirms anything. Only the fixture status contract reports an observed effect.

use super::*;
use crate::store::{OperationError, Storage, Store};

thread_local! {
    pub(crate) static COMMAND_INTENT_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static TERMINAL_RECORD_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeasuredCalls(BTreeMap<u64, Call>);

impl MeasuredCalls {
    pub fn get(&self, call: &u64) -> Option<&Call> {
        self.0.get(call).inspect(|_| {
            COMMAND_INTENT_VISITS.with(|count| count.set(count.get() + 1));
        })
    }

    pub fn values(&self) -> impl DoubleEndedIterator<Item = &Call> + ExactSizeIterator + Clone {
        self.iter().map(|(_, call)| call)
    }

    pub fn iter(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&u64, &Call)> + ExactSizeIterator + Clone {
        self.0.iter().inspect(|_| {
            COMMAND_INTENT_VISITS.with(|count| count.set(count.get() + 1));
        })
    }
}

impl std::ops::Index<&u64> for MeasuredCalls {
    type Output = Call;

    fn index(&self, call: &u64) -> &Self::Output {
        COMMAND_INTENT_VISITS.with(|count| count.set(count.get() + 1));
        &self.0[call]
    }
}

impl std::ops::Deref for MeasuredCalls {
    type Target = BTreeMap<u64, Call>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for MeasuredCalls {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// The terminal log in host tests counts each record an iterator or index reads.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(transparent)]
pub struct MeasuredTerminals(Vec<TerminalRecord>);

impl MeasuredTerminals {
    pub(super) fn push(&mut self, record: TerminalRecord) {
        self.0.push(record);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TerminalRecord> {
        self.0.iter().inspect(|_| {
            TERMINAL_RECORD_VISITS.with(|count| count.set(count.get() + 1));
        })
    }
}

impl std::ops::Index<usize> for MeasuredTerminals {
    type Output = TerminalRecord;

    fn index(&self, index: usize) -> &Self::Output {
        TERMINAL_RECORD_VISITS.with(|count| count.set(count.get() + 1));
        &self.0[index]
    }
}

#[derive(Default)]
pub struct Vendor {
    pub received: Vec<OperationIntent>,
    pub pause_before_send: bool,
    pub response: Option<Vec<u8>>,
}

impl Vendor {
    pub const RETRY_SAFETY: &str = "reconcile-before-retry";

    pub async fn run<S: Storage>(
        &mut self,
        store: &mut Store<S>,
        caller: Option<&str>,
        request: &Request,
    ) -> Result<u64, OperationError> {
        self.run_response(store, caller, request)
            .await
            .map(|(call, _)| call)
    }

    pub async fn run_response<S: Storage>(
        &mut self,
        store: &mut Store<S>,
        caller: Option<&str>,
        request: &Request,
    ) -> Result<(u64, Option<crate::redaction::Redacted>), OperationError> {
        store
            .check_bound_operation(caller, request)
            .map_err(OperationError::Policy)?;
        store
            .check_operation(request)
            .map_err(OperationError::Policy)?;
        let intent = store.operation(request).await?;
        let call = intent.call;
        if self.pause_before_send {
            std::future::pending::<()>().await;
        }
        self.received.push(intent);
        // A lost response has no record. The intent remains unresolved.
        let output = match &self.response {
            Some(body) => Some(
                store
                    .operation_response(call, body, &["/root_password"])
                    .await
                    .map_err(OperationError::Storage)?,
            ),
            None => None,
        };
        Ok((call, output))
    }

    pub async fn status<S: Storage>(
        &mut self,
        store: &mut Store<S>,
        caller: Option<&str>,
        request: &Request,
        operation: Operation,
        reports: Reports,
    ) -> Result<Vec<u64>, OperationError> {
        store
            .check_bound_operation(caller, request)
            .map_err(OperationError::Policy)?;
        let resource = store
            .dispatch()
            .check_request(request)
            .map_err(OperationError::Policy)?;
        assert_eq!(request.operation, Operation::Read);
        let observation = store.dispatch().observation(resource, operation, reports);
        self.run(store, caller, request).await?;
        store
            .operation_observation(observation)
            .await
            .map_err(OperationError::Storage)
    }
}

/// Arbitrary-byte stand-in, journaled against a fixture typed call; enables no untyped call.
pub async fn injected_response<S: Storage>(
    store: &mut Store<S>,
    call: u64,
    body: &[u8],
) -> Result<crate::redaction::Redacted, String> {
    store.operation_response(call, body, &[]).await
}

pub const ROOT_PASSWORD: &str = "fixture-root-password-ggw9!";
