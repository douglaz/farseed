use super::*;
use crate::credential::{LocalPassphrase, WrappingKey};
use crate::harness::{AppendRefusal, Entry, Journal};
use crate::store::{self, Fault, Kdf, MemoryStorage, OperationError, Salt, Store, block_on};

pub(crate) struct FixedKdf;
impl Kdf for FixedKdf {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([7; 32]))
    }
}

fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"fixture passphrase only".to_vec())
}

pub(crate) fn fresh() -> (MemoryStorage, Store<MemoryStorage>, u32) {
    let storage = MemoryStorage::default();
    let mut store = block_on(store::create(storage.clone(), &FixedKdf, pass())).unwrap();
    block_on(store.seed_backup(crate::allocation::Completion::Skipped)).unwrap();
    let mut entries = fixture_setup();
    entries[1].machine = "other".into();
    // Index 0 belongs to fixture; the extra attempt uses the returned third index.
    block_on(store.approve_setup(entries)).unwrap();
    for machine in ["fixture", "other"] {
        store.fixture_requirements(machine);
    }
    let extra = block_on(store.allocate(crate::allocation::Family::Machines)).unwrap();
    block_on(store.associate(Association {
        target: Target::AllocationIndex(extra.index),
        entry: "fixture".into(),
    }))
    .unwrap();
    block_on(store.associate(Association {
        target: Target::VendorMachine("vendor-7".into()),
        entry: "fixture".into(),
    }))
    .unwrap();
    (storage, store, extra.index)
}

pub(crate) fn reopen(storage: &MemoryStorage, _extra_index: u32) -> Store<MemoryStorage> {
    block_on(store::unlock(
        MemoryStorage::with_files(storage.files()),
        &FixedKdf,
        pass(),
    ))
    .unwrap()
}

fn bind_entries(store: &mut Store<MemoryStorage>) {
    for machine in ["fixture", "other"] {
        if store.dispatch().approved_entries[machine].class.is_none() {
            block_on(store.answer_class(machine.into(), ClassAnswer::No)).unwrap();
        }
        if !store.sessions().iter().any(|s| {
            s["session_state"] != "ended"
                && s["bound_set"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m == machine)
        }) {
            block_on(store.admit_fixture(machine)).unwrap();
        }
    }
}

pub(crate) fn bound_fresh() -> (MemoryStorage, Store<MemoryStorage>, u32) {
    let (storage, mut store, extra) = fresh();
    bind_entries(&mut store);
    (storage, store, extra)
}

fn bound_reopen(storage: &MemoryStorage, extra: u32) -> Store<MemoryStorage> {
    let mut store = reopen(storage, extra);
    bind_entries(&mut store);
    store
}

pub(crate) fn bound_request(
    store: &Store<MemoryStorage>,
    operation: Operation,
    machine: &str,
) -> Request {
    let caller = store
        .sessions()
        .into_iter()
        .find(|s| s["bound_set"][0] == machine)
        .expect("fixture has a live binding")["identity"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut request = request(operation);
    request.target = Target::Entry(machine.into());
    request.session = caller;
    approve(&mut request, Resource::Entry(machine.into()));
    request
}

pub(crate) fn request(operation: Operation) -> Request {
    let facts = Facts {
        arguments: BTreeMap::from([("size".into(), "small".into())]),
        cost_bound: 12,
        bundle_commit: crate::SPEC_COMMIT.into(),
    };
    let target = Target::Entry("fixture".into());
    let approved = OperationApproval {
        receipt_binding: None,
        restated_modes: Vec::new(),
        resource: Resource::Entry("fixture".into()),
        target: target.clone(),
        operation,
        session: "session-1".into(),
        requester: Requester::Session,
        facts: facts.clone(),
    };
    Request {
        receipt_binding: None,
        target,
        operation,
        session: "session-1".into(),
        requester: Requester::Session,
        read_route: None,
        facts,
        approved: Some(approved),
    }
}

fn approve(request: &mut Request, resource: Resource) {
    request.approved = Some(OperationApproval {
        receipt_binding: None,
        restated_modes: Vec::new(),
        resource,
        target: request.target.clone(),
        operation: request.operation,
        session: request.session.clone(),
        requester: request.requester,
        facts: request.facts.clone(),
    });
}

fn choice(calls: &[u64], continuation: Continuation) -> Disposition {
    Disposition {
        machine: "fixture".into(),
        calls: calls.to_vec(),
        continuation,
        uncertainty: "effect not established".into(),
    }
}

fn command() -> Entry {
    Entry {
        provenance: None,
        machine: "fixture".into(),
        command: b"true".to_vec(),
    }
}
fn pin() -> Approval {
    Approval::HarnessPin {
        machine: "fixture".into(),
        fingerprint: "SHA256:fixture".into(),
    }
}

fn command_refused(store: &mut Store<MemoryStorage>, refusal: Option<DispatchRefusal>) {
    let expected = refusal.map_or(Ok(()), |refusal| Err(AppendRefusal::Policy(refusal)));
    assert_eq!(block_on(store.check("fixture")), expected);
    if expected.is_err() {
        let before = store.records();
        assert_eq!(
            block_on(store.append(&command(), &pin())),
            expected.map(|()| 0)
        );
        assert_eq!(store.records(), before);
    }
}

const CHOICES: [Continuation; 4] = [
    Continuation::DestructiveReinstall,
    Continuation::Abandonment,
    Continuation::AsIfDone,
    Continuation::AsIfNotDone,
];

#[test]
fn poc_typed_record_before_send_survives_every_kill_boundary() {
    let (storage, _, extra_index) = bound_fresh();
    let files = storage.files();
    for at in 1..=4 {
        let storage = MemoryStorage::with_files(files.clone());
        let mut store = bound_reopen(&storage, extra_index);
        // Reopen's storage is a new worker; fault the exact storage it owns.
        let active = store.storage().clone();
        active.fault(Fault::Die(at));
        let mut vendor = fixture::Vendor::default();
        let call = store.records().end;
        let request = bound_request(&store, Operation::Create, "fixture");
        let result = block_on(vendor.run(&mut store, Some(&request.session), &request));
        if at != 4 {
            assert!(
                matches!(result, Err(OperationError::Storage(_))),
                "killed typed append must fail at storage"
            );
        }
        assert_eq!(result.is_ok(), at == 4);
        drop(store);
        let replayed = bound_reopen(&active, extra_index);
        assert_eq!(replayed.records(), 0..call + u64::from(at == 4));
        assert_eq!(replayed.dispatch().typed_calls.len(), usize::from(at == 4));
        if at == 4 {
            let recorded = &replayed.dispatch().typed_calls[&call];
            assert_eq!(recorded.state, CallState::Unresolved);
            assert_eq!(recorded.intent.approved, request.approved.unwrap());
            assert_eq!(
                vendor.received.as_slice(),
                std::slice::from_ref(&recorded.intent)
            );
        } else {
            assert!(
                vendor.received.is_empty(),
                "no send before committed intent at kill {at}"
            );
        }
    }
    // Kill the actual request future at the record/send boundary after a successful append.
    let (_, mut store, extra_index) = bound_fresh();
    let active = store.storage().clone();
    let mut vendor = fixture::Vendor {
        pause_before_send: true,
        ..Default::default()
    };
    let call = store.records().end;
    let request = bound_request(&store, Operation::Create, "fixture");
    {
        use std::future::Future;
        let mut run = std::pin::pin!(vendor.run(&mut store, Some(&request.session), &request));
        assert!(
            run.as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
    }
    drop(store);
    let replayed = bound_reopen(&active, extra_index);
    assert_eq!(
        replayed.dispatch().typed_calls[&call].state,
        CallState::Unresolved
    );
    assert_eq!(
        replayed.dispatch().typed_calls[&call].intent.approved,
        request.approved.unwrap()
    );
    assert!(
        vendor.received.is_empty(),
        "worker gone between record and send"
    );
}

#[test]
fn lost_create_new_call_session_route_and_index_are_refused_after_replay() {
    let (storage, mut store, extra_index) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    assert_eq!(fixture::Vendor::RETRY_SAFETY, "reconcile-before-retry");
    let active_request = bound_request(&store, Operation::Create, "fixture");
    let call =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    assert_eq!(
        vendor.received[0],
        store.dispatch().typed_calls[&call].intent
    );
    for store in [&mut store, &mut bound_reopen(&storage, extra_index)] {
        assert_eq!(
            store.dispatch().typed_calls[&call].state,
            CallState::Unresolved
        );
        let before = store.storage().files();
        for requester in [
            Requester::Session,
            Requester::Operator,
            Requester::HarnessFlow,
        ] {
            for target in [
                Target::Entry("fixture".into()),
                Target::AllocationIndex(0),
                Target::AllocationIndex(extra_index),
                Target::VendorMachine("vendor-7".into()),
            ] {
                let mut next = request(Operation::Create);
                next.target = target;
                next.session = "successor-session".into();
                next.requester = requester;
                approve(&mut next, Resource::Entry("fixture".into()));
                let expected = RequestRefusal::Barrier { calls: vec![call] };
                assert_eq!(store.check_operation(&next), Err(expected.clone()));
                assert_eq!(
                    block_on(store.operation(&next)),
                    Err(OperationError::Policy(expected))
                );
            }
        }
        assert_eq!(
            store.storage().files(),
            before,
            "every refusal journals nothing"
        );
        let mut other = bound_request(store, Operation::Create, "other");
        other.target = Target::Entry("other".into());
        approve(&mut other, Resource::Entry("other".into()));
        assert!(block_on(vendor.run(store, Some(&other.session), &other)).is_ok());
    }
    // Every actual requester route above shares this check.
}

#[test]
fn an_entry_target_associates_only_with_its_own_entry() {
    let (_, mut store, _) = fresh();
    assert_eq!(
        block_on(store.associate(Association {
            target: Target::Entry("stray".into()),
            entry: "fixture".into(),
        })),
        Err("only allocation indices and vendor ids can be associated".into())
    );
    assert_eq!(
        store.dispatch().resolve(&Target::Entry("stray".into())),
        None
    );
}

#[test]
fn approved_facts_are_required_and_are_exactly_what_the_fixture_receives() {
    let (_, mut store, _) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    let before = store.storage().files();
    let mut changed = bound_request(&store, Operation::Create, "fixture");
    changed.facts.cost_bound += 1;
    assert_eq!(
        block_on(vendor.run(&mut store, Some(&changed.session), &changed)),
        Err(OperationError::Policy(RequestRefusal::Facts))
    );
    changed.approved = None;
    assert_eq!(
        block_on(vendor.run(&mut store, Some(&changed.session), &changed)),
        Err(OperationError::Policy(RequestRefusal::Facts))
    );
    changed.target = Target::AllocationIndex(999);
    assert_eq!(
        block_on(vendor.run(&mut store, Some(&changed.session), &changed)),
        Err(OperationError::Policy(RequestRefusal::Unmapped))
    );
    assert_eq!(store.storage().files(), before);
    assert!(vendor.received.is_empty());
    let active_request = bound_request(&store, Operation::Create, "fixture");
    let call =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    assert_eq!(
        vendor.received[0],
        store.dispatch().typed_calls[&call].intent
    );
    assert_eq!(vendor.received[0].facts, vendor.received[0].approved.facts);
}

#[test]
fn status_reads_pass_and_failed_observation_append_keeps_barrier() {
    for operation in [Operation::Create, Operation::Reset, Operation::Reinstall] {
        let (_, mut store, extra_index) = bound_fresh();
        let mut vendor = fixture::Vendor::default();
        let active_request = bound_request(&store, operation, "fixture");
        let call = block_on(vendor.run(&mut store, Some(&active_request.session), &active_request))
            .unwrap();
        assert!(store.check_operation(&request(Operation::Read)).is_ok());
        let read = bound_request(&store, Operation::Read, "fixture");
        block_on(vendor.status(
            &mut store,
            Some(&read.session),
            &read,
            operation,
            Reports::Ended,
        ))
        .unwrap();
        assert_eq!(
            store.dispatch().typed_calls[&call].state,
            CallState::Unresolved
        );
        let snapshot = store.storage().files();
        for (fault, landed) in [(Fault::Fail(3), false), (Fault::LandThenFail(3), true)] {
            let mut worker =
                bound_reopen(&MemoryStorage::with_files(snapshot.clone()), extra_index);
            let storage = worker.storage().clone();
            let read = worker.dispatch().observation(
                Resource::Entry("fixture".into()),
                operation,
                Reports::Confirmed,
            );
            storage.fault(fault);
            assert!(block_on(worker.operation_observation(read)).is_err());
            assert_eq!(
                worker.dispatch().typed_calls[&call].state,
                CallState::Unresolved
            );
            assert_eq!(
                worker.check_operation(&request(operation)),
                Err(RequestRefusal::Barrier { calls: vec![call] })
            );
            let why = if landed {
                "move: landed, then reported failure"
            } else {
                "move: made to fail"
            };
            assert_eq!(
                block_on(worker.operation(&request(Operation::Read))),
                Err(OperationError::Storage(format!(
                    "an earlier append failed ({why}), so none follows until the worker restarts"
                ))),
                "failed-append latch"
            );
            let replayed = bound_reopen(&storage, extra_index);
            assert_eq!(
                replayed.dispatch().typed_calls[&call].state == CallState::Unresolved,
                !landed
            );
        }
    }
}

#[test]
fn reset_and_reinstall_stop_commands_at_check_and_append_until_confirmation() {
    for operation in [Operation::Reset, Operation::Reinstall, Operation::Destroy] {
        let (_, mut store, _) = fresh();
        let intent = block_on(store.operation(&request(operation))).unwrap();
        let call = intent.call;
        let before = store.storage().files();
        command_refused(
            &mut store,
            Some(DispatchRefusal::TypedBarrier {
                calls: vec![intent],
            }),
        );
        assert!(
            matches!(block_on(store.check("fixture")), Err(AppendRefusal::Policy(DispatchRefusal::TypedBarrier { calls })) if calls[0].call == call)
        );
        assert_eq!(store.storage().files(), before);
        let read = store.dispatch().observation(
            Resource::Entry("fixture".into()),
            operation,
            Reports::Confirmed,
        );
        assert_eq!(block_on(store.operation_observation(read)).unwrap(), [call]);
        command_refused(&mut store, None);
        assert!(block_on(store.append(&command(), &pin())).is_ok());
    }
}

#[test]
fn disposition_matrix_reads_and_commands_in_core_store_and_replay() {
    for operation in [
        Operation::Create,
        Operation::Reset,
        Operation::Reinstall,
        Operation::Destroy,
        Operation::Exec,
    ] {
        for continuation in CHOICES {
            let (storage, mut store, extra_index) = bound_fresh();
            let call = if operation == Operation::Exec {
                block_on(store.append(&command(), &pin())).unwrap()
            } else {
                block_on(store.operation(&request(operation))).unwrap().call
            };
            block_on(store.dispose(choice(&[call], continuation))).unwrap();
            for store in [&mut store, &mut bound_reopen(&storage, extra_index)] {
                let standing = store.dispatch().standing["fixture"].clone();
                command_refused(
                    store,
                    continuation
                        .destructive()
                        .then_some(DispatchRefusal::Disposition(DestructiveDisposition {
                            disposition: standing.number,
                            continuation,
                        })),
                );
                for requester in [
                    Requester::Session,
                    Requester::Operator,
                    Requester::HarnessFlow,
                ] {
                    let mut worker = bound_reopen(store.storage(), extra_index);
                    let mut entry = command();
                    entry.provenance = Some(CommandProvenance {
                        target: Target::AllocationIndex(0),
                        session: Some("session-2".into()),
                        requester,
                    });
                    let before = worker.storage().files();
                    let expected = Err(AppendRefusal::Policy(DispatchRefusal::Disposition(
                        DestructiveDisposition {
                            disposition: standing.number,
                            continuation,
                        },
                    )));
                    if continuation.destructive() {
                        assert_eq!(block_on(worker.check(&entry.machine)), expected);
                        assert_eq!(
                            block_on(worker.append(&entry, &pin())),
                            expected.map(|()| 0)
                        );
                        assert_eq!(worker.storage().files(), before);
                    } else {
                        assert_eq!(block_on(worker.check(&entry.machine)), Ok(()));
                        let id = block_on(worker.append(&entry, &pin())).unwrap();
                        assert_eq!(
                            worker.dispatch().calls[&id].intent.provenance,
                            entry.provenance
                        );
                    }
                }
                let mut vendor = fixture::Vendor::default();
                let read = bound_request(store, Operation::Read, "fixture");
                block_on(vendor.status(
                    store,
                    Some(&read.session),
                    &read,
                    operation,
                    Reports::Unknown,
                ))
                .unwrap();
                // Exercise the real inference journal and transport in every matrix row.
                {
                    use crate::store::inference::tests::{Fake, infer};
                    if !store.sessions().iter().any(|s| {
                        s["bound_set"]
                            .as_array()
                            .unwrap()
                            .contains(&serde_json::json!("fixture"))
                    }) {
                        block_on(store.admit_fixture("fixture")).unwrap();
                    }
                    block_on(store.set_inference_account(
                        crate::credential::InferenceAccountCredential::new(
                            b"matrix-account-private".to_vec(),
                        ),
                    ))
                    .unwrap();
                    let mut transport = Fake::default();
                    let reply = infer(store, &mut transport);
                    assert_eq!(reply["finished"], true, "{reply}");
                    assert!(transport.seen.iter().any(|r| r.0 == "/completion"));
                }
                assert_eq!(store.dispatch().standing["fixture"], standing);
                command_refused(
                    store,
                    continuation
                        .destructive()
                        .then_some(DispatchRefusal::Disposition(DestructiveDisposition {
                            disposition: standing.number,
                            continuation,
                        })),
                );
                let expected = if operation == Operation::Exec {
                    vec![store.dispatch().calls[&call].intent.clone()]
                } else {
                    vec![]
                };
                assert_eq!(
                    block_on(store.collectable("fixture")).unwrap(),
                    expected,
                    "collection must include the disposed command and no typed call"
                );
                for intent in expected {
                    let evidence = crate::jobs::Evidence {
                        call: intent.call,
                        job: intent.job.unwrap(),
                        record: crate::jobs::Record::Present {
                            machine: hex::encode(&intent.machine),
                            command: intent.command,
                            boot: "fixture-boot".into(),
                            current_boot: "fixture-boot".into(),
                            pid: 7,
                            alive: false,
                            exit_status: Some(0),
                            stdout: String::new(),
                            stderr: String::new(),
                        },
                    };
                    let report = block_on(store.job_evidence(&evidence)).unwrap();
                    assert!(report.number.is_some());
                    assert_eq!(store.dispatch().jobs.last().unwrap(), &report);
                }
                assert_eq!(store.dispatch().standing["fixture"], standing);
                command_refused(
                    store,
                    continuation
                        .destructive()
                        .then_some(DispatchRefusal::Disposition(DestructiveDisposition {
                            disposition: standing.number,
                            continuation,
                        })),
                );
                // The pinned SSH attempt is exercised by the browser cases.
                if !continuation.destructive() {
                    let mut command_worker = bound_reopen(store.storage(), extra_index);
                    assert!(
                        block_on(command_worker.append(&command(), &pin())).is_ok(),
                        "continuing choice dispatches a new command"
                    );
                    assert!(
                        matches!(&standing.report, DispositionReport::Accepted { assumption: Some(Assumption { continuation: recorded, outcome: Unknown::Unknown }), .. } if *recorded == continuation)
                    );
                    if operation.mutation() {
                        assert!(
                            block_on(store.operation(&request(operation))).is_ok(),
                            "explicit reissue"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn continuation_reach_permissions_and_durable_end() {
    for continuation in [
        Continuation::DestructiveReinstall,
        Continuation::Abandonment,
    ] {
        let (_, mut initial, extra_index) = fresh();
        let call = block_on(initial.operation(&request(Operation::Reset)))
            .unwrap()
            .call;
        block_on(initial.dispose(choice(&[call], continuation))).unwrap();
        let saved = initial.storage().files();
        let permitted = if continuation == Continuation::Abandonment {
            Operation::Destroy
        } else {
            Operation::Reinstall
        };
        for operation in [
            Operation::Create,
            Operation::Reset,
            Operation::Reinstall,
            Operation::Destroy,
        ] {
            let mut r = request(operation);
            r.requester = Requester::HarnessFlow;
            approve(&mut r, Resource::Entry("fixture".into()));
            assert_eq!(
                initial.check_operation(&r),
                if operation == permitted {
                    Ok(())
                } else {
                    Err(RequestRefusal::Continuation {
                        in_force: DestructiveDisposition {
                            disposition: initial.dispatch().standing["fixture"].number,
                            continuation,
                        },
                    })
                }
            );
        }
        assert_eq!(
            initial.check_operation(&request(Operation::Destroy)),
            Err(RequestRefusal::Continuation {
                in_force: DestructiveDisposition {
                    disposition: initial.dispatch().standing["fixture"].number,
                    continuation,
                }
            }),
            "session destroy is not abandonment flow"
        );
        assert!(initial.dispatch().check_command("other").is_ok());
        let mut r = request(permitted);
        r.requester = Requester::HarnessFlow;
        approve(&mut r, Resource::Entry("fixture".into()));
        let mut failing = reopen(&MemoryStorage::with_files(saved.clone()), extra_index);
        let storage = failing.storage().clone();
        storage.fault(Fault::Fail(3));
        assert_eq!(
            block_on(failing.operation(&r)),
            Err(OperationError::Storage("move: made to fail".into()))
        );
        assert!(failing.dispatch().standing.contains_key("fixture"));
        assert!(
            reopen(&storage, extra_index)
                .dispatch()
                .standing
                .contains_key("fixture")
        );
        let mut store = reopen(&MemoryStorage::with_files(saved), extra_index);
        let intent = block_on(store.operation(&r)).unwrap();
        for store in [&store, &reopen(store.storage(), extra_index)] {
            assert!(!store.dispatch().standing.contains_key("fixture"));
            assert_eq!(
                store.check_operation(&r),
                Err(RequestRefusal::Barrier {
                    calls: vec![intent.call]
                })
            );
            assert_eq!(
                store.dispatch().check_command("fixture"),
                Err(DispatchRefusal::TypedBarrier {
                    calls: vec![intent.clone()]
                })
            );
            for operation in [
                Operation::Create,
                Operation::Reset,
                Operation::Reinstall,
                Operation::Destroy,
            ] {
                assert_eq!(
                    store.check_operation(&request(operation)),
                    Err(RequestRefusal::Barrier {
                        calls: vec![intent.call]
                    })
                );
            }
            assert_eq!(
                store.dispatch().current_installations["fixture"],
                u64::from(permitted == Operation::Reinstall)
            );
        }
    }
}

#[test]
fn replacements_drop_calls_permanently_and_later_evidence_keeps_unknown_outcome() {
    let (_, mut store, extra_index) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    let active_request = bound_request(&store, Operation::Create, "fixture");
    let create =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    let exec = block_on(store.append(&command(), &pin())).unwrap();
    let first =
        block_on(store.dispose(choice(&[create, exec], Continuation::DestructiveReinstall)))
            .unwrap();
    let DispositionReport::Accepted { number: first, .. } = first else {
        panic!()
    };
    let replacement = block_on(store.dispose(choice(&[exec], Continuation::Abandonment))).unwrap();
    assert!(
        matches!(replacement, DispositionReport::Accepted { replaces: Some(n), ref dropped, .. } if n == first && dropped == &[create])
    );
    let observation = store.dispatch().observation(
        Resource::Entry("fixture".into()),
        Operation::Create,
        Reports::Confirmed,
    );
    assert!(
        block_on(store.operation_observation(observation))
            .unwrap()
            .is_empty()
    );
    let mut replayed = bound_reopen(store.storage(), extra_index);
    for store in [&mut store, &mut replayed] {
        let before = store.storage().files();
        let refusal = block_on(store.dispose(choice(&[create], Continuation::AsIfDone))).unwrap();
        assert!(
            matches!(refusal, DispositionReport::Refused { ref issues, .. } if issues[0].settled_by == Some(first) && issues[0].settling_record.is_some())
        );
        assert_eq!(store.storage().files(), before);
        assert!(
            matches!(store.dispatch().typed_calls[&create].state, CallState::Disposed { disposition, outcome: Unknown::Unknown } if disposition == first)
        );
        assert_eq!(store.dispatch().observations.len(), 1);
        assert_eq!(
            store.dispatch().standing["fixture"]
                .disposition
                .continuation,
            Continuation::Abandonment
        );
        assert_eq!(
            store.check_operation(&request(Operation::Reinstall)),
            Err(RequestRefusal::Continuation {
                in_force: DestructiveDisposition {
                    disposition: store.dispatch().standing["fixture"].number,
                    continuation: Continuation::Abandonment,
                }
            })
        );
        assert!(
            matches!(&store.dispatch().standing["fixture"].report, DispositionReport::Accepted { dropped, .. } if dropped == &[create])
        );
    }
}

#[test]
fn partial_disposition_keeps_abandonment_flow_barred_until_every_call_is_disposed() {
    let (_, mut store, extra_index) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    let active_request = bound_request(&store, Operation::Create, "fixture");
    let create =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    let exec = block_on(store.append(&command(), &pin())).unwrap();
    block_on(store.dispose(choice(&[create], Continuation::Abandonment))).unwrap();
    let mut destroy = request(Operation::Destroy);
    destroy.requester = Requester::HarnessFlow;
    approve(&mut destroy, Resource::Entry("fixture".into()));
    assert_eq!(
        store.check_operation(&destroy),
        Err(RequestRefusal::Barrier { calls: vec![exec] })
    );
    block_on(store.dispose(choice(&[create, exec], Continuation::Abandonment))).unwrap();
    assert_eq!(
        store.check_operation(&request(Operation::Destroy)),
        Err(RequestRefusal::Continuation {
            in_force: DestructiveDisposition {
                disposition: store.dispatch().standing["fixture"].number,
                continuation: Continuation::Abandonment,
            }
        })
    );
    let intent = block_on(store.operation(&destroy)).unwrap();
    for store in [&store, &bound_reopen(store.storage(), extra_index)] {
        assert!(!store.dispatch().standing.contains_key("fixture"));
        assert_eq!(
            store.check_operation(&request(Operation::Destroy)),
            Err(RequestRefusal::Barrier {
                calls: vec![intent.call]
            })
        );
    }
}

#[test]
fn a_session_approval_cannot_stand_for_the_abandonment_flow() {
    let (_, mut store, _) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    let active_request = bound_request(&store, Operation::Create, "fixture");
    let create =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    block_on(store.dispose(choice(&[create], Continuation::Abandonment))).unwrap();
    let before = store.storage().files();
    let mut relabelled = bound_request(&store, Operation::Destroy, "fixture");
    relabelled.requester = Requester::HarnessFlow;
    assert_eq!(
        store.check_operation(&relabelled),
        Err(RequestRefusal::Facts)
    );
    assert_eq!(
        block_on(store.operation(&relabelled)),
        Err(OperationError::Policy(RequestRefusal::Facts))
    );
    assert_eq!(store.storage().files(), before);
    assert!(store.dispatch().standing.contains_key("fixture"));
    approve(&mut relabelled, Resource::Entry("fixture".into()));
    assert_eq!(store.check_operation(&relabelled), Ok(()));
    // Replay holds the recorded intent to the same approval.
    let mut replayed = store.dispatch().clone();
    let mut intent = replayed.prepare(99, &relabelled).unwrap();
    intent.approved.requester = Requester::Session;
    assert_eq!(
        replayed.operation_intent(99, intent),
        Err("intent differs from its approval".into())
    );
    assert!(replayed.standing.contains_key("fixture"));
}

#[test]
fn delayed_status_cannot_settle_a_later_reissue() {
    let (_, mut store, _) = fresh();
    let first = block_on(store.operation(&request(Operation::Create)))
        .unwrap()
        .call;
    let delayed = store.dispatch().observation(
        Resource::Entry("fixture".into()),
        Operation::Create,
        Reports::Confirmed,
    );
    block_on(store.dispose(choice(&[first], Continuation::AsIfNotDone))).unwrap();
    let next = block_on(store.operation(&request(Operation::Create)))
        .unwrap()
        .call;
    assert!(
        block_on(store.operation_observation(delayed))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.dispatch().typed_calls[&next].state,
        CallState::Unresolved
    );
    assert!(store.dispatch().standing.contains_key("fixture"));
}

#[test]
fn typed_disposition_naming_refusals_and_invalid_replayed_replacements_are_reported() {
    let (_, mut store, extra_index) = fresh();
    let call = block_on(store.operation(&request(Operation::Reset)))
        .unwrap()
        .call;
    let before = store.storage().files();
    for mut invalid in [
        choice(&[], Continuation::Abandonment),
        choice(&[999], Continuation::Abandonment),
        choice(&[call], Continuation::Abandonment),
    ] {
        if invalid.calls == [call] {
            invalid.machine = "other".into();
        }
        let resource = Resource::Entry(invalid.machine.clone());
        let unresolved_now = store.dispatch().unresolved(&resource);
        let report = block_on(store.dispose(invalid)).unwrap();
        let DispositionReport::Refused { unresolved, .. } = report else {
            panic!("must refuse naming")
        };
        assert_eq!(unresolved, unresolved_now);
        assert_eq!(store.storage().files(), before);
    }
    // An authenticated historical record that the live naming test refuses ends nothing.
    let mut wrong_resource = choice(&[call], Continuation::Abandonment);
    wrong_resource.machine = "other".into();
    block_on(store.dispatch_fixture_record(store::Event::Disposition(wrong_resource))).unwrap();
    for store in [&store, &reopen(store.storage(), extra_index)] {
        assert_eq!(
            store.dispatch().typed_calls[&call].state,
            CallState::Unresolved
        );
        assert!(store.dispatch().standing.is_empty());
        assert!(matches!(
            store.dispatch().dispositions[0].report,
            DispositionReport::Refused { .. }
        ));
        assert_eq!(
            store.check_operation(&request(Operation::Reset)),
            Err(RequestRefusal::Barrier { calls: vec![call] })
        );
        assert!(store.dispatch().check_command("other").is_ok());
    }
    let observation = store.dispatch().observation(
        Resource::Entry("fixture".into()),
        Operation::Reset,
        Reports::Confirmed,
    );
    block_on(store.operation_observation(observation)).unwrap();
    let next = block_on(store.operation(&request(Operation::Reset)))
        .unwrap()
        .call;
    let before = store.storage().files();
    let report = block_on(store.dispose(choice(&[call], Continuation::Abandonment))).unwrap();
    assert!(
        matches!(report, DispositionReport::Refused { ref issues, ref unresolved }
        if matches!(issues[0].settling_record, Some(SettlingRecord::Observation(_))) && unresolved == &[next])
    );
    assert_eq!(store.storage().files(), before);
    block_on(store.dispose(choice(&[next], Continuation::AsIfDone))).unwrap();
    // Naming the already confirmed older call is not the replacement exception.
    block_on(
        store.dispatch_fixture_record(store::Event::Disposition(choice(
            &[call, next],
            Continuation::Abandonment,
        ))),
    )
    .unwrap();
    let replayed = reopen(store.storage(), extra_index);
    assert_eq!(
        replayed.dispatch().standing["fixture"]
            .disposition
            .continuation,
        Continuation::AsIfDone
    );
    assert!(matches!(
        replayed.dispatch().dispositions.last().unwrap().report,
        DispositionReport::Refused { .. }
    ));
    assert!(replayed.dispatch().check_command("fixture").is_ok());
}

#[test]
fn later_confirming_fixture_evidence_is_journaled_without_removing_the_standing_choice() {
    let (_, mut store, extra_index) = bound_fresh();
    let mut vendor = fixture::Vendor::default();
    let active_request = bound_request(&store, Operation::Reset, "fixture");
    let call =
        block_on(vendor.run(&mut store, Some(&active_request.session), &active_request)).unwrap();
    block_on(store.dispose(choice(&[call], Continuation::Abandonment))).unwrap();
    let standing = store.dispatch().standing["fixture"].clone();
    let read = bound_request(&store, Operation::Read, "fixture");
    assert!(
        block_on(vendor.status(
            &mut store,
            Some(&read.session),
            &read,
            Operation::Reset,
            Reports::Confirmed
        ))
        .unwrap()
        .is_empty()
    );
    for store in [&store, &bound_reopen(store.storage(), extra_index)] {
        assert_eq!(store.dispatch().standing["fixture"], standing);
        assert_eq!(
            store.dispatch().observations[0].observation.reports,
            Reports::Confirmed
        );
        assert!(matches!(
            store.dispatch().typed_calls[&call].state,
            CallState::Disposed {
                outcome: Unknown::Unknown,
                ..
            }
        ));
    }
}

#[test]
fn inspection_reports_typed_records_drops_assumptions_and_refused_replay() {
    let (storage, mut store, _) = fresh();
    let create = block_on(store.operation(&request(Operation::Create)))
        .unwrap()
        .call;
    let exec = block_on(store.append(&command(), &pin())).unwrap();
    block_on(store.dispose(choice(&[create, exec], Continuation::DestructiveReinstall))).unwrap();
    block_on(store.dispose(choice(&[exec], Continuation::AsIfNotDone))).unwrap();
    block_on(
        store.dispatch_fixture_record(store::Event::Disposition(choice(
            &[create],
            Continuation::Abandonment,
        ))),
    )
    .unwrap();
    let observation = store.dispatch().observation(
        Resource::Entry("fixture".into()),
        Operation::Create,
        Reports::Confirmed,
    );
    block_on(store.operation_observation(observation)).unwrap();
    drop(store);
    let mut local = store::Local::new(MemoryStorage::with_files(storage.files()), FixedKdf);
    assert_eq!(block_on(local.open())["state"], "locked");
    assert_eq!(block_on(local.unlock(pass()))["state"], "unlocked");
    let report = local.inspect();
    assert_eq!(report["typed_calls"][0]["state"], "disposed");
    assert_eq!(
        report["dispositions"][0]["resource"],
        serde_json::json!({"entry":"fixture"})
    );
    assert_eq!(report["dispositions"][0]["machine"], "fixture");
    assert_eq!(report["typed_calls"][0]["outcome"], "unknown");
    assert_eq!(
        report["standing"]["fixture"]["report"]["dropped"],
        serde_json::json!([create])
    );
    assert_eq!(
        report["standing"]["fixture"]["report"]["assumption"],
        serde_json::json!({"continuation":"as_if_not_done","outcome":"unknown"})
    );
    assert_eq!(report["dispositions"][2]["report"]["decision"], "refused");
    assert_eq!(
        report["dispositions"][2]["report"]["issues"][0]["settled_by"],
        12
    );
    assert_eq!(
        report["observations"][0]["observation"]["reports"],
        "confirmed"
    );
    assert_eq!(report["current_installations"]["fixture"], 0);
}

#[test]
fn journal_assignment_and_extra_associations_survive_without_fixture_repair() {
    let (storage, mut store, extra) = fresh();
    // Reopen uses files alone, including the explicit extra index association.
    let mut reset = request(Operation::Reset);
    reset.target = Target::AllocationIndex(extra);
    reset.approved.as_mut().unwrap().target = reset.target.clone();
    let call = block_on(store.operation(&reset)).unwrap().call;
    let replayed = block_on(store::unlock(
        MemoryStorage::with_files(storage.files()),
        &FixedKdf,
        pass(),
    ))
    .unwrap();
    assert_eq!(replayed.dispatch().associations.len(), 4);
    assert_eq!(
        replayed
            .dispatch()
            .unresolved(&Resource::Entry("fixture".into())),
        [call]
    );
    assert!(
        matches!(replayed.dispatch().check_command("fixture"),Err(DispatchRefusal::TypedBarrier { calls }) if calls[0].call==call)
    );
}

#[test]
fn operation_writer_refuses_commands_and_inference_without_storage_failure() {
    let (_, mut store, _) = fresh();
    let before = store.storage().files();
    for operation in [Operation::Exec, Operation::Inference] {
        assert_eq!(
            block_on(store.operation(&request(operation))),
            Err(OperationError::Policy(
                RequestRefusal::UnsupportedOperation { operation }
            ))
        );
    }
    assert_eq!(store.storage().files(), before);
    assert!(block_on(store.operation(&request(Operation::Create))).is_ok());
}
