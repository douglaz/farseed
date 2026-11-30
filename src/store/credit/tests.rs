use super::*;
use crate::store::inference::tests::Fixed;
const ID: &str = "synthetic-credit-identity-482700";
const KEY: &str = "synthetic-default-credential-482700";
fn account() -> AccountRecord {
    AccountRecord::from_response(
        201,
        &json!({"success":true,"credit_id":ID,"api_key":KEY,"balance":0}),
    )
    .unwrap()
}
fn ready() -> Store<MemoryStorage> {
    block_on(create(
        MemoryStorage::default(),
        &Fixed,
        LocalPassphrase::new(b"credit fixture passphrase".to_vec()),
    ))
    .unwrap()
}
fn reopen(store: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Fixed,
        LocalPassphrase::new(b"credit fixture passphrase".to_vec()),
    ))
    .unwrap()
}
fn reopen_after_install() -> Store<MemoryStorage> {
    let mut store = ready();
    block_on(store.credit_install(&account())).unwrap();
    reopen(&store)
}
#[test]
fn poc_credit_uncertain_account_append_holds_writes_until_replay() {
    for fault in [
        Fault::Fail(1),
        Fault::Fail(2),
        Fault::Fail(3),
        Fault::LandThenFail(3),
    ] {
        let mut store = ready();
        store.storage.fault(fault);
        assert!(block_on(store.credit_install(&account())).is_err());
        assert!(store.credit_ready().is_err());
        assert!(store.credit_account().is_none());
        assert_eq!(store.protect_output(&json!(KEY)).unwrap(), json!(KEY));
        assert!(
            block_on(store.commit(&Event::Command {
                machine: "fixture".into(),
                command: "true".into()
            }))
            .is_err()
        );
        if matches!(fault, Fault::LandThenFail(_)) {
            let mut reopened = reopen(&store);
            assert!(reopened.credit_account().is_some());
            assert!(block_on(reopened.credit_install(&account())).is_err());
        }
    }
}
#[test]
fn poc_credit_duplicate_account_replay_and_closed_shape_refuse() {
    let mut store = ready();
    block_on(store.credit_install(&account())).unwrap();
    assert!(store.replay_credit_account(&account()).is_err());
    let good = json!({"journal_version":2,"event":{"poc_credit_account":{"credit_id":ID,"default_key":KEY}}});
    assert!(journal::decode(&serde_json::to_vec(&good).unwrap()).is_ok());
    let mut bad = good;
    bad["event"]["poc_credit_account"]["extra"] = json!(true);
    assert!(journal::decode(&serde_json::to_vec(&bad).unwrap()).is_err());
}

#[test]
fn poc_credit_manual_abandon_retains_account_and_invoice_history() {
    let mut store = ready();
    block_on(store.credit_install(&account())).unwrap();
    let invoice = Invoice::from_response(201,&json!({"invoice_id":"invoice-1","lightning_invoice":"lnbc1000synthetic","amount":1000,"currency":"SATS","expires_at":200}),1000,0.7).unwrap();
    block_on(store.credit_commit(Record::Invoice(invoice.clone()))).unwrap();
    assert!(
        block_on(store.credit_commit(Record::Invoice(Invoice {
            id: "invoice-2".into(),
            ..invoice.clone()
        })))
        .is_err()
    );
    block_on(store.credit_commit(Record::Abandoned {
        id: "invoice-1".into(),
    }))
    .unwrap();
    assert_eq!(store.credit_invoice().unwrap().outcome, Payment::Abandoned);
    assert!(!store.credit_invoice().unwrap().may_poll(0));
    block_on(store.credit_commit(Record::Invoice(Invoice {
        id: "invoice-2".into(),
        ..invoice
    })))
    .unwrap();
    let replayed = reopen(&store);
    assert_eq!(replayed.credit.invoices.len(), 2);
    assert_eq!(replayed.credit.invoices[0].outcome, Payment::Abandoned);
    assert_eq!(
        replayed.credit.account.as_ref().unwrap().credit_id.0,
        ID.as_bytes()
    );
    assert!(replayed.credit.balance.is_none());
}

#[test]
fn poc_credit_resolved_history_replays_and_refuses_downgrades() {
    for (status, balance, outcome) in [
        ("Settled", 0.78, Payment::Paid),
        ("Expired", 0.78, Payment::Paid),
        ("Expired", 0.0, Payment::ExpiredUnpaid),
    ] {
        let mut store = ready();
        block_on(store.credit_install(&account())).unwrap();
        let invoice = Invoice::from_response(201,&json!({"invoice_id":"invoice-1","lightning_invoice":"lnbc1000synthetic","amount":1000,"currency":"SATS","expires_at":200}),1000,0.7).unwrap();
        block_on(store.credit_commit(Record::Invoice(invoice.clone()))).unwrap();
        let observed = invoice.observe(
            Some(&json!({"invoice_id":invoice.id,"status":status,"amount_paid":0})),
            Some(balance),
            201,
        );
        assert_eq!(observed, outcome);
        block_on(store.credit_commit(Record::Status {
            id: invoice.id.clone(),
            status: status.into(),
            outcome,
            balance: Some(balance),
        }))
        .unwrap();
        let history = store.credit_invoice().unwrap().clone();
        for fresh in [None, Some(0.0), Some(0.7)] {
            block_on(store.credit_commit(Record::Status {
                id: invoice.id.clone(),
                status: "unreadable".into(),
                outcome,
                balance: fresh,
            }))
            .unwrap();
            assert_eq!(store.credit_invoice(), Some(&history));
            assert_eq!(store.credit.balance, fresh);
        }
        let bad = Record::Status {
            id: invoice.id.clone(),
            status: "unreadable".into(),
            outcome: Payment::Unknown,
            balance: None,
        };
        assert!(block_on(store.credit_commit(bad.clone())).is_err());
        assert!(store.replay_credit(&bad).is_err());
        let mut replayed = reopen(&store);
        assert_eq!(replayed.credit_invoice(), Some(&history));
        assert_eq!(replayed.credit.balance, None);
        block_on(replayed.credit_commit(Record::Invoice(Invoice {
            id: "invoice-2".into(),
            ..invoice
        })))
        .unwrap();
        assert_eq!(replayed.credit.invoices[0], history);
    }
}

fn leftover_mint(session: &str, name: &str, expiry: u64) -> Mint {
    Mint {
        session: session.into(),
        name: name.into(),
        requested_cap: CAP,
        requested_expiry: Some(expiry),
        requested_reset_period: None,
        issuer_id: None,
        returned_cap: None,
        returned_expiry: None,
    }
}

#[test]
fn leftover_candidates_are_ended_credit_sessions_keys_walked_newest_first() {
    const NOW: u64 = 1_000_000_000;
    let day = crate::poc::credit::LIFETIME;
    let mut s = crate::store::inference::tests::ready();
    let ended = s.sessions[0].identity.clone();
    s.credit.sessions.insert(ended.clone());
    for (name, expiry) in [
        ("k-ended-week-old", NOW - 8 * day),
        ("k-ended-expired", NOW - day),
        ("k-ended-live", NOW + day),
    ] {
        s.credit.mints.push(leftover_mint(&ended, name, expiry));
    }
    let names = |s: &Store<MemoryStorage>, now| {
        s.credit_ended_mints(now)
            .into_iter()
            .map(|m| m.name)
            .collect::<Vec<_>>()
    };
    assert!(
        names(&s, NOW).is_empty(),
        "a live session's keys are never candidates"
    );
    block_on(s.end_session(&ended)).unwrap();
    block_on(s.admit_fixture("fixture")).unwrap();
    let live = s.sessions.last().unwrap().identity.clone();
    assert_ne!(live, ended);
    s.credit.sessions.insert(live.clone());
    s.credit
        .mints
        .push(leftover_mint(&live, "k-live", NOW + day));
    s.credit.mints.push(leftover_mint(
        "not-a-credit-session",
        "k-foreign",
        NOW + day,
    ));
    // Newest first; the live session's and an unknown session's keys are skipped; the walk ends at the key that
    // expired more than a week ago. The caller drops the expired ones itself.
    assert_eq!(names(&s, NOW), ["k-ended-live", "k-ended-expired"]);
    // Six days later the key that expired yesterday has passed the week and ends the walk.
    assert_eq!(names(&s, NOW + 6 * day + 1), ["k-ended-live"]);
    // Once the newest key passed the week, nothing older is read.
    assert!(names(&s, NOW + 9 * day).is_empty());
}

#[test]
fn leftover_never_names_an_application_key() {
    let mut s = crate::store::inference::tests::ready();
    let mint = Mint {
        requested_expiry: None,
        requested_reset_period: Some(crate::poc::credit::ResetPeriod::Monthly),
        ..leftover_mint("application-task-session", "k-application", 0)
    };
    assert!(!s.application_key("issued-1", "k-application"));
    s.ai_keys.push(crate::store::ai_keys::Entry {
        task: "task".into(),
        call: "call".into(),
        path: "path".into(),
        mint,
        key: None,
        configuration: None,
    });
    assert!(
        s.application_key("any-id", "k-application"),
        "an application key's name is never a leftover"
    );
    assert!(
        !s.application_key("issued-1", "k-session"),
        "a session key's name and id stay candidates"
    );
}
