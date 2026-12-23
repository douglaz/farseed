use super::*;
use crate::dispatch::ClassAnswer;
use crate::jobs::Elevation;

const NOW: u64 = 1_800_000_000;

struct Fixed;
impl Kdf for Fixed {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([7; 32]))
    }
}

fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"paid-pass renewal fixture".to_vec())
}

/// Decides a step and appends its record, as the worker does.
pub(crate) fn commit(
    store: &mut Store<MemoryStorage>,
    step: impl FnOnce(&mut Store<MemoryStorage>) -> Result<Option<Record>, String>,
) -> Result<(), String> {
    let record = step(store)?;
    block_on(store.commit_paid_pass(record))
}

fn ready() -> Store<MemoryStorage> {
    let mut s = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
    block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
    s
}

fn reopen(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
    block_on(unlock(
        MemoryStorage::with_files(s.storage.files()),
        &Fixed,
        pass(),
    ))
    .unwrap()
}

fn terms(operator: &str, price_sat: u64, max_destinations: u32) -> allocation::PaidTerms {
    allocation::PaidTerms {
        operator: operator.into(),
        price_sat,
        length_secs: 30 * 86400,
        max_destinations,
    }
}

fn target(machine: &str, relay: &str, profile: &str, host: &str) -> TargetRecord {
    TargetRecord {
        machine: machine.into(),
        relay: relay.into(),
        profile: profile.into(),
        host: host.into(),
        port: 22,
        user: "admin".into(),
        elevation: Elevation::SudoNoninteractive,
        pin: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
    }
}

fn enroll(store: &mut Store<MemoryStorage>, target: TargetRecord) {
    block_on(store.poc_enroll(poc_targets::Enrollment {
        target,
        approve_existing: true,
        class_answer: Some(ClassAnswer::No),
        approve_maintained_access: true,
        key_index: None,
    }))
    .unwrap();
}

fn enroll_paid_server(store: &mut Store<MemoryStorage>, machine: &str, relay: &str, host: &str) {
    enroll(store, target(machine, relay, "paid-v2", host));
}

fn affected(store: &Store<MemoryStorage>) -> Vec<String> {
    store.paid_v2_machines().into_iter().collect()
}

fn stage(
    store: &mut Store<MemoryStorage>,
    url: &str,
    terms: &allocation::PaidTerms,
) -> Result<(), String> {
    let approved = affected(store);
    commit(store, |s| {
        s.stage_paid_pass_renewal(url, terms, Route::Direct, approved)
    })
}

fn record(store: &mut Store<MemoryStorage>, url: &str, machine: &str) -> Result<(), String> {
    let host = store.poc_target(machine).unwrap().host.clone();
    commit(store, |s| s.record_pending_pass_host(url, machine, &host))
}

fn activate(store: &mut Store<MemoryStorage>, url: &str) -> Result<(), String> {
    commit(store, |s| {
        s.activate_paid_pass_renewal(url, NOW + 3600, NOW)
    })
}

fn active_identity(store: &Store<MemoryStorage>) -> Identity {
    store
        .allocation()
        .paid_pass
        .as_ref()
        .unwrap()
        .identity
        .clone()
}

fn status_of(store: &Store<MemoryStorage>, identity: &Identity) -> Option<allocation::Status> {
    store
        .allocation()
        .entries()
        .iter()
        .find(|e| &e.identity == identity)
        .map(|e| e.status)
}

#[test]
fn same_relay_in_place_renewal_preserves_active_pass_until_recorded_and_activated() {
    let url = "wss://relay-a.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", url, "203.0.113.10");

    let old_key = store.relay_key().unwrap().public_key();
    let old_id = active_identity(&store);
    let old_target = store.poc_target("srv-1").unwrap().clone();

    let renewal_terms = terms("Operator A", 1200, 6);
    stage(&mut store, url, &renewal_terms).unwrap();
    // Idempotent stage for identical URL, terms and route does not reallocate.
    stage(&mut store, url, &renewal_terms).unwrap();
    assert_eq!(store.allocation().next_unused().passes, 2);

    // Active pass, relay key, and server resolution stay untouched before activation.
    assert_eq!(store.relay_key().unwrap().public_key(), old_key);
    assert_eq!(active_identity(&store), old_id);
    assert_eq!(
        crate::poc::targets::resolve(&store, "srv-1")
            .unwrap()
            .0
            .relay,
        url
    );

    // Activation before recording affected servers is refused and leaves the old pass active.
    assert!(activate(&mut store, url).is_err());
    assert_eq!(store.relay_key().unwrap().public_key(), old_key);
    assert_eq!(active_identity(&store), old_id);

    let pending_key = store.pending_paid_pass_key().unwrap().public_key();
    assert_ne!(pending_key, old_key);

    record(&mut store, url, "srv-1").unwrap();
    // Reload mid-renewal retains both the active pass and the recorded progress.
    let mut reloaded = reopen(&store);
    assert_eq!(reloaded.relay_key().unwrap().public_key(), old_key);
    assert_eq!(reloaded.pending_paid_pass_recorded(), vec!["srv-1"]);

    activate(&mut reloaded, url).unwrap();
    assert!(reloaded.pending_paid_pass().is_none());
    assert_eq!(reloaded.relay_key().unwrap().public_key(), pending_key);
    assert_eq!(reloaded.poc_target("srv-1").unwrap(), &old_target);
    assert!(reloaded.poc_public_keys("srv-1").is_ok());
    assert!(reloaded.paid_pass_cutover_recorded("srv-1"));

    // Reopen after activation and export/restore the server list cleanly.
    let after = reopen(&reloaded);
    assert_eq!(after.relay_key().unwrap().public_key(), pending_key);
    assert!(after.paid_pass_cutover_recorded("srv-1"));
    let export = after.server_list().unwrap();
    let words = after.seed().unwrap().phrase();
    let restored = block_on(crate::store::restore::restore(
        MemoryStorage::default(),
        &Fixed,
        pass(),
        zeroize::Zeroizing::new(words.as_bytes().to_vec()),
        export["code"].as_str().unwrap(),
    ))
    .unwrap();
    assert_eq!(restored.relay_key().unwrap().public_key(), pending_key);
    assert_eq!(restored.poc_target("srv-1").unwrap(), &old_target);
}

#[test]
fn domain_rollover_migrates_paid_servers_atomically_and_keeps_old_pass_until_complete() {
    let old_url = "wss://old-project.example/";
    let new_url = "wss://new-project.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(old_url, &terms("Project Relay", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.11");
    enroll_paid_server(&mut store, "srv-2", old_url, "203.0.113.12");

    let old_key = store.relay_key().unwrap().public_key();
    let pin_1 = store.poc_target("srv-1").unwrap().pin.clone();
    let pin_2 = store.poc_target("srv-2").unwrap().pin.clone();

    stage(&mut store, new_url, &terms("Project Relay", 1000, 4)).unwrap();
    let new_key = store.pending_paid_pass_key().unwrap().public_key();

    // Only recording one of two servers still refuses cutover and keeps the old relay active.
    record(&mut store, new_url, "srv-1").unwrap();
    assert!(activate(&mut store, new_url).is_err());
    assert_eq!(store.relay_key().unwrap().public_key(), old_key);
    assert_eq!(store.poc_target("srv-1").unwrap().relay, old_url);
    assert_eq!(store.poc_target("srv-2").unwrap().relay, old_url);

    record(&mut store, new_url, "srv-2").unwrap();
    activate(&mut store, new_url).unwrap();

    for s in [&store, &reopen(&store)] {
        assert_eq!(
            s.allocation().paid_pass.as_ref().unwrap().relay_locator.url,
            new_url
        );
        assert_eq!(s.relay_key().unwrap().public_key(), new_key);
        assert_eq!(s.poc_target("srv-1").unwrap().relay, new_url);
        assert_eq!(s.poc_target("srv-1").unwrap().pin, pin_1);
        assert_eq!(s.poc_target("srv-2").unwrap().relay, new_url);
        assert_eq!(s.poc_target("srv-2").unwrap().pin, pin_2);
        assert_eq!(
            crate::poc::targets::resolve(s, "srv-1").unwrap().0.relay,
            new_url
        );
        assert_eq!(
            crate::poc::targets::resolve(s, "srv-2").unwrap().0.relay,
            new_url
        );
    }
}

#[test]
fn cancelled_or_unpaid_renewal_never_clobbers_active_pass() {
    let old_url = "wss://relay-a.example/";
    let new_url = "wss://relay-b.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(old_url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.15");
    let old_key = store.relay_key().unwrap().public_key();
    let old_id = active_identity(&store);

    stage(&mut store, new_url, &terms("Operator B", 1500, 4)).unwrap();
    // Staging a different renewal while one is pending is refused.
    assert!(
        stage(
            &mut store,
            "wss://relay-c.example/",
            &terms("Operator C", 1500, 4)
        )
        .is_err()
    );

    // No invoice was ever issued for the replacement, so nothing can have been paid.
    commit(&mut store, |s| s.cancel_paid_pass_renewal(new_url)).unwrap();
    let reloaded = reopen(&store);
    assert!(reloaded.pending_paid_pass().is_none());
    assert_eq!(active_identity(&reloaded), old_id);
    assert_eq!(
        reloaded
            .allocation()
            .paid_pass
            .as_ref()
            .unwrap()
            .relay_locator
            .url,
        old_url
    );
    assert_eq!(reloaded.relay_key().unwrap().public_key(), old_key);
    assert_eq!(
        crate::poc::targets::resolve(&reloaded, "srv-1")
            .unwrap()
            .0
            .relay,
        old_url
    );

    // The cancelled pass index remains consumed (tombstone) and the next renewal takes index 2.
    let mut next_store = reloaded;
    stage(&mut next_store, new_url, &terms("Operator B", 1500, 4)).unwrap();
    assert_eq!(
        next_store.pending_paid_pass().unwrap().pass.identity.index,
        2
    );
}

#[test]
fn an_issued_replacement_invoice_blocks_cancel_until_the_relay_ends_it() {
    let old_url = "wss://relay-a.example/";
    let new_url = "wss://relay-b.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(old_url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.16");
    let old_id = active_identity(&store);
    stage(&mut store, new_url, &terms("Operator B", 1500, 4)).unwrap();
    let staged = store.pending_paid_pass().unwrap().pass.identity.clone();

    // The relay issued the invoice: it is journaled before the page can show it.
    let pending = serde_json::json!({"status": "pending", "invoice_expires": NOW + 600});
    let none = serde_json::json!({"status": "none"});
    let issued = Some(NOW + 600);
    commit(&mut store, |s| {
        s.record_pending_pass_status(new_url, &pending, None)
    })
    .unwrap();
    assert!(!store.pending_paid_pass().unwrap().cancellable());
    // Payment may be in flight: cancel is refused and the replacement stays recoverable.
    let refusal = commit(&mut store, |s| s.cancel_paid_pass_renewal(new_url)).unwrap_err();
    assert!(refusal.contains("may still be paid"), "{refusal}");
    for s in [&store, &reopen(&store)] {
        let pending = s
            .pending_paid_pass()
            .expect("the paid replacement stays saved");
        assert_eq!(pending.pass.identity, staged);
        assert_eq!(pending.invoice_expires, Some(NOW + 600));
        assert_eq!(status_of(s, &staged), Some(allocation::Status::Reserved));
        assert_eq!(active_identity(s), old_id);
    }

    // A replacement the relay reports active can still be finished instead.
    let mut finished = reopen(&store);
    record(&mut finished, new_url, "srv-1").unwrap();
    activate(&mut finished, new_url).unwrap();
    assert_eq!(active_identity(&finished), staged);

    // "none" that answers a request signed before the invoice was issued proves nothing.
    commit(&mut store, |s| {
        s.record_pending_pass_status(new_url, &none, None)
    })
    .unwrap();
    assert!(!store.pending_paid_pass().unwrap().cancellable());
    // The relay holds no invoice any more: cancel is safe, until it reports one again.
    commit(&mut store, |s| {
        s.record_pending_pass_status(new_url, &none, issued)
    })
    .unwrap();
    assert!(reopen(&store).pending_paid_pass().unwrap().cancellable());
    commit(&mut store, |s| {
        s.record_pending_pass_status(new_url, &pending, issued)
    })
    .unwrap();
    assert!(!reopen(&store).pending_paid_pass().unwrap().cancellable());
    let mut paid_later = reopen(&store);
    record(&mut paid_later, new_url, "srv-1").unwrap();
    activate(&mut paid_later, new_url).unwrap();

    // An ended replacement can be cancelled and never activates.
    let expired = serde_json::json!({"status": "expired", "expires": 0});
    commit(&mut store, |s| {
        s.record_pending_pass_status(new_url, &expired, issued)
    })
    .unwrap();
    record(&mut store, new_url, "srv-1").unwrap();
    assert!(
        activate(&mut store, new_url).is_err(),
        "an ended replacement never activates"
    );
    commit(&mut store, |s| s.cancel_paid_pass_renewal(new_url)).unwrap();
    let reloaded = reopen(&store);
    assert!(reloaded.pending_paid_pass().is_none());
    assert_eq!(
        status_of(&reloaded, &staged),
        Some(allocation::Status::Failed)
    );
    assert_eq!(active_identity(&reloaded), old_id);
}

#[test]
fn cutover_needs_fresh_status_and_each_server_at_its_registered_destination() {
    let url = "wss://relay-a.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", url, "203.0.113.17");
    let old_id = active_identity(&store);
    stage(&mut store, url, &terms("Operator A", 1000, 4)).unwrap();

    // A registration answer for another address than the saved one is never recorded.
    assert!(
        commit(&mut store, |s| s.record_pending_pass_host(
            url,
            "srv-1",
            "203.0.113.200"
        ))
        .is_err()
    );
    record(&mut store, url, "srv-1").unwrap();

    // Stale relay evidence never cuts over.
    assert!(commit(&mut store, |s| s.activate_paid_pass_renewal(url, NOW, NOW)).is_err());
    assert!(
        commit(&mut store, |s| s.activate_paid_pass_renewal(
            url,
            NOW - 60,
            NOW
        ))
        .is_err()
    );
    assert_eq!(active_identity(&store), old_id);

    // A re-pair after registration moves the server: its registration no longer counts.
    let moved = TargetRecord {
        host: "203.0.113.99".into(),
        ..store.poc_target("srv-1").unwrap().clone()
    };
    block_on(store.repair(moved)).unwrap();
    assert!(store.pending_paid_pass_recorded().is_empty());
    let refusal = activate(&mut store, url).unwrap_err();
    assert!(refusal.contains("srv-1"), "{refusal}");
    assert_eq!(active_identity(&store), old_id);
    assert!(reopen(&store).pending_paid_pass_recorded().is_empty());

    // Registering the server at its current address allows the cutover.
    record(&mut store, url, "srv-1").unwrap();
    activate(&mut store, url).unwrap();
    assert_ne!(active_identity(&store), old_id);
    assert!(store.paid_pass_cutover_recorded("srv-1"));
    // A later re-pair leaves the durable acknowledgment for the old destination behind.
    let again = TargetRecord {
        host: "203.0.113.98".into(),
        ..store.poc_target("srv-1").unwrap().clone()
    };
    block_on(store.repair(again)).unwrap();
    assert!(!store.paid_pass_cutover_recorded("srv-1"));
}

#[test]
fn renewal_is_refused_while_a_manually_enrolled_server_uses_the_current_relay_key() {
    let url = "wss://relay-a.example/";
    let manual = "wss://manual.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", url, "203.0.113.18");
    enroll(
        &mut store,
        target("srv-manual", manual, "v1", "203.0.113.19"),
    );
    let old_key = store.relay_key().unwrap().public_key();

    assert_eq!(store.paid_pass_renewal_blockers(), vec!["srv-manual"]);
    let refusal = stage(&mut store, url, &terms("Operator A", 1000, 4)).unwrap_err();
    assert!(refusal.contains("srv-manual"), "{refusal}");
    assert!(store.pending_paid_pass().is_none());
    assert_eq!(
        store.allocation().next_unused().passes,
        1,
        "nothing reserved"
    );

    // A manual server enrolled after the replacement was bought still blocks the cutover.
    let mut later = ready();
    block_on(later.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut later, "srv-1", url, "203.0.113.18");
    stage(&mut later, url, &terms("Operator A", 1000, 4)).unwrap();
    record(&mut later, url, "srv-1").unwrap();
    enroll(
        &mut later,
        target("srv-manual", manual, "v1", "203.0.113.19"),
    );
    let key = later.relay_key().unwrap().public_key();
    let refusal = activate(&mut later, url).unwrap_err();
    assert!(refusal.contains("srv-manual"), "{refusal}");
    assert_eq!(later.relay_key().unwrap().public_key(), key);
    assert!(later.poc_public_keys("srv-manual").is_ok());
    assert_eq!(store.relay_key().unwrap().public_key(), old_key);
}

#[test]
fn registration_needs_approval_and_destination_slots_count_distinct_addresses() {
    let url = "wss://relay-a.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", url, "203.0.113.20");
    enroll(
        &mut store,
        TargetRecord {
            port: 2222,
            ..target("srv-2", url, "paid-v2", "203.0.113.20")
        },
    );
    assert_eq!(store.paid_v2_destination_count(), 1);

    // Approval must name every affected server.
    assert!(
        commit(&mut store, |s| s.stage_paid_pass_renewal(
            url,
            &terms("Operator A", 1000, 1),
            Route::Direct,
            vec!["srv-1".to_string()],
        ))
        .is_err()
    );
    // Two servers at one address fit a single destination slot.
    stage(&mut store, url, &terms("Operator A", 1000, 1)).unwrap();

    // A server handed over after the replacement was bought needs its own approval.
    enroll_paid_server(&mut store, "srv-3", url, "203.0.113.21");
    record(&mut store, url, "srv-1").unwrap();
    record(&mut store, url, "srv-2").unwrap();
    assert!(record(&mut store, url, "srv-3").is_err());
    commit(&mut store, |s| {
        s.approve_pending_pass_hosts(url, ["srv-3".to_string()].into())
    })
    .unwrap();
    record(&mut store, url, "srv-3").unwrap();
    // A server outside the pass cannot be approved.
    assert!(
        commit(&mut store, |s| s.approve_pending_pass_hosts(
            url,
            ["elsewhere".to_string()].into()
        ))
        .is_err()
    );
    activate(&mut store, url).unwrap();

    // Too few slots for the distinct addresses refuses the purchase.
    let mut small = ready();
    block_on(small.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut small, "srv-1", url, "203.0.113.22");
    enroll_paid_server(&mut small, "srv-2", url, "203.0.113.23");
    assert!(stage(&mut small, url, &terms("Operator A", 1000, 1)).is_err());
    assert!(small.pending_paid_pass().is_none());
}

#[test]
fn route_provenance_is_recorded_once_and_follows_the_cutover() {
    let old_url = "wss://relay-a.example/";
    let new_url = "wss://relay-b.example/";
    let mut store = ready();
    block_on(store.reserve_paid_pass(old_url, &terms("Operator A", 1000, 4))).unwrap();
    assert_eq!(
        store.paid_pass_route(),
        None,
        "a pass from an earlier build"
    );
    commit(&mut store, |s| {
        s.record_paid_pass_route(old_url, Route::Direct)
    })
    .unwrap();
    commit(&mut store, |s| {
        s.record_paid_pass_route(old_url, Route::Publisher)
    })
    .unwrap();
    assert_eq!(store.paid_pass_route(), Some(Route::Direct));
    assert_eq!(reopen(&store).paid_pass_route(), Some(Route::Direct));

    enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.24");
    let approved = affected(&store);
    commit(&mut store, |s| {
        s.stage_paid_pass_renewal(
            new_url,
            &terms("Operator A", 1000, 4),
            Route::Publisher,
            approved,
        )
    })
    .unwrap();
    assert_eq!(store.paid_pass_route(), Some(Route::Direct));
    record(&mut store, new_url, "srv-1").unwrap();
    activate(&mut store, new_url).unwrap();
    assert_eq!(store.paid_pass_route(), Some(Route::Publisher));
    assert_eq!(reopen(&store).paid_pass_route(), Some(Route::Publisher));
}

/// Four servers on a paid replacement that holds four addresses, one of them re-paired since.
fn full_replacement(url: &str) -> (Store<MemoryStorage>, Vec<String>) {
    let mut store = ready();
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    for n in 1..=4 {
        enroll_paid_server(
            &mut store,
            &format!("srv-{n}"),
            url,
            &format!("203.0.113.{n}"),
        );
    }
    stage(&mut store, url, &terms("Operator A", 1000, 4)).unwrap();
    let pending = json!({"status": "pending", "invoice_expires": NOW + 600});
    commit(&mut store, |s| {
        s.record_pending_pass_status(url, &pending, None)
    })
    .unwrap();
    for n in 1..=4 {
        record(&mut store, url, &format!("srv-{n}")).unwrap();
    }
    move_server(&mut store, "srv-4", "203.0.113.99");
    let machines = affected(&store);
    (store, machines)
}

fn move_server(store: &mut Store<MemoryStorage>, machine: &str, host: &str) {
    let moved = TargetRecord {
        host: host.into(),
        ..store.poc_target(machine).unwrap().clone()
    };
    block_on(store.repair(moved)).unwrap();
}

#[test]
fn a_full_paid_replacement_that_cannot_take_a_moved_server_can_be_discarded() {
    let url = "wss://relay-a.example/";
    let (mut store, machines) = full_replacement(url);
    let old_id = active_identity(&store);
    let old_key = store.relay_key().unwrap().public_key();
    let staged = store.pending_paid_pass().unwrap().pass.identity.clone();
    let full = json!({"status": "active", "remaining": 0, "expires": NOW + 3600});
    let discard = |s: &mut Store<MemoryStorage>| commit(s, |s| s.discard_full_replacement(url));

    // Paid and incomplete: no cutover, no cancel, no second renewal.
    assert!(activate(&mut store, url).is_err());
    assert!(commit(&mut store, |s| s.cancel_paid_pass_renewal(url)).is_err());
    assert!(stage(&mut store, url, &terms("Operator A", 2000, 4)).is_err());

    // Discard needs both answers from the relay: paid with no free slot, and the address refused.
    assert!(discard(&mut store).is_err(), "nothing shown yet");
    let mut refused_only = reopen(&store);
    refused_only.refused_pending_pass_host("203.0.113.99");
    assert!(
        discard(&mut refused_only).is_err(),
        "never while the invoice may be unpaid"
    );
    for reply in [
        json!({"status": "pending", "invoice_expires": NOW + 600}),
        json!({"status": "active", "remaining": 1, "expires": NOW + 3600}),
    ] {
        commit(&mut refused_only, |s| {
            s.record_pending_pass_status(url, &reply, None)
        })
        .unwrap();
        assert!(discard(&mut refused_only).is_err(), "{reply}");
    }
    commit(&mut store, |s| {
        s.record_pending_pass_status(url, &full, None)
    })
    .unwrap();
    assert!(discard(&mut store).is_err(), "the address was not refused");
    // An address the replacement already holds always fits, whatever one refusal said.
    store.refused_pending_pass_host("203.0.113.4");
    move_server(&mut store, "srv-4", "203.0.113.4");
    assert!(store.pending_paid_pass_unfit().is_none());
    assert_eq!(store.pending_paid_pass_recorded().len(), 4);
    activate(&mut reopen(&store), url).unwrap();
    move_server(&mut store, "srv-4", "203.0.113.99");
    store.refused_pending_pass_host("203.0.113.99");
    assert_eq!(store.pending_paid_pass_unfit().unwrap().machine, "srv-4");
    // The evidence is not kept across an unlock.
    assert!(discard(&mut reopen(&store)).is_err());

    discard(&mut store).unwrap();
    let mut store = reopen(&store);
    assert!(store.pending_paid_pass().is_none());
    assert_eq!(status_of(&store, &staged), Some(allocation::Status::Failed));
    assert_eq!(active_identity(&store), old_id);
    assert_eq!(store.relay_key().unwrap().public_key(), old_key);
    assert_eq!(affected(&store), machines);
    // A fresh renewal takes every server at its current address.
    stage(&mut store, url, &terms("Operator A", 1000, 4)).unwrap();
    for machine in &machines {
        record(&mut store, url, machine).unwrap();
    }
    activate(&mut store, url).unwrap();
    assert_ne!(active_identity(&store), old_id);
    assert_ne!(active_identity(&store), staged);
}

#[test]
fn a_full_replacement_the_relay_has_ended_is_cancelled_not_discarded() {
    let url = "wss://relay-a.example/";
    for ended in ["expired", "revoked"] {
        let (mut store, machines) = full_replacement(url);
        let old_id = active_identity(&store);
        let status = |s: &mut Store<MemoryStorage>, reply: Value| {
            commit(s, |s| s.record_pending_pass_status(url, &reply, None)).unwrap();
        };
        let full = json!({"status": "active", "remaining": 0, "expires": NOW + 3600});
        status(&mut store, full.clone());
        store.refused_pending_pass_host("203.0.113.99");
        assert!(store.pending_paid_pass_unfit().is_some());

        status(&mut store, json!({"status": ended}));
        assert!(store.pending_paid_pass_unfit().is_none(), "{ended}");
        assert!(commit(&mut store, |s| s.discard_full_replacement(url)).is_err());
        // Neither earlier answer is left to combine with a later one.
        let mut later = reopen(&store);
        later.paid_pass = store.paid_pass.clone();
        status(&mut later, full);
        assert!(later.pending_paid_pass_unfit().is_none(), "{ended}");

        commit(&mut store, |s| s.cancel_paid_pass_renewal(url)).unwrap();
        assert!(store.pending_paid_pass().is_none());
        assert_eq!(active_identity(&store), old_id);
        assert_eq!(affected(&store), machines);
    }
}

#[test]
fn a_same_origin_renewal_of_a_pass_with_unknown_provenance_stays_direct() {
    let url = "wss://relay-a.example/";
    for (recorded, kept) in [
        (None, Route::Direct),
        (Some(Route::Direct), Route::Direct),
        (Some(Route::Publisher), Route::Publisher),
    ] {
        let mut store = ready();
        block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
        if let Some(route) = recorded {
            commit(&mut store, |s| s.record_paid_pass_route(url, route)).unwrap();
        }
        commit(&mut store, |s| {
            s.stage_paid_pass_renewal(
                url,
                &terms("Operator A", 1000, 4),
                Route::Publisher,
                Vec::new(),
            )
        })
        .unwrap();
        activate(&mut store, url).unwrap();
        assert_eq!(reopen(&store).paid_pass_route(), Some(kept));
    }
}

#[test]
fn renewal_records_need_journal_format_6_and_a_format_5_reader_refuses_them_unchanged() {
    let url = "wss://relay-a.example/";
    let mut store = ready();
    let open_as = |files: &std::collections::BTreeMap<String, Vec<u8>>, newest: u64| {
        let storage = MemoryStorage::with_files(files.clone());
        let opened = journal::as_reader_of(newest, || {
            block_on(unlock(storage.clone(), &Fixed, pass())).map(|_| ())
        });
        assert_eq!(&storage.files(), files, "opening never writes");
        opened
    };
    // No paid pass yet: a 1.0.0 reader still opens the vault.
    let base = store.storage.files();
    open_as(&base, journal::JOURNAL_VERSION).unwrap();

    // The purchase itself is the first record 1.0.0 cannot read (`docs/upgrade.md`).
    block_on(store.reserve_paid_pass(url, &terms("Operator A", 1000, 4))).unwrap();
    enroll_paid_server(&mut store, "srv-1", url, "203.0.113.25");
    let purchased = store.storage.files();
    assert!(
        open_as(&purchased, journal::JOURNAL_VERSION)
            .unwrap_err()
            .contains(journal::NEWER)
    );
    stage(&mut store, url, &terms("Operator A", 1000, 4)).unwrap();
    let event = Event::PaidPass(Record::new(Kind::InvoiceLapsed, &active_identity(&store)));
    assert_eq!(journal::versioned(&event).journal_version, 6);
    let ordinary = Event::Seed {
        mnemonic: String::new(),
    };
    assert_eq!(journal::versioned(&ordinary).journal_version, 5);
    let files = store.storage.files();
    let refusal = open_as(&files, journal::JOURNAL_VERSION).unwrap_err();
    assert!(refusal.contains(journal::NEWER), "{refusal}");
    assert!(refusal.contains("Data was left unchanged"), "{refusal}");
    open_as(&files, journal::NEWEST_JOURNAL_VERSION).unwrap();
}

/// An earlier build let a server it had reinstalled be paired again, and registered it for the next
/// pass where that left it. Such a vault opens; the re-pair and the registration are history, and the
/// server is still reached, and registered from here, where it was.
#[test]
fn a_registration_an_earlier_build_made_after_a_repair_opens_and_moves_nothing() {
    let (old, new) = ("wss://relay-a.example/", "wss://relay-b.example/");
    for activated in [false, true] {
        let mut store = ready();
        block_on(store.reserve_paid_pass(old, &terms("Operator A", 1000, 4))).unwrap();
        enroll_paid_server(&mut store, "srv-1", old, "203.0.113.10");
        let saved = store.poc_target("srv-1").unwrap().clone();
        let reinstall = crate::pins::Event::Reinstall {
            machine: "srv-1".into(),
        };
        block_on(store.observe_host_pin(reinstall)).unwrap();
        let left = TargetRecord {
            host: "203.0.113.20".into(),
            pin: format!("SHA256:{}E", "B".repeat(42)),
            ..saved.clone()
        };
        let repair = crate::store::devices::Record::Repair {
            machine: "srv-1".into(),
            previous: saved.pin.clone(),
            target: left.clone(),
        };
        block_on(store.commit(&Event::Devices(repair))).unwrap();
        let mut store = reopen(&store);
        stage(&mut store, new, &terms("Operator B", 1200, 4)).unwrap();
        let id = store.pending_paid_pass().unwrap().pass.identity.clone();
        let registered = Record {
            target: Some(left),
            ..Record::new(Kind::HostRecorded, &id)
        };
        block_on(store.commit(&Event::PaidPass(registered))).unwrap();
        if activated {
            let activate = Record::new(Kind::Activate, &id);
            block_on(store.commit(&Event::PaidPass(activate))).unwrap();
        }
        let mut store = reopen(&store);
        if !activated {
            // Its registration there is not one of the address it is reached at.
            assert!(store.pending_paid_pass_recorded().is_empty());
            assert!(activate(&mut store, new).is_err());
            record(&mut store, new, "srv-1").unwrap();
            activate(&mut store, new).unwrap();
        }
        for store in [&store, &reopen(&store)] {
            let moved = TargetRecord {
                relay: new.into(),
                ..saved.clone()
            };
            assert_eq!(store.poc_target("srv-1"), Some(&moved));
            assert_eq!(store.paid_pass_cutover_recorded("srv-1"), !activated);
            assert!(crate::poc::targets::resolve(store, "srv-1").is_err());
        }
    }
}
