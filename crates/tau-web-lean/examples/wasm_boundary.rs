//! Zero-import `wasm32` probe executing `2^31 - 1` and `2^31` allocation boundary checks
//! and negative controls directly inside compiled `wasm32-unknown-unknown` under Node.js.

use tau_web_lean::allocation::{
    self as lean, Completion, Credential, Event, Family, Next, Params, RoleRow, Secret, Status,
};

#[unsafe(no_mangle)]
pub extern "C" fn check_allocation_boundaries() -> u32 {
    let limit = lean::index_limit();
    if limit != (1u32 << 31) || lean::role_count() != 7 {
        return 1;
    }
    let roles = [
        (
            0,
            Family::Machine,
            Credential::SshClient,
            Secret::Ed25519Seed,
        ),
        (
            1,
            Family::Machine,
            Credential::AttestSender,
            Secret::Secp256k1,
        ),
        (
            2,
            Family::Machine,
            Credential::AttestRecipient,
            Secret::Secp256k1,
        ),
        (3, Family::Pass, Credential::Relay, Secret::Secp256k1),
        (
            4,
            Family::Handoff,
            Credential::PostHarness,
            Secret::Ed25519Seed,
        ),
        (
            6,
            Family::Machine,
            Credential::AttestAuthority,
            Secret::Ed25519Seed,
        ),
    ];
    for (role, family, credential, secret) in roles {
        if lean::role_row(role)
            != Some(RoleRow {
                family,
                credential,
                secret,
            })
        {
            return 10 + role;
        }
    }
    if lean::role_row(5).is_some() || (7..=15).any(|r| lean::role_row(r).is_some()) {
        return 30;
    }
    let params = lean::current_params();
    if !params.restored_allocates_none
        || !params.backup_recorded
        || !params.unsent_failure
        || !params.failure_durable
        || !params.sender_fence
    {
        return 50;
    }

    for (fi, fam) in [Family::Machine, Family::Pass, Family::Handoff]
        .into_iter()
        .enumerate()
    {
        let base = 100 + (fi as u32) * 20;
        let with_next = |v| {
            let mut w = lean::init_world();
            w.journal.ceremony = Some(Completion::FullReentry);
            w.journal.next = match fam {
                Family::Machine => Next {
                    machine: v,
                    ..Default::default()
                },
                Family::Pass => Next {
                    pass: v,
                    ..Default::default()
                },
                Family::Handoff => Next {
                    handoff: v,
                    ..Default::default()
                },
            };
            w
        };
        let get_next = |n: Next| match fam {
            Family::Machine => n.machine,
            Family::Pass => n.pass,
            Family::Handoff => n.handoff,
        };

        let w0 = with_next(limit - 1);
        if !lean::admits(params, &w0.journal, fam)
            || lean::fresh(&w0.journal, fam).index != limit - 1
        {
            return base + 1;
        }
        let w1 = lean::step(params, &w0, &Event::Allocate(fam));
        if w1.issued.len() != 1
            || w1.issued[0].index != limit - 1
            || get_next(w1.journal.next) != limit
            || lean::admits(params, &w1.journal, fam)
            || lean::step(params, &w1, &Event::Allocate(fam)) != w1
        {
            return base + 2;
        }

        let wf = with_next(limit);
        let f1 = lean::step(params, &wf, &Event::Allocate(fam));
        if lean::admits(params, &wf.journal, fam)
            || f1 != wf
            || lean::step(params, &f1, &Event::Allocate(fam)) != wf
        {
            return base + 3;
        }
    }

    let stale = [
        Event::Ceremony {
            completion: Completion::FullReentry,
            appended: true,
        },
        Event::ExportSheet,
        Event::Allocate(Family::Machine),
        Event::Restore,
        Event::Allocate(Family::Machine),
    ];
    let ws = stale.iter().fold(lean::init_world(), |w, ev| {
        lean::step(
            Params {
                restored_allocates_none: false,
                ..params
            },
            &w,
            ev,
        )
    });
    if ws.issued.len() != 2 || ws.issued[0] != ws.issued[1] {
        return 200;
    }
    let wb = lean::step(
        Params {
            backup_recorded: false,
            ..params
        },
        &lean::init_world(),
        &Event::Allocate(Family::Machine),
    );
    if wb.issued.len() != 1 || wb.issued[0].index != 0 {
        return 201;
    }
    // A sequence past 2^31 proves a failure like any other: the proof names it exactly.
    let mut wf = lean::init_world();
    wf.journal.ceremony = Some(Completion::FullReentry);
    wf = lean::step(params, &wf, &Event::Allocate(Family::Machine));
    wf.journal.sequence = limit;
    let failed = |checked_sequence| Event::Failed {
        id: wf.issued[0],
        checked_sequence,
        appended: true,
    };
    if lean::step(params, &wf, &failed(limit - 1)) != wf {
        return 210;
    }
    let done = lean::step(params, &wf, &failed(limit));
    if done.journal.entries[0].status != Status::Failed
        || done.journal.failures.len() != 1
        || done.journal.failures[0].checked_sequence != limit
        || done.journal.sequence != limit + 1
    {
        return 211;
    }
    0
}
