use super::*;
use base64::Engine;
use serde_json::json;

fn pin(byte: u8) -> String {
    let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode([byte; 32]);
    format!("SHA256:{encoded}")
}

fn identity(index: u32) -> Identity {
    Identity {
        seed: "seed".into(),
        derivation_version: 1,
        family: crate::allocation::Family::Machines,
        index,
    }
}

fn installed(book: &Book, key: u8) -> Result<(), Halt> {
    book.check("a", System::Installed, &pin(key))
}

fn paired(book: &Book, key: u8) -> Book {
    book.operator("a", &identity(0), &pin(key), Route::Operator)
}

fn step(book: &Book, event: &Event) -> Book {
    // The planted sender's key is the machine's index, twice the length of a fingerprint's byte.
    let planted = |identity: &Identity| Some(format!("{:064x}", identity.index));
    book.step(lean::current_params(), event, true, &planted)
        .unwrap()
}

fn ready(keys: &[u8]) -> Event {
    Event::ReadyToReset {
        machine: "a".into(),
        keys: keys.iter().map(|key| pin(*key)).collect(),
    }
}

fn introduced(keys: &[u8]) -> Event {
    Event::Attest {
        machine: "a".into(),
        per: Per::Machine,
        keys: keys.iter().map(|key| pin(*key)).collect(),
        author: format!("{:064x}", 0),
    }
}

fn published(book: &Book, keys: &[u8]) -> Book {
    let keys: Vec<_> = keys.iter().map(|key| pin(*key)).collect();
    book.published("a", &identity(0), &keys)
}

fn vendor() -> Option<Vendor> {
    Some(Vendor {
        provider: crate::poc::provisioning::Vendor::Lnvps,
        origin: "https://provider.invalid".into(),
        vm_id: 11.into(),
    })
}

fn restored(book: &Book, key: u8) -> Book {
    let rented = book.paired.is_empty().then(vendor).flatten();
    let history = book.history("a", rented).unwrap();
    Book::default()
        .restored("a", &identity(0), &pin(key), Some(&history))
        .unwrap()
}

#[test]
fn the_operators_word_replaces_a_pin_and_may_go_back_to_an_earlier_one() {
    let first = paired(&Book::default(), 1);
    assert_eq!(installed(&first, 1), Ok(()));
    assert_eq!(installed(&first, 2), Err(Halt::Mismatch));
    assert_eq!(
        first.check("b", System::Installed, &pin(1)),
        Err(Halt::NoPin),
        "a pin is one machine's"
    );
    assert_eq!(
        first.check("a", System::Rescue, &pin(1)),
        Err(Halt::NoPin),
        "and one system's"
    );
    let same = paired(&first, 1);
    assert!(!first.durably_differs(&same));
    let second = paired(&first, 2);
    assert_eq!(installed(&second, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&second, 2), Ok(()));
    let back = paired(&second, 1);
    assert_eq!(installed(&back, 1), Ok(()));
    assert_eq!(installed(&back, 2), Err(Halt::Mismatch));
    // No pairing is a reinstall, and what was replaced is still known.
    let history = back.history("a", None).unwrap();
    assert_eq!(history.installation, 0);
    let keys: Vec<_> = history.pins.iter().map(|held| &held.keys[..]).collect();
    assert_eq!(keys, [[pin(1)], [pin(2)]]);
    // The model was told nothing of it.
    assert!(history.observations.is_empty() && !history.managed);
    assert_eq!(back.knowledge, lean::init());
}

/// `ARC-43`, `CHN-R7`: an operator's pairing stands outside the model, which has no such source.
/// Whatever the model first says of the machine neither joins nor replaces the operator's pin, and
/// from then on no pairing changes anything.
#[test]
fn an_operators_pin_and_the_models_never_stand_in_for_each_other() {
    let book = paired(&Book::default(), 1);
    let whole = Event::Published {
        machine: "a".into(),
        per: Per::Machine,
        keys: vec![pin(4), pin(5), pin(6)],
    };
    for event in [ready(&[4]), introduced(&[4]), whole] {
        let after = step(&book, &event);
        assert!(book.durably_differs(&after), "{event:?}");
        assert!(after.managed("a") && after.model_pin("a").is_none());
        assert_eq!(installed(&after, 1), Ok(()));
        assert_eq!(installed(&after, 4), Err(Halt::Mismatch));
        assert!(!after.durably_differs(&paired(&after, 4)));
        assert_eq!(installed(&restored(&after, 1), 1), Ok(()));
        // Its reinstall opens the first contact the model decides, and the old key is not fresh.
        let reset = after.reinstalling("a", &identity(0));
        for old in [ready(&[1]), introduced(&[1, 7])] {
            assert!(step(&reset, &old).model_pin("a").is_none());
        }
        assert_eq!(installed(&step(&reset, &ready(&[7])), 7), Ok(()));
    }
    // A stranger's introduction says nothing about the machine.
    let Event::Attest { keys, per, .. } = introduced(&[4]) else {
        unreachable!()
    };
    let stranger = Event::Attest {
        machine: "a".into(),
        per,
        keys,
        author: "ab".repeat(32),
    };
    assert!(!book.durably_differs(&step(&book, &stranger)));
    // A handshake is checked and tells the model nothing.
    let connect = Event::Connect {
        machine: "a".into(),
        system: System::Installed,
        key: pin(1),
    };
    assert_eq!(step(&book, &connect).knowledge, lean::init());
}

#[test]
fn a_name_approved_again_is_another_machine() {
    let old = paired(&Book::default(), 1);
    let new = old.operator("a", &identity(1), &pin(2), Route::Operator);
    assert_eq!(installed(&new, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&new, 2), Ok(()));
    let mut waiting = old.clone();
    waiting.enroll("a", &identity(1));
    assert_eq!(installed(&waiting, 1), Err(Halt::NoPin));
}

#[test]
fn a_rental_is_held_to_its_whole_published_set_or_to_nothing() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let names = |keys: [u8; 3]| keys.map(pin);
    for key in 1..=3 {
        assert_eq!(installed(&whole, key), Ok(()));
        assert_eq!(whole.hold("a", &pin(key)), None);
    }
    assert!(whole.retrieved("a", &names([1, 2, 3])));
    assert!(!whole.retrieved("a", &names([1, 2, 4])));
    // No pairing changes it, to one of its own keys or to another.
    for key in [1, 4] {
        assert!(!whole.durably_differs(&paired(&whole, key)));
    }
    assert_eq!(
        whole.history("a", None).unwrap().pins[0].route,
        Route::LnvpsRetrieve
    );

    for partial in [&[][..], &[1], &[1, 2]] {
        let partial = published(&Book::default(), partial);
        assert_eq!(installed(&partial, 1), Err(Halt::NoPin));
        assert_eq!(partial.hold("a", &pin(1)), Some(Hold::Unpublished));
        // What it showed counts: the whole set must hold it.
        let other = published(&partial, &[4, 5, 6]);
        let any = partial.durably_differs(&published(&Book::default(), &[]));
        assert_eq!(installed(&other, 4).is_ok(), !any);
    }
    // Another key in one place is remembered, and neither replaces nor confirms the pin.
    let changed = published(&whole, &[1, 2, 4]);
    assert!(whole.durably_differs(&changed));
    assert_eq!(installed(&changed, 4), Err(Halt::Mismatch));
    assert!(!changed.retrieved("a", &names([1, 2, 3])));
    assert_eq!(installed(&changed, 1), Ok(()));
    // Readings that no complete set could hold leave nothing to wait for.
    let hopeless = published(&published(&Book::default(), &[1, 2]), &[3, 4]);
    assert_eq!(hopeless.hold("a", &pin(1)), Some(Hold::Contradicted));
    // Nor do two keys of one family, however few keys were shown in all.
    let two = published(&Book::default(), &[1, 4, 4, 4, 4]);
    assert_eq!(two.hold("a", &pin(1)), Some(Hold::Contradicted));
    assert_eq!(restored(&two, 1).hold("a", &pin(1)), two.hold("a", &pin(1)));
    // Three keys that may not pin anything do not, and leave the set to come as it was.
    let refused = published(&Book::default(), &[1, 2, 3, 3]);
    assert_eq!(refused.hold("a", &pin(1)), Some(Hold::Unpublished));
    assert_eq!(installed(&published(&refused, &[1, 2, 3]), 3), Ok(()));
    assert!(published(&refused, &[1, 2, 4]).model_pin("a").is_none());
}

/// `STA-16`: a withheld pin is released by exactly its own set. A status read when nothing is
/// withheld any more is a publication like any other, and what it shows is not lost.
#[test]
fn a_withheld_pin_waits_for_its_own_set_and_later_statuses_still_count() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let withheld = whole.withheld("a", &identity(0));
    assert!(withheld.unverified("a") && !whole.unverified("a"));
    assert_eq!(withheld.hold("a", &pin(1)), Some(Hold::Unverified));
    let part = published(&withheld, &[1, 3]);
    assert!(!withheld.durably_differs(&part));
    let confirmed = published(&part, &[1, 2, 3]);
    assert_eq!(confirmed.hold("a", &pin(1)), None);
    for book in [&confirmed, &withheld] {
        let changed = published(book, &[1, 2, 4]);
        assert!(!changed.retrieved("a", &[pin(1), pin(2), pin(3)]));
        assert!(!changed.history("a", vendor()).unwrap().adoptable(&pin(1)));
        assert_eq!(
            restored(&changed, 1).hold("a", &pin(1)),
            Some(Hold::Contradicted)
        );
    }
    // Without a published pin there is nothing to withhold.
    for book in [
        paired(&Book::default(), 1),
        published(&Book::default(), &[1]),
    ] {
        assert!(!book.durably_differs(&book.withheld("a", &identity(0))));
    }
}

#[test]
fn a_destructive_reset_ends_the_old_pin_and_its_replacement_must_be_fresh() {
    let book = paired(&paired(&Book::default(), 1), 2);
    let reset = book.reinstalling("a", &identity(0));
    assert!(book.durably_differs(&reset));
    for retired in 1..=2 {
        assert_eq!(installed(&reset, retired), Err(Halt::NoPin));
        assert_eq!(reset.hold("a", &pin(retired)), Some(Hold::Retired));
        let again = step(&reset, &ready(&[retired]));
        assert_eq!(installed(&again, retired), Err(Halt::NoPin));
        assert!(!reset.durably_differs(&again), "refused, and left so");
    }
    let new = step(&reset, &ready(&[3]));
    assert_eq!(installed(&new, 3), Ok(()));
    // No pairing takes part, with an old key or a new one, before the new pin or after.
    for key in 1..=4 {
        assert!(!reset.durably_differs(&paired(&reset, key)));
        assert!(!new.durably_differs(&paired(&new, key)));
    }
}

#[test]
fn a_restore_keeps_routes_installations_and_readings() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let operator = paired(&Book::default(), 1);
    let retired = operator.reinstalling("a", &identity(0));
    let fresh = step(&retired, &ready(&[4, 5]));
    let partial = published(&Book::default(), &[1, 2]);
    for (book, key, hold) in [
        (&whole, 1, Some(Hold::Unverified)),
        (&published(&whole, &[1, 2, 4]), 1, Some(Hold::Contradicted)),
        (&operator, 1, None),
        (&retired, 1, Some(Hold::Retired)),
        (&fresh, 4, None),
        (&fresh, 5, None),
        (&partial, 1, Some(Hold::Unpublished)),
    ] {
        let once = restored(book, key);
        let twice = restored(&once, key);
        for back in [&once, &twice] {
            assert_eq!(back.hold("a", &pin(key)), hold);
            assert_eq!(back.history("a", vendor()), book.history("a", vendor()));
        }
    }
    // The key a reinstall ended stays refused after the restore.
    let again = step(&paired(&restored(&fresh, 4), 1), &ready(&[1]));
    assert_eq!(installed(&again, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&again, 4), Ok(()));
    // A list that records none of it is its operator's word for the one key it names.
    let legacy = Book::default()
        .restored("a", &identity(0), &pin(1), None)
        .unwrap();
    assert_eq!(installed(&legacy, 1), Ok(()));
    let history = legacy.history("a", None).unwrap();
    assert_eq!(history.pins[0].route, Route::Unrecorded);
    assert_eq!(installed(&paired(&legacy, 2), 2), Ok(()), "never managed");
}

/// Every history a book can write is one a restore accepts and comes back to, whatever happened in
/// whichever order; and nothing in it lets a pairing in where the original refused one.
#[test]
fn every_history_a_book_writes_is_restored_to_itself() {
    type Move = fn(&Book) -> Book;
    let moves: [Move; 13] = [
        |b| published(b, &[]),
        |b| published(b, &[1, 2]),
        |b| published(b, &[2, 3]),
        |b| published(b, &[1, 2, 3]),
        |b| published(b, &[4, 5, 6]),
        |b| published(b, &[1, 2, 3, 3]),
        |b| published(b, &[2, 5, 5, 5, 5]),
        |b| step(b, &ready(&[1, 9])),
        |b| step(b, &ready(&[4])),
        |b| step(b, &introduced(&[7, 8])),
        |b| b.reinstalling("a", &identity(0)),
        |b| paired(b, 1),
        |b| paired(b, 4),
    ];
    let mut start = Book::default();
    start.enroll("a", &identity(0));
    let (mut level, mut tried) = (vec![start], 0);
    for _ in 0..4 {
        let next: Vec<Book> = level
            .iter()
            .flat_map(|book| moves.iter().map(|apply| apply(book)))
            .collect();
        for book in &next {
            let rented = book.paired.is_empty().then(vendor).flatten();
            let history = book.history("a", rented).unwrap();
            let Some(held) = history.active().map(|pin| pin.keys[0].clone()) else {
                if history.vendor.is_none() && history.installation == 0 {
                    continue;
                }
                assert_eq!(history.validate(&pin(1)), Ok(()), "{history:?}");
                continue;
            };
            let rental = book
                .active("a")
                .is_some_and(|pin| pin.source == Source::Published);
            if rental && history.vendor.is_none() {
                assert!(history.validate(&held).is_err(), "nobody to confirm it");
                continue;
            }
            assert_eq!(history.validate(&held), Ok(()), "{history:?}");
            let back = Book::default()
                .restored("a", &identity(0), &held, Some(&history))
                .unwrap();
            for key in 1..=9 {
                let expected = if rental {
                    Err(Halt::NoPin)
                } else {
                    installed(book, key)
                };
                assert_eq!(installed(&back, key), expected, "{history:?}");
            }
            tried += 1;
        }
        level = next;
    }
    assert!(tried > 5_000, "{tried}");
}

#[test]
fn a_history_no_book_could_have_written_is_refused() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let reset = whole.reinstalling("a", &identity(0));
    let good = step(&reset, &ready(&[4])).history("a", vendor()).unwrap();
    assert_eq!(good.validate(&pin(4)), Ok(()));
    assert!(good.adoptable(&pin(4)));
    assert!(good.validate(&pin(1)).is_err(), "not the active key");
    assert!(!good.adoptable(&pin(1)));
    let edits: [fn(&mut History); 16] = [
        |h| h.installation = 0,
        |h| h.installation = u64::MAX,
        |h| h.pins.reverse(),
        |h| h.pins[1].installation = 1,
        |h| h.pins[0].keys.clear(),
        |h| h.pins[0].keys[0].push('='),
        |h| h.pins[1].keys.truncate(2),
        |h| h.observations.truncate(1),
        |h| h.managed = false,
        // Pins the model would not have made: of a retired key, of two families, of another set,
        // beside a contradiction, or beside an operator's.
        |h| h.pins[0].keys.push(pin(1)),
        |h| h.pins[0].route = Route::LnvpsRetrieve,
        |h| h.pins[0].route = Route::Operator,
        |h| h.pins[1].keys[2] = pin(9),
        |h| h.observations[1].insert(0, vec![pin(1), pin(2)]),
        |h| h.observations[1].push(vec![pin(9)]),
        |h| {
            h.pins.push(HeldPin {
                route: Route::Operator,
                keys: vec![pin(8)],
                installation: 0,
            });
        },
    ];
    for (at, edit) in edits.iter().enumerate() {
        let mut bad = good.clone();
        edit(&mut bad);
        assert!(bad.validate(&pin(4)).is_err(), "edit {at}");
        let book = Book::default().restored("a", &identity(0), &pin(4), Some(&bad));
        assert!(book.is_err(), "edit {at}");
    }
    // A rental nobody can ask about would be held for ever.
    assert!(whole.history("a", None).unwrap().validate(&pin(1)).is_err());
    let rental = whole.history("a", vendor()).unwrap();
    assert!(rental.validate(&pin(1)).is_ok() && rental.adoptable(&pin(1)));
    let changed = published(&whole, &[1, 2, 4]);
    let changed = changed.history("a", vendor()).unwrap();
    assert!(changed.validate(&pin(1)).is_ok() && !changed.adoptable(&pin(1)));
    let none = Book::default().published("a", &identity(0), &[]);
    let none = none.history("a", None).unwrap();
    assert!(
        none.validate(&pin(1)).is_err(),
        "nobody to ask for its keys"
    );
}

#[test]
fn a_record_or_history_with_a_member_too_many_or_too_few_is_not_read() {
    let machine = || "a".to_string();
    let keys = vec![pin(1), pin(2)];
    let each = [
        Event::Reset {
            machine: machine(),
            into: System::Rescue,
        },
        Event::Reset {
            machine: machine(),
            into: System::Installed,
        },
        Event::RescueLast {
            machine: machine(),
            keys: None,
        },
        Event::ReadyToReset {
            machine: machine(),
            keys: keys.clone(),
        },
        Event::Attest {
            machine: machine(),
            per: Per::Boot(3),
            keys: keys.clone(),
            author: "ab".repeat(32),
        },
        Event::Published {
            machine: machine(),
            per: Per::Machine,
            keys: Vec::new(),
        },
        Event::Reinstall { machine: machine() },
        Event::Restore { machine: machine() },
        Event::Verify {
            machine: machine(),
            keys: Some(Vec::new()),
            authorized: false,
        },
        Event::Claim {
            machine: machine(),
            per: Per::Machine,
            keys,
        },
        Event::Connect {
            machine: machine(),
            system: System::Rescue,
            key: pin(1),
        },
        Event::Connect {
            machine: machine(),
            system: System::Installed,
            key: pin(1),
        },
    ];
    let optional = [
        ("keys", json!([pin(1)])),
        ("boot", json!(1)),
        ("author", json!("ab".repeat(32))),
        ("authorized", json!(true)),
        ("other", json!(1)),
    ];
    for event in each {
        let good = serde_json::to_value(&event).unwrap();
        assert_eq!(
            serde_json::from_value::<Event>(good.clone()).unwrap(),
            event
        );
        for (name, value) in &optional {
            let mut changed = good.clone();
            let members = changed.as_object_mut().unwrap();
            // A set and a boot some kinds may leave out read as the same kind without them.
            let free = matches!(
                (*name, good["seen"].as_str().unwrap()),
                ("keys", "rescue_last" | "verify") | ("boot", "attest" | "published" | "claim")
            );
            if members.remove(*name).is_none() {
                members.insert((*name).into(), value.clone());
            }
            let read = serde_json::from_value::<Event>(changed);
            assert_eq!(read.is_ok(), free, "{name}: {event:?}");
        }
    }
    let book = published(&Book::default(), &[1, 2, 3]);
    let good = json!(book.history("a", vendor()).unwrap());
    assert!(serde_json::from_value::<History>(good.clone()).is_ok());
    for path in ["", "/pins/0", "/vendor"] {
        let names: Vec<_> = good
            .pointer(path)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .collect();
        for name in names.into_iter().map(String::as_str).chain(["other"]) {
            let mut changed = good.clone();
            let members = changed.pointer_mut(path).unwrap().as_object_mut().unwrap();
            if members.remove(name).is_none() {
                members.insert(name.into(), json!(1));
            }
            assert!(
                serde_json::from_value::<History>(changed).is_err(),
                "{path} {name}"
            );
        }
    }
}

#[test]
fn a_stale_callback_reports_a_wrong_key_and_never_a_confirmation() {
    assert_eq!(while_stale(Ok(())), None);
    assert_eq!(while_stale(Err(Halt::ConfirmsReset)), None);
    for halt in [Halt::NoPin, Halt::Mismatch] {
        assert_eq!(while_stale(Err(halt)), Some(halt));
    }
}

#[test]
fn production_steps_run_with_every_guard_on() {
    let lean::Params {
        source_admits_pin,
        attest_author_matches,
        attest_single_use,
        attest_durable,
        attest_first_contact,
        published_complete,
        published_fresh,
        published_within,
        reinstall_retires_pin,
        installed_first_contact,
        ready_after_reinstall_fresh,
        restore_before_contact,
        restore_read_authorized,
        restore_saved_pin,
        restore_evidence_durable,
    } = lean::current_params();
    assert!(source_admits_pin && attest_author_matches && attest_single_use && attest_durable);
    assert!(attest_first_contact && published_complete && published_fresh && published_within);
    assert!(reinstall_retires_pin && installed_first_contact && ready_after_reinstall_fresh);
    assert!(restore_before_contact && restore_read_authorized);
    assert!(restore_saved_pin && restore_evidence_durable);
}

#[test]
fn only_canonical_names_enter_the_book() {
    let book = paired(&Book::default(), 1);
    let attest = |keys: Vec<String>, author: &str| Event::Attest {
        machine: "a".into(),
        per: Per::Machine,
        keys,
        author: author.into(),
    };
    let key = "0123456789abcdef".repeat(4);
    assert_eq!(attest(vec![pin(1)], &key).validate(), Ok(()));
    for event in [
        attest(vec![pin(1), format!("{}=", pin(2))], &key),
        attest(vec!["MD5:00".into()], &key),
        attest(vec![pin(1)], &key[1..]),
        attest(vec![pin(1)], &key.to_uppercase()),
    ] {
        event.validate().unwrap_err();
        let step = book.step(lean::current_params(), &event, true, &|_| None);
        assert!(step.is_err(), "{event:?}");
    }
    let unknown = Event::Reinstall {
        machine: "b".into(),
    };
    let step = book.step(lean::current_params(), &unknown, true, &|_| None);
    assert_eq!(step.err().unwrap(), UNKNOWN);
}
