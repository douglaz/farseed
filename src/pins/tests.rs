use super::*;
use base64::Engine;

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
    book.paired("a", &identity(0), &pin(key), Route::Operator)
        .unwrap()
}

fn published(book: &Book, keys: &[u8]) -> Book {
    let keys = keys.iter().map(|key| pin(*key)).collect();
    book.published("a", &identity(0), keys).unwrap()
}

fn restored(book: &Book, key: u8) -> Book {
    let vendor = Vendor {
        origin: "https://provider.invalid".into(),
        vm_id: 11,
    };
    let history = book.history("a", Some(vendor)).unwrap();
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
    assert_eq!((history.installation, history.pins.len()), (0, 1));
    assert_eq!(history.observations, [[[pin(2)], [pin(1)]]]);
}

#[test]
fn a_name_approved_again_is_another_machine() {
    let old = paired(&Book::default(), 1);
    let new = old
        .paired("a", &identity(1), &pin(2), Route::Operator)
        .unwrap();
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
    // The stored target that follows names one of them and changes nothing.
    assert!(!whole.durably_differs(&paired(&whole, 1)));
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
    let mut withdrawn = whole.clone();
    withdrawn.withdraw("a");
    assert_eq!(installed(&withdrawn, 1), Err(Halt::NoPin));
}

#[test]
fn a_destructive_reset_ends_the_old_pin_and_its_replacement_must_be_fresh() {
    let book = paired(&paired(&Book::default(), 1), 2);
    let reset = book.reinstalling("a", &identity(0)).unwrap();
    assert!(book.durably_differs(&reset));
    let read = |key| Event::ReadyToReset {
        machine: "a".into(),
        keys: vec![pin(key)],
    };
    let step = |event| reset.step(lean::current_params(), &event, true, &|_| None);
    for retired in 1..=2 {
        assert_eq!(installed(&reset, retired), Err(Halt::NoPin));
        assert_eq!(reset.hold("a", &pin(retired)), Some(Hold::Retired));
        let again = step(read(retired)).unwrap();
        assert_eq!(installed(&again, retired), Err(Halt::NoPin));
        let again = paired(&reset, retired);
        assert_eq!(installed(&again, retired), Err(Halt::NoPin));
        assert!(
            !reset.durably_differs(&again),
            "refused, and left as it was"
        );
        let later = paired(&paired(&reset, 3), retired);
        assert_eq!(installed(&later, retired), Err(Halt::Mismatch));
        assert_eq!(installed(&later, 3), Ok(()));
    }
    assert_eq!(installed(&step(read(3)).unwrap(), 3), Ok(()));
    assert_eq!(installed(&paired(&reset, 3), 3), Ok(()));
}

#[test]
fn a_restore_keeps_routes_installations_and_readings() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let operator = paired(&Book::default(), 1);
    let retired = operator.reinstalling("a", &identity(0)).unwrap();
    let fresh = paired(&retired, 4);
    let partial = published(&Book::default(), &[1, 2]);
    for (book, key, hold) in [
        (&whole, 1, Some(Hold::Unverified)),
        (&published(&whole, &[1, 2, 4]), 1, Some(Hold::Contradicted)),
        (&operator, 1, None),
        (&retired, 1, Some(Hold::Retired)),
        (&fresh, 4, None),
        (&partial, 1, Some(Hold::Unpublished)),
    ] {
        let once = restored(book, key);
        let twice = restored(&once, key);
        for back in [&once, &twice] {
            assert_eq!(back.hold("a", &pin(key)), hold);
            assert_eq!(back.history("a", None), book.history("a", None));
        }
    }
    // The key a reinstall ended stays refused after the restore.
    let again = paired(&restored(&fresh, 4), 1);
    assert_eq!(installed(&again, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&again, 4), Ok(()));
    // A list that records none of it is its operator's word for the one key it names.
    let legacy = Book::default()
        .restored("a", &identity(0), &pin(1), None)
        .unwrap();
    assert_eq!(installed(&legacy, 1), Ok(()));
    let history = legacy.history("a", None).unwrap();
    assert_eq!(history.pins[0].route, Route::Unrecorded);
}

#[test]
fn a_history_no_book_could_have_written_is_refused() {
    let whole = published(&Book::default(), &[1, 2, 3]);
    let vendor = Some(Vendor {
        origin: "https://provider.invalid".into(),
        vm_id: 11,
    });
    let good = paired(&whole.reinstalling("a", &identity(0)).unwrap(), 4)
        .history("a", vendor.clone())
        .unwrap();
    assert_eq!(good.validate(&pin(4)), Ok(()));
    assert!(good.adoptable(&pin(4)));
    assert!(good.validate(&pin(1)).is_err(), "not the active key");
    assert!(!good.adoptable(&pin(1)));
    let edits: [fn(&mut History); 8] = [
        |h| h.installation = 0,
        |h| h.installation = u64::MAX,
        |h| h.pins.reverse(),
        |h| h.pins[1].installation = 1,
        |h| h.pins[0].keys.clear(),
        |h| h.pins[0].keys[0].push('='),
        |h| h.pins[1].keys.truncate(2),
        |h| h.observations.truncate(1),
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
    let rental = whole.history("a", vendor.clone()).unwrap();
    assert!(rental.validate(&pin(1)).is_ok() && rental.adoptable(&pin(1)));
    let changed = published(&whole, &[1, 2, 4]).history("a", vendor).unwrap();
    assert!(changed.validate(&pin(1)).is_ok() && !changed.adoptable(&pin(1)));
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
    let vendor = Vendor {
        origin: "https://provider.invalid".into(),
        vm_id: 11,
    };
    let book = published(&Book::default(), &[1, 2, 3]);
    let good = json!(book.history("a", Some(vendor)).unwrap());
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
