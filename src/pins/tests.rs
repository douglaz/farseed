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

#[test]
fn the_operators_word_replaces_a_pin_and_may_go_back_to_an_earlier_one() {
    let first = Book::default().paired("a", &identity(0), &pin(1)).unwrap();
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
    let same = first.paired("a", &identity(0), &pin(1)).unwrap();
    assert!(!first.durably_differs(&same));
    let second = first.paired("a", &identity(0), &pin(2)).unwrap();
    assert_eq!(installed(&second, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&second, 2), Ok(()));
    let back = second.paired("a", &identity(0), &pin(1)).unwrap();
    assert_eq!(installed(&back, 1), Ok(()));
    assert_eq!(installed(&back, 2), Err(Halt::Mismatch));
}

#[test]
fn a_name_approved_again_is_another_machine() {
    let old = Book::default().paired("a", &identity(0), &pin(1)).unwrap();
    let new = old.paired("a", &identity(1), &pin(2)).unwrap();
    assert_eq!(installed(&new, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&new, 2), Ok(()));
    let mut waiting = old.clone();
    waiting.enroll("a", &identity(1));
    assert_eq!(installed(&waiting, 1), Err(Halt::NoPin));
}

#[test]
fn a_rental_is_held_to_its_whole_published_set_or_to_its_one_supported_key() {
    let keys = vec![pin(1), pin(2), pin(3)];
    let whole = Book::default()
        .handed_off("a", &identity(0), keys.clone(), &pin(1))
        .unwrap();
    for key in 1..=3 {
        assert_eq!(installed(&whole, key), Ok(()));
    }
    // The stored target that follows names one of them and changes nothing.
    let target = whole.paired("a", &identity(0), &pin(1)).unwrap();
    assert!(!whole.durably_differs(&target));
    assert_eq!(installed(&target, 3), Ok(()));

    let partial = Book::default()
        .handed_off("a", &identity(0), keys[..2].to_vec(), &pin(1))
        .unwrap();
    assert_eq!(installed(&partial, 1), Ok(()));
    assert_eq!(installed(&partial, 2), Err(Halt::Mismatch));
    // A set the selected key is not in never decides for it.
    let other = Book::default()
        .handed_off("a", &identity(0), keys, &pin(4))
        .unwrap();
    assert_eq!(installed(&other, 1), Err(Halt::Mismatch));
    assert_eq!(installed(&other, 4), Ok(()));
}

#[test]
fn a_destructive_reset_ends_the_old_pin_and_its_replacement_must_be_fresh() {
    let book = Book::default().paired("a", &identity(0), &pin(1)).unwrap();
    let reset = book.reinstalling("a", &identity(0)).unwrap();
    assert!(book.durably_differs(&reset));
    assert_eq!(installed(&reset, 1), Err(Halt::NoPin));
    let read = |key| Event::ReadyToReset {
        machine: "a".into(),
        keys: vec![pin(key)],
    };
    let step = |event| reset.step(lean::current_params(), &event, true, |_| None);
    assert_eq!(installed(&step(read(1)).unwrap(), 1), Err(Halt::NoPin));
    assert_eq!(installed(&step(read(2)).unwrap(), 2), Ok(()));
}

#[test]
fn only_canonical_names_enter_the_book() {
    let book = Book::default().paired("a", &identity(0), &pin(1)).unwrap();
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
        let step = book.step(lean::current_params(), &event, true, |_| None);
        assert!(step.is_err(), "{event:?}");
    }
    let unknown = Event::Reinstall {
        machine: "b".into(),
    };
    let step = book.step(lean::current_params(), &unknown, true, |_| None);
    assert_eq!(step.err().unwrap(), UNKNOWN);
}
