//! The 1.x upgrade contract (`docs/upgrade.md`): the golden vault the 1.0 release candidate made
//! opens in every later build, and a vault from a later format is refused unchanged.
use super::*;

const GOLDEN: &str = "tests/fixtures/golden-vault-1.0";
/// A published fixture passphrase: the vault holds nothing but fixture values.
const GOLDEN_PASSPHRASE: &[u8] = b"golden vault 1.0 fixture passphrase";
const ACCOUNT: &[u8] = b"golden-fixture-account-not-a-real-key";
const OPERATOR: &[u8] = b"golden-fixture-operator-key-not-real";

fn passphrase() -> LocalPassphrase {
    LocalPassphrase::new(GOLDEN_PASSPHRASE.to_vec())
}

fn golden_files(fixture: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(fixture);
    let mut files = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if name == ENVELOPE || is_record_name(&name) {
            files.insert(name, std::fs::read(&path).unwrap());
        }
    }
    files
}

fn open(
    files: std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<Store<MemoryStorage>, String> {
    block_on(unlock(
        MemoryStorage::with_files(files),
        &Pbkdf2,
        passphrase(),
    ))
}

fn first_record_format(store: &Store<MemoryStorage>, bytes: &[u8]) -> u64 {
    let reader = Store::new(
        store.storage.clone(),
        DataKey(store.key.0),
        store.id.clone(),
    );
    let (_, plaintext) = reader.open_record(FIRST, bytes).unwrap();
    #[derive(Deserialize)]
    struct Version {
        journal_version: u64,
    }
    let version: Version = serde_json::from_slice(&plaintext).unwrap();
    version.journal_version
}

fn masked(store: &Store<MemoryStorage>, value: &[u8]) -> bool {
    let output = json!({ "stdout": String::from_utf8(value.to_vec()).unwrap() });
    let protected = store.protect_output(&output).unwrap();
    protected != output
        && !protected
            .to_string()
            .contains(std::str::from_utf8(value).unwrap())
}

#[test]
fn golden_vault_1_0_opens_with_its_records_and_keeps_appending() {
    let files = golden_files(GOLDEN);
    let records = files.keys().filter(|name| is_record_name(name)).count() as u64;
    assert!(
        records >= 8,
        "the fixture holds the release candidate's records"
    );
    let mut store = open(files.clone()).expect("the 1.0 golden vault opens");
    assert_eq!(store.next, records, "every record replays");
    assert_eq!(first_record_format(&store, &files["0"]), 5);
    // Held values from the vault protect output from unlock on, before anything is entered.
    assert!(masked(&store, ACCOUNT), "the account credential is held");
    assert!(masked(&store, OPERATOR), "the operator key record is held");
    assert!(store.holdings_stamp().is_some());
    let sessions = store.sessions();
    assert!(
        sessions
            .iter()
            .any(|session| session["bound_set"] == json!(["fixture"])),
        "the admitted session replays: {sessions:?}"
    );
    // A later build continues the same vault: it appends, and the result opens again.
    block_on(store.hold_operator_key(b"later-build-operator-key-fixture")).unwrap();
    let reopened = block_on(unlock(
        MemoryStorage::with_files(store.storage.files()),
        &Pbkdf2,
        passphrase(),
    ))
    .unwrap();
    assert_eq!(reopened.next, records + 1);
    // Opening never rewrote what the release candidate wrote.
    let after = store.storage.files();
    for (name, bytes) in &files {
        assert_eq!(&after[name], bytes, "{name} unchanged");
    }
}

#[test]
fn golden_vault_1_1_opens_unchanged() {
    let files = golden_files("tests/fixtures/golden-vault-1.1");
    let store = open(files.clone()).unwrap();
    assert_eq!(store.next, (files.len() - 1) as u64);
    assert_eq!(store.storage.files(), files);
}

#[test]
fn golden_vault_m13_opens_unchanged_and_keeps_appending() {
    let files = golden_files("tests/fixtures/golden-vault-m13");
    let mut store = open(files.clone()).expect("the format-4 vault made by M13 opens");
    assert_eq!(first_record_format(&store, &files["0"]), 4);
    assert_eq!(store.storage.files(), files);

    let key = hex::encode(random::<16>().unwrap());
    block_on(store.hold_operator_key(key.as_bytes())).unwrap();
    let after = store.storage.files();
    for (name, bytes) in &files {
        assert_eq!(&after[name], bytes, "{name} unchanged");
    }
    assert!(masked(&open(after).unwrap(), key.as_bytes()));
}

#[test]
fn golden_vault_newer_format_is_refused_unchanged_with_a_plain_message() {
    let files = golden_files(GOLDEN);
    // A later envelope version: refused before the passphrase is even tried.
    let mut newer = files.clone();
    let mut envelope: Value = serde_json::from_slice(&newer[ENVELOPE]).unwrap();
    envelope["version"] = 2.into();
    newer.insert(ENVELOPE.into(), serde_json::to_vec(&envelope).unwrap());
    let storage = MemoryStorage::with_files(newer.clone());
    let refusal = block_on(unlock(storage.clone(), &Pbkdf2, passphrase()))
        .err()
        .expect("a newer envelope is refused");
    assert!(refusal.contains(journal::NEWER), "{refusal}");
    assert_eq!(storage.files(), newer, "nothing was written");

    // A later journal version in the last record: refused, and nothing changes.
    let store = open(files.clone()).unwrap();
    let last = store.next - 1;
    let mut record: RecordJson = serde_json::from_slice(&files[&last.to_string()]).unwrap();
    let nonce: [u8; 12] = random().unwrap();
    record.nonce = URL_SAFE_NO_PAD.encode(nonce);
    record.ciphertext = URL_SAFE_NO_PAD.encode(
        cipher(&store.key.0)
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: br#"{"journal_version":9,"event":{"later":{}}}"#,
                    aad: record_aad(&store.id, EVENT, last, &record.previous).as_bytes(),
                },
            )
            .unwrap(),
    );
    let mut later = files.clone();
    later.insert(last.to_string(), serde_json::to_vec(&record).unwrap());
    let storage = MemoryStorage::with_files(later.clone());
    let refusal = block_on(unlock(storage.clone(), &Pbkdf2, passphrase()))
        .err()
        .expect("a newer journal record is refused");
    assert!(refusal.contains(journal::NEWER), "{refusal}");
    assert!(refusal.contains("Data was left unchanged"), "{refusal}");
    assert_eq!(storage.files(), later, "nothing was written");
}

/// The 1.0.0 contract read from the other side: a build that reads up to format 5 still opens the
/// golden vault after this build appends records 1.0.0 knows, meets the first format 6 record,
/// refuses it as newer and writes nothing.
#[test]
fn a_format_5_reader_refuses_a_format_6_record_unchanged() {
    let format_5 = |files: &std::collections::BTreeMap<String, Vec<u8>>| {
        let storage = MemoryStorage::with_files(files.clone());
        let opened = journal::as_reader_of(5, || {
            block_on(unlock(storage.clone(), &Pbkdf2, passphrase())).map(|s| s.next)
        });
        assert_eq!(&storage.files(), files, "the storage is byte-identical");
        opened
    };
    let mut store = open(golden_files(GOLDEN)).unwrap();
    block_on(store.hold_operator_key(b"format-5-operator-key-fixture")).unwrap();
    let identity = block_on(store.allocate(Family::Machines)).unwrap();
    assert_eq!(
        format_5(&store.storage.files()),
        Ok(store.next),
        "records 1.0.0 knows keep the vault readable by it"
    );

    block_on(store.fail_unsent(identity)).unwrap();
    let files = store.storage.files();
    assert_eq!(
        open(files.clone()).map(|s| s.next),
        Ok(store.next),
        "this build opens what it wrote"
    );
    let refusal = format_5(&files).expect_err("a format 5 reader refuses format 6");
    assert!(refusal.contains(journal::NEWER), "{refusal}");
    assert!(refusal.contains("Data was left unchanged"), "{refusal}");
}

/// Writes the golden vault: `FARSEED_GOLDEN_VAULT_OUT=DIR cargo test --lib write_golden_vault --
/// --ignored`. Run once by the 1.0 release candidate; later builds only read the result.
#[test]
#[ignore = "writes the fixture; run by hand for a new golden vault"]
fn write_golden_vault() {
    let out = std::env::var("FARSEED_GOLDEN_VAULT_OUT").expect("FARSEED_GOLDEN_VAULT_OUT");
    let mut s = block_on(create(MemoryStorage::default(), &Pbkdf2, passphrase())).unwrap();
    block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
    block_on(s.approve_setup(crate::dispatch::fixture_setup())).unwrap();
    for m in ["fixture", "fixture-other"] {
        block_on(s.answer_class(m.into(), crate::dispatch::ClassAnswer::No)).unwrap();
    }
    block_on(s.admit_fixture("fixture")).unwrap();
    block_on(
        s.set_inference_account(crate::credential::InferenceAccountCredential::new(
            ACCOUNT.to_vec(),
        )),
    )
    .unwrap();
    block_on(s.hold_operator_key(OPERATOR)).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    for (name, bytes) in s.storage.files() {
        std::fs::write(std::path::Path::new(&out).join(name), bytes).unwrap();
    }
}

#[test]
#[ignore = "writes synthetic files for the previous version's unmodified reader"]
fn write_certificate_compatibility_vaults() {
    let out = std::path::PathBuf::from(std::env::var_os("FARSEED_CERT_COMPAT_OUT").unwrap());
    let mut store = open(golden_files("tests/fixtures/golden-vault-1.1")).unwrap();
    block_on(store.hold_operator_key(b"compatibility-fixture-operator-key")).unwrap();
    let write = |name: &str, store: &Store<MemoryStorage>| {
        let dir = out.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        for (filename, contents) in store.storage.files() {
            std::fs::write(dir.join(filename), contents).unwrap();
        }
    };
    write("ordinary", &store);
    std::fs::write(
        out.join("export"),
        store.server_list().unwrap()["code"].as_str().unwrap(),
    )
    .unwrap();
    block_on(store.prepare_host_certificate("fixture", false)).unwrap();
    write("introduced", &store);
}
