use super::*;

pub(crate) fn image() -> Value {
    json!({"id":3,"distribution":"archlinux","flavour":"base","version":"rolling","release_date":"2026-10-01T00:00:00Z","cpu_arch":"x86_64","default_username":"arch","encrypted":false,"popularity":0.1})
}
pub(crate) fn offer() -> Value {
    json!({"limits":{},"id":1,"name":"Small fixed","created":"2026-01-01T00:00:00Z","cpu":1,"memory":1073741824u64,"disk_size":10737418240u64,"disk_type":"ssd","disk_interface":"scsi","cpu_arch":"x86_64","cost_plan":{"id":1,"name":"Monthly","currency":"BTC","amount":1000000,"other_price":[],"interval_amount":1,"interval_type":"month"},"region":{"id":1,"name":"Dublin fixture","country_code":"IE","company_id":1}})
}
pub(crate) fn custom() -> Value {
    json!({"limits":{},"id":2,"name":"Custom fixture","region":{"id":2,"name":"London fixture","country_code":"GB","company_id":1},"cpu_arch":"x86_64","min_cpu":1,"max_cpu":8,"min_memory":1073741824u64,"max_memory":8589934592u64,"disks":[{"min_disk":10737418240u64,"max_disk":107374182400u64,"disk_type":"ssd","disk_interface":"scsi"}],"interval_amount":1,"interval_type":"month","transfer":{"min":100,"max":2000,"default":500},"network":{"min":100,"max":1000,"default":500}})
}
pub(crate) fn custom_resources() -> Value {
    json!({"pricing_id":2,"cpu":2,"memory":2147483648u64,"disk":21474836480u64,"disk_type":"ssd","disk_interface":"scsi","ip4_count":1,"ip6_count":0,"transfer_gb":500,"network_mbps":500})
}
pub(crate) fn selection(custom_order: bool) -> Selection {
    Selection {
        offer: if custom_order { custom() } else { offer() },
        image: image(),
        resources: custom_order.then(custom_resources),
        charge: Charge::parse(&offer()["cost_plan"]).unwrap(),
    }
}
/// Two machines' public RSA and P-256 host keys, made by `ssh-keygen`. Nothing holds their
/// private halves.
const RSA: [&str; 2] = [
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDN3pmW4ZGw2dCuK3I5edRrgFAkDdQvKc/6m6GASP9Fz2ECHPJTHlp474CyBitwq8NyhVN25VbJRBlCZVDFRhDGluuQatatVlYi8EbOy26y1pDL4QP+93tTd4ou9ibFPHtPWpXt/WkmuaaaxZuvCYQuwFrBFC5efNjrqrrN/QyJHUE02hHRyPBvd/OI1Ssh0cbbBACjCk3WdEk/5wIy43pPj8ratX+f/KFAvlAHxCF34elFD7PUOktZPc7y2I3ECG4pvLMhYrPb+AnCYssonLjuxDrkroVytUJtGdytZtJDQNNhWIM5aQkchTukyd7GAM0AztZEGjU3e/MfqBY8UG83",
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDHYAjS537jZsLGzy9mWmWXVptSfPymdYcCiZzJVo0zK+TudRsPLC7ZW9Du+LI+1Lrz2B1/fOM5SWgH0BKXF5F3xaIUvzo2UU8LD/NzilcNObqOeofqbVS2j+81ZQ6reGcEYQCQcl0DZiDiqLp2BJ4LtGfyDpZ80pxUzHbjD67iuc50XzDpsOXVjRc/sw/POji62yCQ0h/v1a8DRw5mtza44da1YWUk3AaehgQr4qu37qrm84LtovmX6ydfRPdfC0lwfky+Iqug1KWiugv0sIU26hUHew3gSfvSofrOX01MsHdFiHYDWdcbuKpwZ8h1VcGPv8UbtL0oBErTtBpvzb0z",
];
const ECDSA: [&str; 2] = [
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPcbJnBqCkHNMwYCKEEBnWCNkEw0jRm6e741na+pDvE+So1Rto/ExKEA6EwoydSSqWutjqY/CjJve+arXEL7M50=",
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGeo75Yc4hR+X1DTHoBZYUE6/4fFNpiIRVbcIx3gaFFRJ9pJxqljUj65ubJ7Nllvra3ORhx65WLDJr6f8a0q478=",
];
/// One published key, with the digest of whatever `blob` holds.
pub(crate) fn published(family: &str, blob: &[u8]) -> Value {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let digest = STANDARD_NO_PAD.encode(Sha256::digest(blob));
    let fingerprint = format!("SHA256:{digest}");
    json!({"key_type":family,"public_key":STANDARD.encode(blob),"fingerprint_sha256":fingerprint})
}
/// The host keys of the machine every fixture rents, or of another one.
pub(crate) fn publications(other: bool) -> [Value; 3] {
    let seed = [29 + u8::from(other); 32];
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    let mut wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
    wire.extend(public.as_bytes());
    let known = |text: &str| STANDARD.decode(text).unwrap();
    [
        published("ssh-ed25519", &wire),
        published("ssh-rsa", &known(RSA[usize::from(other)])),
        published("ecdsa-sha2-nistp256", &known(ECDSA[usize::from(other)])),
    ]
}
pub(crate) fn vm(selected: &Selection, vm_id: u64) -> Value {
    let mut template = if selected.resources.is_some() {
        offer()
    } else {
        selected.offer.clone()
    };
    template["cost_plan"] = serde_json::to_value(&selected.charge).unwrap();
    if let Some(r) = &selected.resources {
        template["id"] = 91.into();
        for field in ["cpu_arch", "cpu_mfg", "cpu_features"] {
            if let Some(value) = selected.offer.get(field) {
                template[field] = value.clone();
            } else {
                template.as_object_mut().unwrap().remove(field);
            }
        }
        template["region"] = selected.offer["region"].clone();
        // The provider's custom template repeats the ordered address counts.
        for field in [
            "cpu",
            "memory",
            "disk_type",
            "disk_interface",
            "ip4_count",
            "ip6_count",
        ] {
            template[field] = r[field].clone();
        }
        template["disk_size"] = r["disk"].clone();
        if let Some(transfer) = r.get("transfer_gb") {
            template["transfer_gb"] = transfer.clone();
        }
        template["limits"] = selected
            .offer
            .get("limits")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(network) = r.get("network_mbps") {
            template["limits"]["network_mbps"] = network.clone();
        }
    }
    // B947: create reconciliation keeps only unpaid machines, which the provider shows with `expires` and
    // `deleting_on` both null; the fixture now carries `deleting_on` as the provider's listing does.
    json!({"id":vm_id,"subscription_id":21,"expires":null,"deleting_on":null,"created":"2026-11-06T14:00:00Z","image":selected.image,"template":template,"ssh_key":{"id":7,"name":"tau-0","created":"2026-11-06T14:00:00Z"},"ip_assignments":[{"id":1,"ip":"192.0.2.10/24","gateway":"192.0.2.1"}],"status":{"state":"running","timestamp":1793973600u64},"auto_renewal_enabled":true,"host_ssh_keys":publications(false)})
}
pub(crate) const FIXTURE_PAYMENT_PATH: &str =
    "/api/v1/payment/4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const FIXTURE_PAYMENT_ID: &str =
    FIXTURE_PAYMENT_PATH.split_at("/api/v1/payment/".len()).1;

pub(crate) fn payment(vm: u64) -> Value {
    payment_with_invoice(vm, 0x4a, "12300n", Some(86400))
}

fn payment_with_invoice(vm: u64, hash_byte: u8, hrp_amount: &str, expiry: Option<u64>) -> Value {
    json!({"id":hex::encode([hash_byte; 32]),"vm_id":vm,"created":"2026-11-06T14:00:00Z","expires":"2026-11-07T14:00:00Z","amount":1000000,"tax":230000,"processing_fee":10000,"currency":"BTC","is_paid":false,"data":{"lightning":synthetic_lightning_invoice(hash_byte, hrp_amount, expiry)},"time":2592000,"is_upgrade":false})
}

pub(crate) fn billing_terms() -> BillingTerms {
    BillingTerms::parse(&payment(11)).unwrap()
}

// A synthetic wire invoice for the amount, payment hash, checksum and expiry checks.
// The page leaves signature verification to the wallet, so this fixture uses zero signature words.
pub(crate) fn recovered_invoice(hash_byte: u8, hrp_amount: &str, expiry: Option<u64>) -> Value {
    payment_with_invoice(11, hash_byte, hrp_amount, expiry)
}

pub(crate) fn synthetic_lightning_invoice(
    hash_byte: u8,
    hrp_amount: &str,
    expiry: Option<u64>,
) -> String {
    synthetic_invoice_on("lnbc", hash_byte, hrp_amount, expiry)
}

pub(crate) fn synthetic_invoice_on(
    network: &str,
    hash_byte: u8,
    hrp_amount: &str,
    expiry: Option<u64>,
) -> String {
    const ALPHABET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let prefix = format!("{network}{hrp_amount}");
    let created = timestamp("2026-11-06T14:00:00Z").unwrap();
    let mut words: Vec<u8> = (0..7)
        .rev()
        .map(|i| ((created >> (5 * i)) & 31) as u8)
        .collect();
    words.extend([1, 1, 20]); // p, 52 words
    let mut hash_bits = (0..256)
        .map(|bit| (hash_byte >> (7 - bit % 8)) & 1)
        .chain([0; 4]);
    words.extend((0..52).map(|_| {
        hash_bits
            .by_ref()
            .take(5)
            .fold(0, |word, bit| (word << 1) | bit)
    }));
    if let Some(expiry) = expiry {
        let fields: Vec<u8> = (1..13)
            .rev()
            .map(|i| ((expiry >> (5 * i)) & 31) as u8)
            .skip_while(|&word| word == 0)
            .chain([(expiry & 31) as u8])
            .collect();
        words.extend([6, 0, fields.len() as u8]); // x, tagged expiry
        words.extend(fields);
    }
    words.extend([0; 104]);
    let expanded = prefix
        .bytes()
        .map(|byte| byte >> 5)
        .chain([0])
        .chain(prefix.bytes().map(|byte| byte & 31))
        .chain(words.iter().copied())
        .chain([0; 6]);
    let generators = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let checksum = expanded.fold(1_u32, |sum, word| {
        let mut next = ((sum & 0x01ff_ffff) << 5) ^ u32::from(word);
        for (bit, generator) in generators.into_iter().enumerate() {
            if sum & (1 << (25 + bit)) != 0 {
                next ^= generator;
            }
        }
        next
    }) ^ 1;
    words.extend((0..6).rev().map(|i| ((checksum >> (5 * i)) & 31) as u8));
    let data: String = words
        .into_iter()
        .map(|word| char::from(ALPHABET[usize::from(word)]))
        .collect();
    format!("{prefix}1{data}")
}

#[test]
fn provisioning_recovered_invoice_verifies_amount_hash_checksum_and_expiry() {
    let created = timestamp("2026-11-06T14:00:00Z").unwrap();
    for (amount, expiry, expected_amount, expected_expiry) in [
        ("12300n", Some(197), 1_230_000, 197),
        ("8u", None, 800_000, 3600),
        ("8000001p", Some(60), 0, 0),
        ("", Some(60), 0, 0),
        ("0n", Some(60), 0, 0),
    ] {
        let mut row = recovered_invoice(0xa7, amount, expiry);
        let read = Vendor::Lnvps.lightning_invoice_terms(&row);
        if expected_amount == 0 {
            assert!(read.is_none(), "{amount}");
            continue;
        }
        let read = read.unwrap();
        assert_eq!(read.amount_millisats, expected_amount);
        assert_eq!(read.expires, created + expected_expiry);
        row["id"] = json!(hex::encode([0xa8; 32]));
        assert!(Vendor::Lnvps.lightning_invoice_terms(&row).is_none());
        row["id"] = json!(hex::encode([0xa7; 32]).to_ascii_uppercase());
        assert!(Vendor::Lnvps.lightning_invoice_terms(&row).is_some());
        let mut invoice = row["data"]["lightning"].as_str().unwrap().to_owned();
        let last = invoice.pop().unwrap();
        invoice.push(if last == 'q' { 'p' } else { 'q' });
        row["data"]["lightning"] = json!(invoice);
        assert!(Vendor::Lnvps.lightning_invoice_terms(&row).is_none());
    }
}

#[test]
fn provisioning_signs_exact_request_and_unique_read_identity() {
    let input = hex::encode([7; 32]);
    let account = Account::parse(input.as_bytes()).unwrap();
    let url = "https://provider.example.invalid/api/v1/vm";
    let body = b"{\"template_id\":1}";
    let first = account
        .authorization(url, "POST", Some(body), 42, &[1; 32])
        .unwrap();
    let event: Value = serde_json::from_slice(
        &STANDARD
            .decode(first.strip_prefix("Nostr ").unwrap())
            .unwrap(),
    )
    .unwrap();
    crate::relay_auth::verify_signature(&event).unwrap();
    assert_eq!(event["kind"], 27235);
    assert_eq!(event["pubkey"], account.public());
    assert_eq!(event["tags"][0], json!(["u", url]));
    assert_eq!(event["tags"][1], json!(["method", "POST"]));
    assert_eq!(
        event["tags"][3],
        json!(["payload", hex::encode(Sha256::digest(body))])
    );
    let second = account
        .authorization(url, "POST", Some(body), 42, &[2; 32])
        .unwrap();
    assert_ne!(*first, *second);
    let mut tampered = event;
    tampered["tags"][0][1] = "https://other.invalid/api/v1/vm".into();
    assert!(crate::relay_auth::verify_signature(&tampered).is_err());
}
#[test]
fn provisioning_selection_and_full_association_negative_controls() {
    for custom in [false, true] {
        let selected = selection(custom);
        selected.validate().unwrap();
        let matching = vm(&selected, 11);
        assert!(selected.matches(&matching, 7, timestamp("2026-11-06T14:00:00Z").unwrap()));
        for pointer in [
            "/ssh_key/id",
            "/image/id",
            "/template/cpu",
            "/template/memory",
            "/template/disk_size",
            "/template/region/id",
            "/template/cost_plan/amount",
        ] {
            let mut changed = matching.clone();
            *changed.pointer_mut(pointer).unwrap() = 999.into();
            assert!(
                !selected.matches(&changed, 7, timestamp("2026-11-06T14:00:00Z").unwrap()),
                "{pointer}"
            );
        }
        let mut encrypted = selected.clone();
        encrypted.image["encrypted"] = true.into();
        assert!(encrypted.validate().is_err());
        // The recipe distributions and NixOS validate; anything else is refused.
        for (distribution, supported) in [
            ("debian", true),
            ("ubuntu", true),
            ("archlinux", true),
            ("nixos", true),
            ("fedora", false),
            ("Debian", false),
        ] {
            let mut other = selected.clone();
            other.image["distribution"] = distribution.into();
            assert_eq!(other.validate().is_ok(), supported, "{distribution}");
        }
        let mut hourly = selected.clone();
        hourly.charge.interval_type = "hour".into();
        if custom {
            hourly.offer["interval_type"] = json!("hour");
        } else {
            hourly.offer["cost_plan"]["interval_type"] = json!("hour");
        }
        assert!(hourly.validate().is_err());
    }
    let mut bad = selection(true);
    bad.resources.as_mut().unwrap()["cpu"] = 9.into();
    assert!(bad.validate().is_err());
}
#[test]
fn provisioning_published_keys_keep_their_order_and_every_conflicting_key() {
    let [ed25519, rsa, ecdsa] = publications(false);
    let keys =
        |published: Value| Vendor::Lnvps.published_keys(&json!({"host_ssh_keys": published}));
    let name = |key: &Value| key["fingerprint_sha256"].as_str().unwrap().to_string();
    let expected = [&ed25519, &rsa, &ecdsa].map(name);
    let whole = PublishedKeys {
        complete: Some(expected.clone()),
        observed: expected.to_vec(),
        conflicting: false,
    };
    assert_eq!(whole.reading(true), expected);
    // Of a machine that may not be pinned, the same keys are only remembered.
    let [first, second, third] = &expected;
    let no_set = [first, second, third, third].map(String::clone);
    assert_eq!(whole.reading(false), no_set);
    // `CHN-R7`: one key of each family, in any order and however often each is repeated.
    for published in [
        json!([ecdsa, ed25519, rsa]),
        json!([ed25519, rsa, rsa, ecdsa, ecdsa, ed25519]),
    ] {
        assert_eq!(keys(published), whole);
    }
    let mut mislabelled = ecdsa.clone();
    mislabelled["key_type"] = "ssh-rsa".into();
    let mut wrong = rsa.clone();
    wrong["fingerprint_sha256"] = ecdsa["fingerprint_sha256"].clone();
    for second in [json!(null), mislabelled, wrong] {
        let partial = keys(json!([ed25519, second]));
        assert_eq!(partial.observed, expected[..1]);
        assert!(partial.complete.is_none() && !partial.conflicting);
        assert_eq!(partial.reading(true), expected[..1]);
    }
    // A key of a family that does not match leaves the others remembered and the set incomplete.
    let mut lying = ecdsa.clone();
    lying["fingerprint_sha256"] = "SHA256:other".into();
    let unclear = keys(json!([ed25519, rsa, ecdsa, lying]));
    assert_eq!((&unclear.complete, unclear.conflicting), (&None, false));
    assert_eq!(unclear.observed, expected);
    assert_eq!(unclear.reading(true), no_set);
    // Two different keys of one family are no set, and each is remembered. Their one reading is
    // longer than any without a conflict.
    for (at, other) in publications(true).iter().enumerate() {
        let conflicting = keys(json!([ed25519, rsa, ecdsa, other]));
        assert!(conflicting.complete.is_none() && conflicting.conflicting);
        let mut all = expected.to_vec();
        all.insert(at + 1, name(other));
        assert_eq!(conflicting.observed, all);
        let mut three = vec![&ed25519, &rsa, &ecdsa];
        three.remove((at + 1) % 3);
        three.push(other);
        let first = [&ed25519, &rsa, &ecdsa][at];
        let two = json!([first, other]);
        for keys in [conflicting, keys(json!(three)), keys(two)] {
            assert!(keys.conflicting, "family {at}");
            for valid in [true, false] {
                let mut reading = keys.reading(valid);
                assert_eq!(reading.len(), crate::pins::CONFLICT, "family {at}");
                reading.dedup();
                assert_eq!(reading, keys.observed);
            }
        }
    }
    assert_eq!(keys(json!(null)).reading(true), [""; 0]);
}

#[test]
fn provisioning_published_keys_are_whole_keys_of_their_family() {
    let field = |bytes: &[u8]| [&(bytes.len() as u32).to_be_bytes(), bytes].concat();
    let accepted = |family: &str, fields: &[&[u8]]| {
        let blob = fields.iter().flat_map(|bytes| field(bytes));
        let key = published(family, &blob.collect::<Vec<_>>());
        let keys = Vendor::Lnvps.published_keys(&json!({"host_ssh_keys": [key]}));
        !keys.observed.is_empty()
    };
    let rsa =
        |exponent: &[u8], modulus: &[u8]| accepted("ssh-rsa", &[b"ssh-rsa", exponent, modulus]);
    let modulus = |bytes: usize, first: u8, last: u8| {
        let mut modulus = vec![0x55; bytes];
        (modulus[0], modulus[bytes - 1]) = (first, last);
        [&[0][..], &modulus].concat()
    };
    let good = modulus(256, 0x80, 1);
    assert!(rsa(&[1, 0, 1], &good));
    assert!(rsa(&[3], &modulus(512, 0x80, 1)));
    for (exponent, modulus) in [
        (&[][..], good.clone()),
        (&[1], good.clone()),
        (&[2], good.clone()),
        (&[0, 3], good.clone()),
        (&[0x83], good.clone()),
        (&[1, 0, 1], modulus(255, 0x80, 1)),
        (&[1, 0, 1], modulus(256, 0x80, 2)),
        (&[1, 0, 1], modulus(2049, 0x80, 1)),
        (&[1, 0, 1], good[1..].to_vec()),
    ] {
        assert!(!rsa(exponent, &modulus), "{exponent:?} {}", modulus.len());
    }
    const P256: &str = "ecdsa-sha2-nistp256";
    let ecdsa = |curve: &[u8], point: &[u8]| accepted(P256, &[P256.as_bytes(), curve, point]);
    // The curve's base point, and the points of two generated keys.
    let base = concat!(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    );
    let known = ECDSA.map(|text| {
        let blob = STANDARD.decode(text).unwrap();
        blob[blob.len() - 65..].to_vec()
    });
    let real: Vec<Vec<u8>> = known
        .into_iter()
        .chain([hex::decode(base).unwrap()])
        .collect();
    for point in &real {
        assert!(ecdsa(b"nistp256", point));
        assert!(!ecdsa(b"nistp384", point));
        assert!(!ecdsa(b"nistp256", &point[..64]));
        assert!(!ecdsa(b"nistp256", &[&point[..], &[0]].concat()));
        // The same length, in the same form, and off the curve by one bit of either coordinate.
        for at in [1, 32, 33, 64] {
            let mut off = point.clone();
            off[at] ^= 1;
            assert!(!ecdsa(b"nistp256", &off), "{at}");
        }
        for form in [2, 3, 5] {
            let mut other = point.clone();
            other[0] = form;
            assert!(!ecdsa(b"nistp256", &other), "{form}");
        }
        let swapped = [&point[..1], &point[33..], &point[1..33]].concat();
        assert!(!ecdsa(b"nistp256", &swapped));
    }
    // Points on the curve, once a coordinate is read as the field's: x = 5 and y, and x = 5 + p.
    // A coordinate outside the field names the same point twice, so it is no encoding of it.
    let x5 = "0000000000000000000000000000000000000000000000000000000000000005";
    let y5 = "459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc";
    let x5p = "ffffffff00000001000000000000000000000001000000000000000000000004";
    let at = |x: &str, y: &str| hex::decode(format!("04{x}{y}")).unwrap();
    assert!(ecdsa(b"nistp256", &at(x5, y5)));
    // Zero is a coordinate like any other: (0, y) with y^2 = b is on the curve, and (0, 0) is not.
    let (x0, xp) = (
        "0".repeat(64),
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    );
    let y0 = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
    assert!(ecdsa(b"nistp256", &at(&x0, y0)));
    assert!(!ecdsa(b"nistp256", &at(&x0, &x0)));
    assert!(!ecdsa(b"nistp256", &at(xp, y0)));
    assert!(!ecdsa(b"nistp256", &at(y0, &x0)));
    assert!(!ecdsa(b"nistp256", &at(x5p, y5)));
    for point in [[4; 65], [7; 65], [0; 65]] {
        let mut point = point;
        point[0] = 4;
        assert!(!ecdsa(b"nistp256", &point));
    }
    // The all-zero Ed25519 key is one every signature can be forged for.
    assert!(!accepted("ssh-ed25519", &[b"ssh-ed25519", &[0; 32]]));
    assert!(!accepted("ssh-ed25519", &[b"ssh-ed25519", &[7; 31]]));
}

#[test]
fn provisioning_publication_requires_valid_key_and_local_fingerprint() {
    let mut vm = vm(&selection(false), 11);
    let (_, pin) = published_pin(&vm).unwrap();
    assert!(pin.starts_with("SHA256:"));
    assert_eq!(allocated_ipv4(&vm).unwrap(), "192.0.2.10");
    vm["host_ssh_keys"][0]["fingerprint_sha256"] = "SHA256:other".into();
    assert!(published_pin(&vm).is_err());
    vm["host_ssh_keys"] = json!([]);
    assert!(published_pin(&vm).is_err());
    for ip in [
        "127.0.0.1/8",
        "0.0.0.0/0",
        "192.0.2.1/33",
        "192.0.2.1",
        "evil.invalid/24",
    ] {
        vm["ip_assignments"][0]["ip"] = ip.into();
        assert!(allocated_ipv4(&vm).is_err());
    }
}
#[test]
fn provisioning_payment_link_period_amount_and_dates_are_required() {
    let expected = billing_terms();
    let initial = payment(11);
    assert!(suitable_payment(&initial, 11, &expected, 0));
    for (field, value) in [
        ("vm_id", json!(12)),
        ("time", json!(86400)),
        ("amount", json!(1)),
        ("is_upgrade", json!(true)),
        ("expires", json!("unknown")),
        ("currency", json!("EUR")),
    ] {
        let mut changed = initial.clone();
        changed[field] = value;
        assert!(!suitable_payment(&changed, 11, &expected, 0));
    }
    for bad in [
        "2026-02-30T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:00:00+00:00",
    ] {
        assert!(timestamp(bad).is_err());
    }
}

#[test]
fn provisioning_catalogue_validates_visible_fields_and_discards_unknown_metadata() {
    let mut offers = json!({"templates":[offer()],"custom_template":[custom()]});
    offers["templates"][0]["debug"] = "unpublished metadata".into();
    let (published, images) = catalogue_public(offers.clone(), json!([image()])).unwrap();
    assert!(published["templates"][0].get("debug").is_none());
    assert_eq!(images[0], image());
    for (pointer, value) in [
        ("/templates/0/name", json!({})),
        ("/templates/0/cpu", json!("one")),
        ("/templates/0/region/name", json!("x".repeat(129))),
        ("/templates/0/cost_plan/amount", json!(-1)),
        ("/custom_template/0/min_cpu", json!(100)),
    ] {
        let mut malformed = offers.clone();
        *malformed.pointer_mut(pointer).unwrap() = value;
        assert!(
            catalogue_public(malformed, json!([image()])).is_err(),
            "{pointer}"
        );
    }
    let mut hourly = offer();
    hourly["cost_plan"]["interval_type"] = "hour".into();
    let (published, _) = catalogue_public(json!({"templates":[hourly]}), json!([image()])).unwrap();
    assert_eq!(
        published["templates"][0]["cost_plan"]["interval_type"],
        "hour"
    );
    let mut malformed = image();
    malformed["encrypted"] = "false".into();
    assert!(catalogue_public(offers, json!([malformed])).is_err());
}

#[test]
fn provisioning_image_statistics_are_not_identity_or_approval_terms() {
    for custom in [false, true] {
        let selected = selection(custom);
        let mut current = selected.clone();
        current.image["popularity"] = json!(0.1001);
        assert!(selected.same_terms(&current));
        let mut observed = vm(&selected, 11);
        observed["image"]["popularity"] = json!(0.1001);
        assert!(selected.matches(&observed, 7, timestamp("2026-11-06T14:00:00Z").unwrap()));
        for (field, value) in [
            ("id", json!(4)),
            ("distribution", json!("debian")),
            ("flavour", json!("desktop")),
            ("version", json!("other")),
            ("release_date", json!("2026-10-02T00:00:00Z")),
            ("cpu_arch", json!("arm64")),
            ("default_username", json!("root")),
            ("encrypted", json!(true)),
        ] {
            let mut changed = current.clone();
            changed.image[field] = value.clone();
            assert!(!selected.same_terms(&changed), "{field}");
            observed["image"] = current.image.clone();
            observed["image"][field] = value;
            assert!(
                !selected.matches(&observed, 7, timestamp("2026-11-06T14:00:00Z").unwrap()),
                "{field}"
            );
        }
    }
}

#[test]
fn provisioning_cpu_constraints_and_fixed_limits_require_complete_consistent_evidence() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    for custom in [false, true] {
        let mut selected = selection(custom);
        selected.offer["cpu_mfg"] = json!("intel");
        selected.offer["cpu_features"] = json!(["AVX2", "AES"]);
        let mut matching = vm(&selected, 11);
        matching["template"]["cpu_arch"] = json!("X86_64");
        matching["template"]["cpu_mfg"] = json!("Intel");
        matching["template"]["cpu_features"] = json!(["aes", "fma", "avx2"]);
        assert!(selected.matches(&matching, 7, started));
        for (field, value) in [
            ("cpu_arch", json!(null)),
            ("cpu_arch", json!("arm64")),
            ("cpu_mfg", json!(null)),
            ("cpu_mfg", json!("amd")),
            ("cpu_features", json!(null)),
            ("cpu_features", json!(["AES"])),
        ] {
            let mut changed = matching.clone();
            changed["template"][field] = value;
            assert!(
                !selected.matches(&changed, 7, started),
                "CPU constraint must be evidenced"
            );
        }
        matching["cpu_arch"] = json!("arm64");
        assert!(
            !selected.matches(&matching, 7, started),
            "Host architecture cannot contradict the image"
        );
    }
    let mut selected = selection(false);
    selected.offer["limits"] = json!({"cpu_limit":0.5,"network_mbps":1000});
    selected.offer["transfer_gb"] = json!(500);
    let matching = vm(&selected, 11);
    assert!(selected.matches(&matching, 7, started));
    for pointer in [
        "/template/limits/cpu_limit",
        "/template/limits/network_mbps",
        "/template/transfer_gb",
    ] {
        let mut changed = matching.clone();
        *changed.pointer_mut(pointer).unwrap() = json!(1);
        assert!(
            !selected.matches(&changed, 7, started),
            "Advertised fixed limits must match"
        );
    }
    let mut missing = matching.clone();
    missing["template"]
        .as_object_mut()
        .unwrap()
        .remove("limits");
    assert!(!selected.matches(&missing, 7, started));
    let mut uncapped = selection(false);
    uncapped.offer["limits"] = json!({});
    assert!(!uncapped.matches(&matching, 7, started));
}

#[test]
fn provisioning_cpu_optional_and_feature_set_normalization_preserves_terms() {
    let mut first = offer();
    first["cpu_mfg"] = json!("Intel");
    first["cpu_features"] = json!(["AES", "AVX2", "AES"]);
    let mut second = first.clone();
    second["cpu_mfg"] = json!("intel");
    second["cpu_features"] = json!(["avx2", "aes"]);
    let (first, _) = catalogue_public(json!({"templates":[first]}), json!([image()])).unwrap();
    let (second, _) = catalogue_public(json!({"templates":[second]}), json!([image()])).unwrap();
    assert!(
        first == second,
        "Equivalent advertised CPU sets do not change terms"
    );
    let mut absent = offer();
    absent["cpu_mfg"] = json!(null);
    absent["cpu_features"] = json!(null);
    let (normalized, _) =
        catalogue_public(json!({"templates":[absent]}), json!([image()])).unwrap();
    assert!(normalized["templates"][0].get("cpu_mfg").is_none());
    assert!(normalized["templates"][0].get("cpu_features").is_none());
}

pub(crate) fn capped_selection() -> Selection {
    let mut selected = selection(true);
    selected.offer["limits"] = json!({"cpu_limit":0.5,"disk_iops_read":5000,
        "disk_iops_write":2500,"disk_mbps_read":500,"disk_mbps_write":250,
        "network_mbps":1000});
    selected
}

#[test]
fn provisioning_custom_inherited_caps_mismatched_refuse_association() {
    let selected = capped_selection();
    let mut observed = vm(&selected, 11);
    observed["template"]["limits"]["cpu_limit"] = json!(0.25);
    observed["template"]["limits"]["disk_iops_read"] = json!(2500);
    assert!(
        !selected.matches(&observed, 7, timestamp("2026-11-06T14:00:00Z").unwrap()),
        "custom inherited caps must match before association"
    );
}

#[test]
fn provisioning_custom_inherited_caps_missing_refuse_association() {
    let selected = capped_selection();
    let mut observed = vm(&selected, 11);
    observed["template"]["limits"] = json!({"network_mbps":500});
    assert!(
        !selected.matches(&observed, 7, timestamp("2026-11-06T14:00:00Z").unwrap()),
        "custom inherited caps must match before association"
    );
}

#[test]
fn provisioning_custom_limits_preserve_each_cap_uncapped_semantics_and_network_override() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    let selected = capped_selection();
    selected.validate().unwrap();
    let matching = vm(&selected, 11);
    assert_eq!(selected.offer["limits"]["network_mbps"], 1000);
    assert_eq!(matching["template"]["limits"]["network_mbps"], 500);
    assert!(
        selected.matches(&matching, 7, started),
        "explicit selected network overrides only network"
    );
    for field in [
        "cpu_limit",
        "disk_iops_read",
        "disk_iops_write",
        "disk_mbps_read",
        "disk_mbps_write",
        "network_mbps",
    ] {
        let mut changed = matching.clone();
        changed["template"]["limits"][field] = json!(1);
        assert!(!selected.matches(&changed, 7, started), "changed {field}");
        changed["template"]["limits"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(!selected.matches(&changed, 7, started), "missing {field}");
    }
    for limits in [json!({}), json!(null)] {
        let mut changed = matching.clone();
        changed["template"]["limits"] = limits;
        assert!(!selected.matches(&changed, 7, started));
    }
    for advertised in [None, Some(json!({}))] {
        let mut uncapped = selection(true);
        if let Some(limits) = advertised {
            uncapped.offer["limits"] = limits;
        } else {
            uncapped.offer.as_object_mut().unwrap().remove("limits");
            assert!(uncapped.validate().is_err());
            assert!(!uncapped.matches(&vm(&uncapped, 11), 7, started));
            continue;
        }
        let mut observed = vm(&uncapped, 11);
        assert!(uncapped.matches(&observed, 7, started));
        observed["template"]["limits"]["cpu_limit"] = json!(0.5);
        assert!(
            !uncapped.matches(&observed, 7, started),
            "uncapped cannot acquire an unapproved cap"
        );
    }
    let mut inherited = capped_selection();
    inherited.offer.as_object_mut().unwrap().remove("network");
    inherited
        .resources
        .as_mut()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("network_mbps");
    let observed = vm(&inherited, 11);
    assert_eq!(observed["template"]["limits"]["network_mbps"], 1000);
    assert!(inherited.matches(&observed, 7, started));
}

#[test]
fn provisioning_catalogue_and_selection_require_limits_objects() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    for custom_order in [false, true] {
        let valid = selection(custom_order);
        let observed = vm(&valid, 11);
        assert!(valid.validate().is_ok());
        assert!(valid.matches(&observed, 7, started));
        for missing in [true, false] {
            let mut selected = valid.clone();
            if missing {
                selected.offer.as_object_mut().unwrap().remove("limits");
            } else {
                selected.offer["limits"] = json!(null);
            }
            let offers = if custom_order {
                json!({"templates":[],"custom_template":[selected.offer]})
            } else {
                json!({"templates":[selected.offer]})
            };
            assert!(
                catalogue_public(offers, json!([image()])).is_err(),
                "missing limits object must refuse catalogue"
            );
            assert!(
                selected.validate().is_err(),
                "missing limits object must refuse selection"
            );
            let mut capped = observed.clone();
            capped["template"]["limits"] = json!({"cpu_limit":0.5});
            assert!(
                !selected.matches(&capped, 7, started),
                "fixed omitted limits must not authorize added caps"
            );
        }
        let mut missing_vm = observed.clone();
        missing_vm["template"]
            .as_object_mut()
            .unwrap()
            .remove("limits");
        assert!(
            !valid.matches(&missing_vm, 7, started),
            "missing returned cap evidence refuses association"
        );
    }
}

#[test]
fn provisioning_transfer_terms_preserve_unmetered_absence_and_validate_allowances() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    for custom_order in [false, true] {
        let mut selected = selection(custom_order);
        if custom_order {
            selected.offer.as_object_mut().unwrap().remove("transfer");
            selected
                .resources
                .as_mut()
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove("transfer_gb");
        }
        selected.validate().unwrap();
        let matching = vm(&selected, 11);
        assert!(selected.matches(&matching, 7, started));
        for cap in [
            json!(0),
            json!(1),
            json!(null),
            json!("500"),
            json!(-1),
            json!(0.5),
        ] {
            let mut changed = matching.clone();
            changed["template"]["transfer_gb"] = cap.clone();
            assert!(
                !selected.matches(&changed, 7, started),
                "unmetered offer cannot acquire a transfer cap: {cap}"
            );
        }
        for invalid in [json!(null), json!("500"), json!(-1), json!(0.5)] {
            let mut malformed = selected.clone();
            malformed.offer["transfer_gb"] = invalid;
            assert!(malformed.validate().is_err());
            let offers = if custom_order {
                json!({"templates":[],"custom_template":[malformed.offer]})
            } else {
                json!({"templates":[malformed.offer]})
            };
            assert!(catalogue_public(offers, json!([image()])).is_err());
        }
        let mut metered = selection(custom_order);
        if !custom_order {
            metered.offer["transfer_gb"] = json!(500);
        }
        metered.validate().unwrap();
        let mut observed = vm(&metered, 11);
        assert!(metered.matches(&observed, 7, started));
        observed["template"]["transfer_gb"] = json!(1);
        assert!(!metered.matches(&observed, 7, started));
        observed["template"]
            .as_object_mut()
            .unwrap()
            .remove("transfer_gb");
        assert!(!metered.matches(&observed, 7, started));
    }
}

#[test]
fn provisioning_origin_strict_grammar_and_normalization() {
    for (input, expected) in [
        ("https://example.invalid", "https://example.invalid"),
        ("https://0xhost", "https://0xhost"),
        ("https://box.0xzz", "https://box.0xzz"),
        ("https://box.0xzz./", "https://box.0xzz."),
        ("https://example.invalid/", "https://example.invalid"),
        ("https://EXAMPLE.invalid:443/", "https://example.invalid"),
        (
            "https://example.invalid:8443",
            "https://example.invalid:8443",
        ),
        ("https://127.0.0.1:18443/", "https://127.0.0.1:18443"),
        ("https://[::1]:18443/", "https://[::1]:18443"),
        ("https://[2001:0DB8::1]:443", "https://[2001:db8::1]"),
        ("https://[::ffff:192.0.2.1]/", "https://[::ffff:c000:201]"),
    ] {
        assert_eq!(provider_origin(input).unwrap(), expected);
    }
    for input in [
        "",
        "http://example.invalid",
        "HTTPS://example.invalid",
        "https://",
        "https:///",
        "https://@example.invalid",
        "https://user:pass@example.invalid",
        "https://example.invalid?",
        "https://example.invalid#",
        "https://example.invalid/?q=1",
        "https://example.invalid/#x",
        "https://example.invalid/a",
        "https://example.invalid/.",
        "https://example.invalid/..",
        "https://example.invalid/a/../",
        "https://example.invalid/%2e/",
        "https://example.invalid//",
        "https://example.invalid\\",
        " https://example.invalid",
        "https://example.invalid ",
        "https://example.\ninvalid",
        "https://example.invalid\t/",
        "https://example.invalid\0",
        "https://[::1",
        "https://::1",
        "https://[127.0.0.1]",
        "https://[::gg]",
        "https://[::1]suffix",
        "https://example.invalid:",
        "https://example.invalid:-1",
        "https://example.invalid:65536",
        "https://example.invalid:443:1",
        "https://example.invalid:+443",
        "https://127.1",
        "https://0177.0.0.1",
        "https://0x7f000001",
        "https://2130706433",
        "https://256.0.0.1",
        "https://example..invalid",
        "https://-example.invalid",
    ] {
        let reason = provider_origin(input).expect_err("forbidden origin must refuse");
        assert!(!reason.contains(input) || input.is_empty());
        assert!(reason.contains("HTTPS provider origin"));
    }
}

#[test]
fn provisioning_decoded_missing_is_bounded_to_read_only_routes_and_error_objects() {
    let paths = [
        "/api/v1/vm/11",
        "/api/v1/vm/11/payments?limit=100&offset=0",
        FIXTURE_PAYMENT_PATH,
    ];
    for path in paths {
        for body in [
            br#"{"error":"Resource not found"}"#.as_slice(),
            br#"{"error":"VM not found"}"#,
            br#"{"error":""}"#,
        ] {
            assert!(decoded_missing("GET", path, 404, body));
            for status in [200, 401, 403, 500] {
                assert!(!decoded_missing("GET", path, status, body));
            }
        }
        for body in [
            b"".as_slice(),
            b"missing",
            b"<html>missing</html>",
            b"{",
            br#"{"error":null}"#,
            br#"{"error":404}"#,
            br#"{"error":{}}"#,
            br#"{"data":{"error":"missing"}}"#,
            br#"[{"error":"missing"}]"#,
        ] {
            assert!(!decoded_missing("GET", path, 404, body));
        }
    }
    for path in [
        "/api/v1/vm",
        "/api/v1/vm/templates",
        "/api/v1/ssh-key",
        "/api/v1/vm/11/renew?method=lightning&intervals=1",
        "/api/v1/vm/11/renew/quote?method=lightning&intervals=1",
    ] {
        assert!(!decoded_missing(
            "GET",
            path,
            404,
            br#"{"error":"missing"}"#
        ));
    }
    assert!(!decoded_missing(
        "POST",
        "/api/v1/vm/11",
        404,
        br#"{"error":"missing"}"#
    ));
}

#[test]
fn provisioning_readiness_comparison_uses_state_key_set_and_ipv4_only() {
    let old = vm(&selection(false), 11);
    let mut fresh = old.clone();
    fresh["status"]["uptime"] = json!(999);
    fresh["status"]["timestamp"] = json!(999);
    fresh["ip_assignments"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ip":"2001:db8::1/64"}));
    assert!(same_readiness(&old, &fresh).unwrap());
    let mut no_ipv4 = old.clone();
    no_ipv4["ip_assignments"] = json!([]);
    fresh["ip_assignments"] = json!([{"ip":"2001:db8::2/64"}]);
    assert!(same_readiness(&no_ipv4, &fresh).unwrap());
    fresh["status"]["state"] = json!("starting");
    assert!(!same_readiness(&no_ipv4, &fresh).unwrap());
    fresh = old.clone();
    fresh["ip_assignments"][0]["ip"] = json!("192.0.2.20/24");
    assert!(!same_readiness(&old, &fresh).unwrap());
    fresh = old.clone();
    fresh["host_ssh_keys"] = json!([]);
    assert!(!same_readiness(&old, &fresh).unwrap());
}

/// A custom order for one IPv4 and one IPv6 address, as the public provider's custom offer sells it.
pub(crate) fn dual_stack_selection() -> Selection {
    let mut selected = selection(true);
    selected.resources.as_mut().unwrap()["ip6_count"] = 1.into();
    selected
}
/// An unpaid custom machine in the shape the public provider lists it: the template repeats the
/// ordered address counts and no address is assigned until payment.
fn unpaid_custom_vm(selected: &Selection) -> Value {
    let mut machine = vm(selected, 11);
    machine["ip_assignments"] = json!([]);
    machine["status"] = json!({"timestamp":0,"state":"unknown"});
    machine["host_ssh_keys"] = json!([]);
    machine
}
const V4: &str = "192.0.2.10/24";
const V6: &str = "2001:db8::10/64";
fn assigned(ips: &[&str]) -> Value {
    json!(
        ips.iter()
            .enumerate()
            .map(|(i, ip)| json!({"id":i + 1,"ip":ip}))
            .collect::<Vec<_>>()
    )
}

#[test]
fn provisioning_custom_unpaid_machine_associates_on_template_address_counts() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    let selected = dual_stack_selection();
    selected.validate().unwrap();
    let unpaid = unpaid_custom_vm(&selected);
    assert_eq!(unpaid["template"]["ip4_count"], 1);
    assert_eq!(unpaid["template"]["ip6_count"], 1);
    assert!(
        selected.matches(&unpaid, 7, started),
        "empty address list before payment"
    );
    // The template's counts must be present numbers equal to the order's.
    for (field, value) in [
        ("ip4_count", Some(json!(2))),
        ("ip4_count", Some(json!(0))),
        ("ip6_count", Some(json!(0))),
        ("ip6_count", Some(json!(2))),
        ("ip4_count", Some(json!(null))),
        ("ip6_count", Some(json!("1"))),
        ("ip4_count", None),
        ("ip6_count", None),
    ] {
        let mut changed = unpaid.clone();
        match &value {
            Some(value) => changed["template"][field] = value.clone(),
            None => {
                changed["template"].as_object_mut().unwrap().remove(field);
            }
        }
        assert!(!selected.matches(&changed, 7, started), "{field} {value:?}");
    }
    // A list that is not empty never holds more of either family than the order. A partial list
    // associates: readiness, not association, waits for the exact counts.
    for (ips, matches) in [
        (&[V4, V6][..], true),
        (&[V6, V4][..], true),
        (&[V4][..], true),
        (&[V6][..], true),
        (&[V4, "192.0.2.11/24"][..], false),
        (&[V4, V6, "2001:db8::11/64"][..], false),
        (&[V4, V6, "192.0.2.11/24"][..], false),
        (&[V6, "2001:db8::11/64"][..], false),
    ] {
        let mut changed = unpaid.clone();
        changed["ip_assignments"] = assigned(ips);
        assert_eq!(selected.matches(&changed, 7, started), matches, "{ips:?}");
    }
    // An order without IPv6 refuses any IPv6 address.
    let v4_only = selection(true);
    let mut changed = unpaid_custom_vm(&v4_only);
    assert!(v4_only.matches(&changed, 7, started));
    changed["ip_assignments"] = assigned(&[V6]);
    assert!(!v4_only.matches(&changed, 7, started));
    // Every other comparison still applies to a machine without addresses.
    for pointer in [
        "/ssh_key/id",
        "/image/id",
        "/template/cpu",
        "/template/memory",
        "/template/disk_size",
        "/template/region/id",
        "/template/cost_plan/amount",
        "/template/transfer_gb",
        "/template/limits/network_mbps",
    ] {
        let mut changed = unpaid.clone();
        *changed.pointer_mut(pointer).unwrap() = 999.into();
        assert!(!selected.matches(&changed, 7, started), "{pointer}");
    }
    for created in ["2026-11-06T13:58:59Z", "2026-11-06T14:02:01Z"] {
        let mut changed = unpaid.clone();
        changed["created"] = json!(created);
        assert!(!selected.matches(&changed, 7, started), "{created}");
    }
}

#[test]
fn provisioning_fixed_offer_association_ignores_address_counts_as_before() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    let fixed = selection(false);
    let mut machine = vm(&fixed, 11);
    for ips in [
        &[][..],
        &[V4][..],
        &[V4, V6][..],
        &[V4, "192.0.2.11/24", V6, V6][..],
    ] {
        machine["ip_assignments"] = assigned(ips);
        assert!(fixed.matches(&machine, 7, started), "{ips:?}");
    }
    machine["template"]["ip4_count"] = json!(5);
    machine["template"]["ip6_count"] = json!(5);
    assert!(fixed.matches(&machine, 7, started));
}

#[test]
fn provisioning_custom_handoff_waits_for_exactly_the_ordered_addresses() {
    let selected = dual_stack_selection();
    let mut machine = vm(&selected, 11);
    let host = |machine: &Value| Vendor::Lnvps.handoff_host(&selected, machine);
    for ips in [
        &[][..],
        &[V4][..],
        &[V6][..],
        &[V4, V6, "2001:db8::11/64"][..],
        &[V4, "192.0.2.11/24", V6][..],
    ] {
        machine["ip_assignments"] = assigned(ips);
        let wait = host(&machine).map(drop);
        assert_eq!(Vendor::Lnvps.readiness_kind(&wait), "address", "{ips:?}");
    }
    for ips in [&[V4, V6][..], &[V6, V4][..]] {
        machine["ip_assignments"] = assigned(ips);
        assert_eq!(host(&machine).unwrap(), "192.0.2.10", "{ips:?}");
    }
    // An unusable IPv4 is not counted, so the purchase waits for a usable one.
    machine["ip_assignments"] = assigned(&["127.0.0.1/8", V6]);
    assert_eq!(
        Vendor::Lnvps.readiness_kind(&host(&machine).map(drop)),
        "address"
    );
    // A fixed offer keeps the single allocated IPv4 rule.
    let fixed = selection(false);
    let mut machine = vm(&fixed, 11);
    for ips in [&[V4][..], &[V4, V6][..], &[V6, V4, "2001:db8::11/64"][..]] {
        machine["ip_assignments"] = assigned(ips);
        assert_eq!(
            Vendor::Lnvps.handoff_host(&fixed, &machine).unwrap(),
            "192.0.2.10"
        );
        assert_eq!(
            Vendor::Lnvps.handoff_host(&fixed, &machine),
            allocated_ipv4(&machine)
        );
    }
    machine["ip_assignments"] = assigned(&[V6]);
    assert_eq!(
        Vendor::Lnvps.handoff_host(&fixed, &machine),
        allocated_ipv4(&machine)
    );
    assert_eq!(
        Vendor::Lnvps.readiness_kind(&allocated_ipv4(&machine).map(drop)),
        "address"
    );
}

#[test]
fn provisioning_custom_handoff_counts_only_usable_addresses() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    let selected = dual_stack_selection();
    let mut machine = vm(&selected, 11);
    let host = |machine: &Value| Vendor::Lnvps.handoff_host(&selected, machine);
    // Each entry must be a usable address of its family; anything else waits, never hands off.
    for unusable in [
        "invalid:ipv6",
        "2001:db8::10/129",
        "2001:db8::10/x",
        "2001:db8::10/",
        "::1",
        "::1/128",
        "::",
        "ff02::1",
        "ff02::1/64",
        "2001:db8::10%eth0",
    ] {
        machine["ip_assignments"] = assigned(&[V4, unusable]);
        assert_eq!(
            Vendor::Lnvps.readiness_kind(&host(&machine).map(drop)),
            "address",
            "{unusable}"
        );
    }
    for unusable in [
        "192.0.2.300/24",
        "192.0.2.10",
        "192.0.2.10/33",
        "0.0.0.0/0",
        "224.0.0.1/24",
        "169.254.0.1/16",
        "not-an-address",
    ] {
        machine["ip_assignments"] = assigned(&[unusable, V6]);
        assert_eq!(
            Vendor::Lnvps.readiness_kind(&host(&machine).map(drop)),
            "address",
            "{unusable}"
        );
    }
    for entry in [
        json!({"id":1}),
        json!({"id":1,"ip":null}),
        json!({"id":1,"ip":7}),
    ] {
        machine["ip_assignments"] = json!([{"id":2,"ip":V4}, {"id":3,"ip":V6}, entry]);
        assert_eq!(
            Vendor::Lnvps.readiness_kind(&host(&machine).map(drop)),
            "address",
            "{entry}"
        );
    }
    // A valid entry at the exact count must not be hidden by an unusable extra one.
    machine["ip_assignments"] = assigned(&[V4, V6, "invalid:ipv6"]);
    assert_eq!(
        Vendor::Lnvps.readiness_kind(&host(&machine).map(drop)),
        "address"
    );
    // An IPv6 counts with or without its prefix.
    for v6 in [
        "2001:db8::1/64",
        "2001:db8::1",
        "2001:db8::1/128",
        "2001:db8::1/0",
    ] {
        machine["ip_assignments"] = assigned(&[V4, v6]);
        assert_eq!(host(&machine).unwrap(), "192.0.2.10", "{v6}");
    }
    // At association an entry of neither family means no match, whatever the counts.
    let unpaid = unpaid_custom_vm(&selected);
    for ips in [
        &["invalid:ipv6"][..],
        &["192.0.2.10"][..],
        &[V4, "2001:db8::10/129"][..],
        &["ff02::1"][..],
        &["not-an-address"][..],
    ] {
        let mut changed = unpaid.clone();
        changed["ip_assignments"] = assigned(ips);
        assert!(!selected.matches(&changed, 7, started), "{ips:?}");
    }
    let mut changed = unpaid.clone();
    changed["ip_assignments"] = json!([{"id":1}]);
    assert!(!selected.matches(&changed, 7, started));
    for ips in [&["2001:db8::1"][..], &[V4, "2001:db8::1/64"][..]] {
        changed["ip_assignments"] = assigned(ips);
        assert!(selected.matches(&changed, 7, started), "{ips:?}");
    }
    // A reading of the associated machine leaves its addresses to the handoff: excess or
    // unusable lists still match, while every other comparison applies.
    for ips in [
        &[V4, V6, "2001:db8::11/64"][..],
        &[V4, "192.0.2.11/24", V6][..],
        &[V4, "invalid:ipv6"][..],
    ] {
        changed["ip_assignments"] = assigned(ips);
        assert!(!selected.matches(&changed, 7, started), "{ips:?}");
        assert!(
            Vendor::Lnvps.matches(&selected, &changed, &7.into(), started, started, false),
            "{ips:?}"
        );
    }
    changed["template"]["cpu"] = json!(999);
    assert!(!Vendor::Lnvps.matches(&selected, &changed, &7.into(), started, started, false));
    changed = unpaid.clone();
    changed["template"]["ip6_count"] = json!(2);
    assert!(!Vendor::Lnvps.matches(&selected, &changed, &7.into(), started, started, false));
}

#[test]
fn provisioning_only_an_explicit_true_catalogue_flag_names_a_honouring_provider() {
    let catalogue = |flag: Option<Value>| {
        let mut reply = json!({"templates":[offer()],"custom_template":[custom()]});
        if let Some(flag) = flag {
            reply["honours_order_id"] = flag;
        }
        reply
    };
    assert!(Vendor::Lnvps.honours_order_id(&catalogue(Some(json!(true)))));
    for flag in [
        None,
        Some(json!(false)),
        Some(json!(null)),
        Some(json!("true")),
        Some(json!(1)),
        Some(json!([true])),
        Some(json!({"value":true})),
    ] {
        assert!(!Vendor::Lnvps.honours_order_id(&catalogue(flag)));
    }
    // The flag belongs to the catalogue reply itself, not to an offer inside it.
    let mut nested = catalogue(None);
    nested["templates"][0]["honours_order_id"] = json!(true);
    assert!(!Vendor::Lnvps.honours_order_id(&nested));
}

#[test]
fn provisioning_match_window_reaches_the_latest_send_of_the_same_order_id() {
    let started = timestamp("2026-11-06T14:00:00Z").unwrap();
    let selected = selection(false);
    let at = |time: &str| {
        let mut machine = vm(&selected, 11);
        machine["created"] = json!(time);
        machine
    };
    let late = at("2026-11-06T14:10:00Z");
    // Without a re-send the window is the first send's, as before.
    assert!(selected.matches(&at("2026-11-06T14:02:00Z"), 7, started));
    assert!(!selected.matches(&late, 7, started));
    assert!(!Vendor::Lnvps.matches(&selected, &late, &7.into(), started, started, true));
    // A re-send at 14:10 admits the machine it created and still the original Order's.
    let resent = started + 600;
    assert!(Vendor::Lnvps.matches(&selected, &late, &7.into(), started, resent, true));
    assert!(Vendor::Lnvps.matches(
        &selected,
        &at("2026-11-06T14:00:00Z"),
        &7.into(),
        started,
        resent,
        true
    ));
    assert!(!Vendor::Lnvps.matches(
        &selected,
        &at("2026-11-06T14:12:01Z"),
        &7.into(),
        started,
        resent,
        true
    ));
    assert!(!Vendor::Lnvps.matches(
        &selected,
        &at("2026-11-06T13:58:59Z"),
        &7.into(),
        started,
        resent,
        true
    ));
    // A latest send earlier than the first never narrows the window.
    assert!(Vendor::Lnvps.matches(
        &selected,
        &at("2026-11-06T14:02:00Z"),
        &7.into(),
        started,
        started - 300,
        true
    ));
}

#[test]
fn provisioning_an_answered_catalogue_offers_exactly_the_approved_offer_before_any_image_read() {
    let public = |templates: Value| {
        Vendor::Lnvps
            .catalogue_public(
                json!({"templates":templates,"custom_template":[custom()]}),
                json!([]),
            )
            .unwrap()
            .0
    };
    let offers = public(json!([offer()]));
    let approved = offers["templates"][0].clone();
    let approved_custom = offers["custom_template"][0].clone();
    assert!(Vendor::Lnvps.offers_exactly(&offers, false, &approved));
    assert!(Vendor::Lnvps.offers_exactly(&offers, true, &approved_custom));
    // The list the approval came from decides: a fixed offer is not a custom one.
    assert!(!Vendor::Lnvps.offers_exactly(&offers, true, &approved));
    // A changed fixed price, a withdrawn offer or a missing list is no longer the approved offer.
    let mut repriced = offer();
    repriced["cost_plan"]["amount"] = json!(2000000);
    assert!(!Vendor::Lnvps.offers_exactly(&public(json!([repriced])), false, &approved));
    assert!(!Vendor::Lnvps.offers_exactly(&public(json!([])), false, &approved));
    assert!(!Vendor::Lnvps.offers_exactly(&json!({}), false, &approved));
}

#[test]
fn relay_pass_reply_binds_status_variants_to_requested_operation() {
    let now = 1_800_000_000u64;
    let terms = json!({
        "operator": "Example relay",
        "price_sat": 100,
        "length_secs": 86400,
        "max_destinations": 4
    });
    let recorded = json!({"status": "recorded"}).to_string();
    let none = json!({"status": "none", "terms": terms}).to_string();
    let active = json!({"status": "active", "expires": now + 3600, "remaining": 2}).to_string();
    let expired = json!({"status": "expired", "expires": now - 60, "remaining": 1}).to_string();
    let revoked = json!({"status": "revoked"}).to_string();

    // R6 review-6 P2: "recorded" is valid only for "record", never for "status" or "buy".
    assert!(parse_relay_pass_reply("status", 200, &recorded, now).is_err());
    assert!(parse_relay_pass_reply("buy", 200, &recorded, now).is_err());
    assert!(parse_relay_pass_reply("revoke", 200, &recorded, now).is_err());
    assert_eq!(
        parse_relay_pass_reply("record", 200, &recorded, now).unwrap(),
        json!({"status": "recorded"})
    );

    // "record" accepts only "recorded".
    assert!(parse_relay_pass_reply("record", 200, &active, now).is_err());
    assert!(parse_relay_pass_reply("record", 200, &none, now).is_err());
    assert!(parse_relay_pass_reply("record", 200, &revoked, now).is_err());

    // A relay refuses with 403: only a registration tells it from an unusable reply.
    let refused = json!({"status": "refused"}).to_string();
    assert_eq!(
        parse_relay_pass_reply("record", 403, &refused, now).unwrap(),
        json!({"status": "refused"})
    );
    assert!(parse_relay_pass_reply("record", 200, &refused, now).is_err());
    assert!(parse_relay_pass_reply("status", 403, &refused, now).is_err());

    // A relay that sells nothing now is told from one that gives no usable answer.
    for (sent, shown) in [
        (json!("sales-off"), "sales-off"),
        (json!("sales-paused"), "sales-paused"),
        (json!("purchase-limit"), "purchase-limit"),
        (
            json!("payment-check-in-progress"),
            "payment-check-in-progress",
        ),
        (json!("invoice-unconfirmed"), "invoice-unconfirmed"),
        (json!("payment-unavailable"), "payment-unavailable"),
        (json!("<b>"), "other"),
        (Value::Null, "other"),
    ] {
        let closed = json!({"status": "unavailable", "reason": sent}).to_string();
        for op in ["status", "buy"] {
            assert_eq!(
                parse_relay_pass_reply(op, 200, &closed, now).unwrap(),
                json!({"status": "unavailable", "reason": shown})
            );
        }
        assert!(parse_relay_pass_reply("record", 200, &closed, now).is_err());
    }

    // "none" is valid for "status", never for "buy".
    assert_eq!(
        parse_relay_pass_reply("status", 200, &none, now).unwrap()["status"],
        "none"
    );
    assert!(parse_relay_pass_reply("buy", 200, &none, now).is_err());

    // "active", "expired", and "revoked" validate for "status" and "buy", preserving expiry info.
    assert_eq!(
        parse_relay_pass_reply("status", 200, &active, now).unwrap(),
        json!({"status": "active", "remaining": 2, "expires": now + 3600})
    );
    assert_eq!(
        parse_relay_pass_reply("buy", 200, &active, now).unwrap()["remaining"],
        2
    );
    assert_eq!(
        parse_relay_pass_reply("status", 200, &expired, now).unwrap(),
        json!({"status": "expired", "expires": now - 60, "remaining": 1})
    );
    assert_eq!(
        parse_relay_pass_reply("revoke", 200, &revoked, now).unwrap(),
        json!({"status": "revoked"})
    );
    // An active reply with a non-future expiry is rejected.
    let stale_active = json!({"status": "active", "expires": now, "remaining": 2}).to_string();
    assert!(parse_relay_pass_reply("status", 200, &stale_active, now).is_err());
}

#[test]
fn a_local_clock_past_the_invoice_expiry_keeps_a_pending_relay_reply_pending() {
    let payment = recovered_invoice(7, "1u", Some(3600));
    let invoice = payment["data"]["lightning"].clone();
    let Some(terms) = lnvps::lightning_invoice_terms(&payment) else {
        panic!("fixture invoice parses");
    };
    let reply = json!({
        "status": "pending",
        "id": payment["id"],
        "invoice": invoice,
        "terms": {
            "operator": "Example relay",
            "price_sat": terms.amount_millisats / 1000,
            "length_secs": 86400,
            "max_destinations": 4
        }
    })
    .to_string();
    // Before expiry the invoice is shown, with its expiry for the journal.
    let open = parse_relay_pass_reply("buy", 402, &reply, terms.expires - 1).unwrap();
    assert_eq!(open["status"], "pending");
    assert_eq!(open["invoice_expires"], terms.expires);
    assert_eq!(open["invoice"], invoice);
    // The relay answers "pending" while a payment settles, and the local clock can jump: past
    // expiry the reply stays pending, however far, with no invoice left to pay.
    for ahead in [0, 599, 600, 10 * 365 * 86400] {
        let late = parse_relay_pass_reply("status", 402, &reply, terms.expires + ahead).unwrap();
        assert_eq!(late["status"], "pending", "{ahead} s past expiry");
        assert_eq!(late["invoice_expires"], terms.expires);
        assert!(late.get("invoice").is_none());
    }
    // Never for a record or revoke request.
    assert!(parse_relay_pass_reply("record", 402, &reply, terms.expires + 600).is_err());
}
