// The exact, short-needle path, with supplied credentials and prepared bytes.
// Neither the allocation wipe on drop nor the refusal text affects the result.
struct Zeroizing;
impl Zeroizing {
    fn new<T>(value: T) -> T {
        value
    }
}
mod poc {
    pub mod wait {
        pub const REDACTION_MARKER: &str = "refused";
    }
}
struct Redacted {
    bytes: Vec<u8>,
}
struct Held<'a>(&'a [&'a [u8]]);
impl Held<'_> {
    fn matches(&self, bytes: &[u8], mut found: impl FnMut(usize, usize) -> bool) -> bool {
        for needle in self.0 {
            if credential_matches(bytes, needle, |start| found(start, start + needle.len())) {
                return true;
            }
        }
        false
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn merge() {
    let n: usize = kani::any();
    kani::assume(n <= 3);
    let ranges: [(u8, u8); 3] = kani::any();
    let ranges = ranges.map(|(a, b)| (a as usize, b as usize));
    let pos = kani::any::<u8>() as usize;
    kani::assume(pos < 6);
    let mut previous = 0;
    let mut covered = false;
    let mut joined = false;
    for (i, j) in ranges.into_iter().take(n) {
        kani::assume(previous <= i && i < j && j <= 6);
        previous = i;
        covered |= i <= pos && pos < j;
        joined |= i < pos && pos < j;
    }
    let bytes = [0u8; 6];
    let mut start_here = false;
    let mut marked = false;
    let mut cursor = 0;
    for (start, end) in merge_sorted(ranges.into_iter().take(n)) {
        let _ = &bytes[cursor..start];
        assert!(start < end && end <= bytes.len());
        start_here |= start == pos;
        marked |= start <= pos && pos < end;
        cursor = end;
    }
    let _ = &bytes[cursor..];
    assert!(marked == covered, "interval coverage");
    assert!(start_here == (covered && !joined), "interval boundary");
}

// At the final decision the entire output is arbitrary, even at marker junctions.
#[kani::proof]
#[kani::unwind(14)]
fn rescan() {
    let body: [u8; 12] = kani::any();
    let n = usize::from(kani::any::<u8>());
    kani::assume(n <= body.len());
    check_scan(&body[..n], kani::any(), kani::any());
}

fn check_scan(body: &[u8], a: [u8; 2], b: [u8; 1]) {
    let n = body.len();
    let secrets = [a.as_slice(), b.as_slice()];
    if let Ok(out) = finish(body.to_vec(), &Held(&secrets)) {
        assert!(out.bytes.len() == n, "rescan changed output length");
        for k in 0..n {
            assert!(out.bytes[k] != b[0], "one-byte credential survived");
            if k + 1 < n {
                assert!(
                    out.bytes[k] != a[0] || out.bytes[k + 1] != a[1],
                    "two-byte credential survived"
                );
            }
        }
    }
}

fn check(body: &[u8], secrets: &[&[u8]]) {
    let mut ranges = Vec::new();
    let held = Held(secrets);
    held.matches(body, |start, end| {
        ranges.push((start, end));
        false
    });
    if let Ok(out) = replace_matches(body, ranges, &held) {
        for secret in secrets {
            if !secret.is_empty() {
                for window in out.bytes.windows(secret.len()) {
                    assert!(window != *secret, "held bytes survived");
                }
            }
        }
    }
}

#[kani::proof]
#[kani::unwind(32)]
fn junction() {
    check(b"abc", &[b"ab", b"bc"]);
    check(b"xx", &[b"x", b"><"]);
    check(&[1, 2, 3], &[&[2], b"\x01<redacted>\x03"]);
}
