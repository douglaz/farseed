//! Building from a release source archive (M14): `spec/` arrives as plain files with no git, so
//! the build checks it against `spec-tree.sha256`, the recorded content hash of every pinned file
//! an archive carries, instead of the submodule check. `build.rs` and `tests/spec_archive.rs` both compile this file.
//! `scripts/spec-tree.py` writes the manifest from the pinned submodule.

use std::path::Path;

/// The manifest, at the repository root.
pub const MANIFEST: &str = "spec-tree.sha256";

/// The pinned commit and every file of it an archive carries, sorted by path, with its SHA-256.
pub struct Manifest {
    pub commit: String,
    pub files: Vec<(String, String)>,
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `# comment` lines, one `commit <40 hex>` line, then `<64 hex>  <path>` lines in path order.
pub fn parse(text: &str) -> Result<Manifest, String> {
    let mut commit = None;
    let mut files: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(pin) = line.strip_prefix("commit ") {
            if commit.is_some() || !is_hex(pin, 40) {
                return Err(format!("{MANIFEST}: a bad or second commit line: {line:?}"));
            }
            commit = Some(pin.to_string());
            continue;
        }
        let (digest, path) = line
            .split_once("  ")
            .ok_or_else(|| format!("{MANIFEST}: not a hash line: {line:?}"))?;
        if !is_hex(digest, 64)
            || path.is_empty()
            || path.starts_with('/')
            || path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(format!("{MANIFEST}: not a hash line: {line:?}"));
        }
        if files.last().is_some_and(|(last, _)| last.as_str() >= path) {
            return Err(format!("{MANIFEST}: paths out of order at {path}"));
        }
        files.push((path.to_string(), digest.to_string()));
    }
    let commit = commit.ok_or_else(|| format!("{MANIFEST}: no commit line"))?;
    if files.is_empty() {
        return Err(format!("{MANIFEST}: lists no file"));
    }
    Ok(Manifest { commit, files })
}

/// Every file under `spec`, as paths relative to it.
fn walk(spec: &Path, at: &Path, out: &mut Vec<String>) -> Result<(), String> {
    let entries = std::fs::read_dir(at).map_err(|e| format!("{}: {e}", at.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_dir() {
            walk(spec, &path, out)?;
        } else {
            let relative = path.strip_prefix(spec).map_err(|e| e.to_string())?;
            out.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

/// `spec` holds exactly the manifest's files, each with its recorded hash.
pub fn verify(spec: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut found = Vec::new();
    walk(spec, spec, &mut found)?;
    found.sort();
    let listed: Vec<&str> = manifest.files.iter().map(|(p, _)| p.as_str()).collect();
    if let Some(extra) = found
        .iter()
        .find(|p| listed.binary_search(&p.as_str()).is_err())
    {
        return Err(format!(
            "spec/{extra} is not one of the files {MANIFEST} lists for the pinned tree {}, so this \
             build is not built from it",
            manifest.commit
        ));
    }
    for (path, digest) in &manifest.files {
        let bytes = std::fs::read(spec.join(path))
            .map_err(|e| format!("spec/{path}, listed in {MANIFEST}: {e}"))?;
        if hex(&sha256(&bytes)) != *digest {
            return Err(format!(
                "spec/{path} differs from the pinned tree {} ({MANIFEST}), so this build is \
                 not built from it",
                manifest.commit
            ));
        }
    }
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256. Build scripts may not gain dependencies, so the build carries its own.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    // The padding makes the message a whole number of blocks, and a block a whole number of words.
    let (blocks, rest) = message.as_chunks::<64>();
    assert!(rest.is_empty(), "padded message is whole blocks");
    let mut w = [0u32; 64];
    for block in blocks {
        let (words, rest) = block.as_chunks::<4>();
        assert!(rest.is_empty(), "a block is whole words");
        for (slot, word) in w.iter_mut().zip(words) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    let (chunks, rest) = out.as_chunks_mut::<4>();
    assert!(rest.is_empty(), "the digest is whole words");
    for (chunk, word) in chunks.iter_mut().zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}
