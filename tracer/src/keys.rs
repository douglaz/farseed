//! Fixture host keys and public-key encodings, never included in a wasm build.

use russh::keys::ssh_key::encoding::Decode;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey};

/// The host key the pin source pins for the machine `fixture`.
pub const HOST_KEY_PINNED: [u8; 32] = [
    0x75, 0x03, 0xda, 0x2f, 0x64, 0xb1, 0xe6, 0xfc, 0xba, 0x5f, 0x76, 0x5e, 0xeb, 0xb4, 0x00, 0xb7,
    0xe1, 0x8b, 0xc6, 0xf9, 0x59, 0x69, 0x04, 0x7b, 0x9f, 0x9e, 0x48, 0x56, 0x2b, 0x7d, 0x92, 0xe7,
];

/// Another host key, which the fixture sshd presents in the wrong-key case.
pub const HOST_KEY_OTHER: [u8; 32] = [
    0x68, 0x70, 0x51, 0x9b, 0x0d, 0x53, 0xd5, 0x68, 0x60, 0x63, 0xf6, 0x12, 0xb2, 0xed, 0x97, 0x81,
    0xc0, 0xe8, 0x99, 0x16, 0x46, 0x2d, 0x2a, 0xca, 0x5c, 0x76, 0x39, 0x37, 0xfb, 0x67, 0x55, 0xf1,
];

/// The fixture's P-256 host key: the scalar `n - 1`, whose point is the negated base point, so
/// nobody can take it for a secret.
const ECDSA_SCALAR: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x50,
];
const ECDSA_X: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const ECDSA_Y: [u8; 32] = [
    0xb0, 0x1c, 0xbd, 0x1c, 0x01, 0xe5, 0x80, 0x65, 0x71, 0x18, 0x14, 0xb5, 0x83, 0xf0, 0x61, 0xe9,
    0xd4, 0x31, 0xcc, 0xa9, 0x94, 0xce, 0xa1, 0x31, 0x34, 0x49, 0xbf, 0x97, 0xc8, 0x40, 0xae, 0x0a,
];

pub fn ecdsa() -> PrivateKey {
    let scalar = [&[0][..], &ECDSA_SCALAR].concat();
    let point = [&[4][..], &ECDSA_X, &ECDSA_Y].concat();
    let fields: [&[u8]; 4] = [b"ecdsa-sha2-nistp256", b"nistp256", &point, &scalar];
    let field = |bytes: &&[u8]| [&(bytes.len() as u32).to_be_bytes(), *bytes].concat();
    let blob = fields.iter().flat_map(field).collect::<Vec<_>>();
    let pair = KeypairData::decode(&mut blob.as_slice()).expect("a P-256 key pair");
    PrivateKey::new(pair, "").expect("a P-256 host key")
}

pub fn ed25519(seed: &[u8; 32]) -> PrivateKey {
    PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(seed)), "")
        .expect("an ed25519 key from 32 bytes")
}

pub fn fingerprint(seed: &[u8; 32]) -> String {
    ed25519(seed)
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string()
}

/// A relay key's public half: the x-only key an AUTH's `pubkey` carries.
pub fn relay_public(secret: &[u8; 32]) -> [u8; 32] {
    k256::schnorr::SigningKey::from_bytes(secret)
        .expect("a valid secp256k1 secret")
        .verifying_key()
        .to_bytes()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pin_source_pins_the_fixture_host_key() {
        let pins = tau_web::testonly::PINS;
        let pin = fingerprint(&HOST_KEY_PINNED);
        assert_eq!(
            pins,
            &[("fixture-other", pin.as_str()), ("fixture", pin.as_str())]
        );
        assert_ne!(fingerprint(&HOST_KEY_PINNED), fingerprint(&HOST_KEY_OTHER));
    }
}
