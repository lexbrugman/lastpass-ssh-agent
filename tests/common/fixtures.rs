//! The throwaway keypairs under `tests/fixtures`, as the tests name them.
//!
//! Shared by the unit tests (through `testutil`) and the crates under
//! `tests/`, each of which declares this file as a module of its own.
#![allow(dead_code)] // each crate uses the keys it needs

pub const ED25519: &str = include_str!("../fixtures/ed25519");
pub const ED25519_PUB: &str = include_str!("../fixtures/ed25519.pub");
/// A host certificate over `ED25519` as `ssh-keygen -s ca -h` issues one when
/// given no `-V`: valid forever, which it writes as the largest 64-bit number.
pub const ED25519_HOST_CERT: &str = include_str!("../fixtures/ed25519_host_cert.pub");
pub const ED25519_PW: &str = include_str!("../fixtures/ed25519_pw");
pub const ED25519_PW_PUB: &str = include_str!("../fixtures/ed25519_pw.pub");
/// Encrypted with the same passphrase as `ED25519_PW`, under 1025 KDF rounds.
pub const ED25519_SLOW_KDF: &str = include_str!("../fixtures/ed25519_slow_kdf");
pub const ED25519_SLOW_KDF_PUB: &str = include_str!("../fixtures/ed25519_slow_kdf.pub");
pub const RSA: &str = include_str!("../fixtures/rsa");
pub const RSA_PUB: &str = include_str!("../fixtures/rsa.pub");
pub const ECDSA: &str = include_str!("../fixtures/ecdsa");
pub const ECDSA_PUB: &str = include_str!("../fixtures/ecdsa.pub");
/// On the one curve no key is served on: a host's key, where it is used.
pub const ECDSA_P521: &str = include_str!("../fixtures/ecdsa_p521");
pub const SK_ED25519_PUB: &str = include_str!("../fixtures/sk_ed25519.pub");
/// Put together by hand from `ECDSA_PUB`'s point: no device ever held it.
pub const SK_ECDSA_PUB: &str = include_str!("../fixtures/sk_ecdsa.pub");

/// Write a config file as a user would have it: theirs alone to write. Said
/// outright rather than left to the umask the tests happen to run under,
/// which decides whether the agent will read it at all.
pub fn write_config(path: &std::path::Path, toml: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, toml).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
