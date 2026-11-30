use rsa::BoxedUint;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::{Sha256, Sha512};
use signature::Signer;
use ssh_agent_lib::proto::signature as sigflag;
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, EcdsaCurve, PrivateKey, Signature};

#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error("client requested ssh-rsa (SHA-1) — refused; every OpenSSH since 7.2 requests SHA-2")]
    RefusedSha1,

    #[error("unsupported key type {0}")]
    UnsupportedKeyType(String),

    #[error("signing failed: {0}")]
    Crypto(String),
}

/// The algorithms `sign_with_key` can actually produce a signature for.
/// Keys of any other type are not advertised: an identity we would refuse
/// to sign with is worse than no identity at all.
pub const fn can_sign(algorithm: &Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::Ed25519
            | Algorithm::Rsa { .. }
            // P-521 is built in to verify a host's key in a session binding,
            // and that is all it is here for: nothing signs with one, so a
            // vault key on that curve is not offered
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384
            }
    )
}

/// The widest RSA modulus served. A signature costs roughly the cube of the
/// width, on the thread every other request waits on, and the key is the
/// vault item's to choose; this is the widest `ssh` itself will use.
pub const MAX_RSA_BITS: usize = 16_384;

/// The bits in an RSA key's modulus, and `None` for every other key. Zero for
/// a modulus that is not a positive number, which no RSA key has. Asked where
/// a key is accepted to be served: signing only ever uses a private key whose
/// public half is the served one.
pub fn rsa_bits(key: &KeyData) -> Option<usize> {
    let KeyData::Rsa(rsa) = key else {
        return None;
    };
    let modulus = rsa.n.as_positive_bytes().unwrap_or_default();
    // the bits the modulus has, not the bytes it is stored in
    let unused = modulus.first().map_or(0, |top| top.leading_zeros());
    Some(modulus.len() * 8 - unused as usize)
}

/// Crypto-layer failures (RSA component conversion, signature encoding,
/// the actual signing operation) are not constructible from a key that
/// parsed correctly, so these error edges are excluded from coverage.
#[cfg_attr(coverage_nightly, coverage(off))]
fn crypto_err<E: std::fmt::Display>(e: E) -> SignError {
    SignError::Crypto(e.to_string())
}

/// RSA cannot go through ssh-key 0.6.7's own `Signer`: it hard-codes
/// rsa-sha2-512 (ignoring the flags) and its `RsaKeypair -> rsa::RsaPrivateKey`
/// conversion passes `p` twice. So the components are converted here and the
/// digest comes from the request flags.
///
/// Every component is stored at the modulus's width: the modulus is public,
/// so the size of a secret one never decides how much arithmetic is done.
/// That is also why the constructor is the wide-primes one for every key —
/// the default refuses a key whose primes differ in size, and choosing
/// between the two per key would be choosing on a secret.
pub fn sign_with_key(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Signature, SignError> {
    match key.key_data() {
        KeypairData::Rsa(rsa_keypair) => {
            let n = BoxedUint::from_be_slice_vartime(positive_bytes(&rsa_keypair.public.n)?);
            let width = n.bits_precision();
            let private = rsa::PrivateKey::from_components_with_wide_primes(
                n,
                to_uint(&rsa_keypair.public.e, width)?,
                to_uint(&rsa_keypair.private.d, width)?,
                vec![
                    to_uint(&rsa_keypair.private.p, width)?,
                    to_uint(&rsa_keypair.private.q, width)?,
                ],
            )
            .map_err(crypto_err)?;

            let (algorithm, signature) = if flags & sigflag::RSA_SHA2_512 != 0 {
                ("rsa-sha2-512", sign_rsa::<Sha512>(private, data)?)
            } else if flags & sigflag::RSA_SHA2_256 != 0 {
                ("rsa-sha2-256", sign_rsa::<Sha256>(private, data)?)
            } else {
                return Err(SignError::RefusedSha1);
            };
            Signature::new(Algorithm::new(algorithm).map_err(crypto_err)?, signature)
                .map_err(crypto_err)
        }
        KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) => key.try_sign(data).map_err(crypto_err),
        other => Err(SignError::UnsupportedKeyType(
            other
                .algorithm()
                .map_or_else(|_| "unknown".into(), |a| a.to_string()),
        )),
    }
}

fn sign_rsa<D>(private: rsa::PrivateKey, data: &[u8]) -> Result<Vec<u8>, SignError>
where
    D: rsa::sha2::Digest + rsa::pkcs8::AssociatedOid,
{
    // The un-randomized signer still blinds the private-key operation, with
    // the system RNG — as long as rsa's `getrandom` feature is on; see
    // Cargo.toml.
    use rsa::signature::{SignatureEncoding as _, Signer as _};
    let signature = SigningKey::<D>::new(private)
        .try_sign(data)
        .map_err(crypto_err)?;
    Ok(signature.to_vec())
}

fn to_uint(mpint: &ssh_key::Mpint, width: u32) -> Result<BoxedUint, SignError> {
    BoxedUint::from_be_slice(positive_bytes(mpint)?, width).map_err(crypto_err)
}

fn positive_bytes(mpint: &ssh_key::Mpint) -> Result<&[u8], SignError> {
    mpint
        .as_positive_bytes()
        .ok_or("negative RSA key component")
        .map_err(crypto_err)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::assert_matches;

    use signature::Verifier;

    use crate::testutil::fixtures::*;

    fn keypair(private: &str, public: &str) -> (PrivateKey, ssh_key::PublicKey) {
        (
            PrivateKey::from_openssh(private).unwrap(),
            ssh_key::PublicKey::from_openssh(public.trim()).unwrap(),
        )
    }

    #[test]
    fn ed25519_roundtrip() {
        let (private, public) = keypair(ED25519, ED25519_PUB);
        let sig = sign_with_key(&private, b"data to sign", 0).unwrap();
        assert_eq!(sig.algorithm(), Algorithm::Ed25519);
        public.key_data().verify(b"data to sign", &sig).unwrap();
    }

    #[test]
    fn ecdsa_roundtrip() {
        let (private, public) = keypair(ECDSA, ECDSA_PUB);
        let sig = sign_with_key(&private, b"data to sign", 0).unwrap();
        public.key_data().verify(b"data to sign", &sig).unwrap();
    }

    #[test]
    fn an_rsa_key_is_measured_in_bits_not_in_the_bytes_that_hold_them() {
        let rsa = |top: &[u8]| {
            KeyData::Rsa(ssh_key::public::RsaPublicKey {
                e: ssh_key::Mpint::from_positive_bytes(&[1, 0, 1]).unwrap(),
                n: ssh_key::Mpint::from_positive_bytes(&[top, &[0xff; 2048]].concat()).unwrap(),
            })
        };
        assert_eq!(rsa_bits(&rsa(&[])), Some(16_384));
        assert_eq!(rsa_bits(&rsa(&[1])), Some(16_385));
        let (_, ed25519) = keypair(ED25519, ED25519_PUB);
        assert_eq!(rsa_bits(ed25519.key_data()), None);
    }

    #[test]
    fn rsa_flags_pick_digest() {
        let (private, public) = keypair(RSA, RSA_PUB);

        let sig256 = sign_with_key(&private, b"data", sigflag::RSA_SHA2_256).unwrap();
        assert_eq!(sig256.algorithm().as_str(), "rsa-sha2-256");
        public.key_data().verify(b"data", &sig256).unwrap();

        let sig512 = sign_with_key(&private, b"data", sigflag::RSA_SHA2_512).unwrap();
        assert_eq!(sig512.algorithm().as_str(), "rsa-sha2-512");
        public.key_data().verify(b"data", &sig512).unwrap();

        // both flags set: prefer the stronger digest
        let both = sign_with_key(
            &private,
            b"data",
            sigflag::RSA_SHA2_256 | sigflag::RSA_SHA2_512,
        )
        .unwrap();
        assert_eq!(both.algorithm().as_str(), "rsa-sha2-512");
    }

    #[test]
    fn rsa_without_flags_is_refused() {
        let (private, _) = keypair(RSA, RSA_PUB);
        let err = sign_with_key(&private, b"data", 0).unwrap_err();
        assert_matches!(err, SignError::RefusedSha1);
    }

    #[test]
    fn tampered_data_fails_verification() {
        let (private, public) = keypair(ED25519, ED25519_PUB);
        let sig = sign_with_key(&private, b"data to sign", 0).unwrap();
        assert!(public.key_data().verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn only_enabled_algorithms_are_advertised() {
        assert!(can_sign(&Algorithm::Ed25519));
        assert!(can_sign(&Algorithm::Rsa { hash: None }));
        assert!(can_sign(&Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256
        }));
        assert!(can_sign(&Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384
        }));
        // verified for a host's key, never served
        assert!(!can_sign(&Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521
        }));
        assert!(!can_sign(&Algorithm::SkEd25519));
        assert!(!can_sign(&Algorithm::Dsa));
    }

    #[test]
    fn security_key_types_are_refused() {
        // sk-ed25519 keys sign on the FIDO device, which lpass cannot do.
        let ed = ssh_key::PublicKey::from_openssh(ED25519_PUB.trim()).unwrap();
        let ssh_key::public::KeyData::Ed25519(ed_pub) = ed.key_data() else {
            panic!("fixture is ed25519");
        };
        let sk_public = ssh_key::public::SkEd25519::new(*ed_pub, "ssh:");
        let sk_private = ssh_key::private::SkEd25519::new(sk_public, 0x01, vec![0u8; 16]).unwrap();
        let key = PrivateKey::new(KeypairData::SkEd25519(sk_private), "sk").unwrap();
        let err = sign_with_key(&key, b"data", 0).unwrap_err();
        assert!(
            matches!(err, SignError::UnsupportedKeyType(ref t) if t.contains("sk-ssh-ed25519")),
            "{err}"
        );
    }

    #[test]
    fn undecrypted_key_data_is_refused_as_unknown() {
        // The agent always decrypts before signing; the defensive arm must
        // still refuse encrypted key data cleanly.
        let encrypted = PrivateKey::from_openssh(ED25519_PW).unwrap();
        let err = sign_with_key(&encrypted, b"data", 0).unwrap_err();
        assert!(
            matches!(err, SignError::UnsupportedKeyType(ref t) if t == "unknown"),
            "{err}"
        );
    }

    #[test]
    fn encrypted_key_decrypts_and_signs() {
        let encrypted = PrivateKey::from_openssh(ED25519_PW).unwrap();
        assert!(encrypted.is_encrypted());
        let private = encrypted.decrypt("fixture-passphrase").unwrap();
        let sig = sign_with_key(&private, b"data", 0).unwrap();
        private
            .public_key()
            .key_data()
            .verify(b"data", &sig)
            .unwrap();
    }
}
