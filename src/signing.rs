use rsa::BoxedUint;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::{Sha256, Sha512};
use signature::Signer;
use ssh_agent_lib::proto::signature as sigflag;
use ssh_agent_lib::ssh_encoding::{Decode as _, Reader as _};
use ssh_key::private::KeypairData;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, EcdsaCurve, PrivateKey, PublicKey, Signature};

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

/// A userauth request, as far as the agent has a use for it.
#[derive(Debug, PartialEq, Eq)]
pub struct Userauth<'a> {
    pub session_id: &'a [u8],
    /// The account being logged in to. Part of what is signed, so a signature
    /// for one user is no use for another — and the requester's to choose.
    pub user: &'a [u8],
    /// Whether the signed data names the server's host key. A request that
    /// does is good at that server alone; one that does not is good wherever
    /// its session id is, and a session id says nothing about which server.
    pub host_bound: bool,
}

/// The userauth request `data` is, when it is one — whole, for `public_key`,
/// and in the host-bound form for `host_key`.
///
/// What `ssh` asks an agent to sign for public-key authentication (RFC 4252
/// §7, and OpenSSH's host-bound variant): the session id, the message
/// number, user, service, method, the flag that a signature follows, the
/// algorithm and the key — and for the host-bound method the server's host
/// key after that, which has to be the one the connection is bound to, or a
/// host in the middle could sign its own session id and pass the request
/// off as one for the host beyond it. Anything shaped otherwise is `None`:
/// a bound connection gets nothing else signed.
pub fn userauth_request<'a>(
    data: &'a [u8],
    public_key: &[u8],
    host_key: &[u8],
) -> Option<Userauth<'a>> {
    const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
    let mut request = Wire(data);
    let session_id = request.string()?;
    (request.byte()? == SSH_MSG_USERAUTH_REQUEST).then_some(())?;
    let user = request.string()?;
    (request.string()? == b"ssh-connection").then_some(())?;
    let method = request.string()?;
    let host_bound = method == b"publickey-hostbound-v00@openssh.com";
    (host_bound || method == b"publickey").then_some(())?;
    (request.byte()? == 1).then_some(())?;
    let _algorithm = request.string()?;
    (request.string()? == public_key).then_some(())?;
    if host_bound {
        (request.string()? == host_key).then_some(())?;
    }
    request.0.is_empty().then_some(Userauth {
        session_id,
        user,
        host_bound,
    })
}

/// The namespace `data` is signed under, when it is what `ssh-keygen -Y sign`
/// asks an agent to sign (OpenSSH's PROTOCOL.sshsig): the magic, the
/// namespace, a reserved field, the hash's name and the hash of the message —
/// whole, with nothing after it, a hash of the length its name says, and
/// under a namespace that is one: the format has no empty namespace, and
/// reading one as a namespace would have it pass for none.
///
/// Never a userauth request as well: that begins with a session id's length,
/// which the magic read as one would put far past any request this reads.
pub fn sshsig_namespace(data: &[u8]) -> Option<&[u8]> {
    let mut signed = Wire(data.strip_prefix(b"SSHSIG")?);
    let namespace = signed.string()?;
    let _reserved = signed.string()?;
    // The two the format defines.
    let digest_bytes = match signed.string()? {
        b"sha256" => 32,
        b"sha512" => 64,
        _ => return None,
    };
    let hash = signed.string()?;
    (signed.0.is_empty() && !namespace.is_empty() && hash.len() == digest_bytes)
        .then_some(namespace)
}

/// A `session-bind@openssh.com` request as OpenSSH lays it out: the host's
/// key as it travelled in the key exchange, the session id, the host's
/// signature over it, and whether the agent is forwarded onward from there.
///
/// The host key is kept as the bytes it arrived in. A host-bound userauth
/// request carries the same bytes, so that is what `userauth_request`
/// compares against — and when the host's key is a certificate, re-encoding
/// it from the parsed key would drop the certificate and match nothing.
pub struct SessionBindRequest<'a> {
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub signature: &'a [u8],
    pub is_forwarding: bool,
}

/// Why a binding is refused, worded for the log.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    #[error("the host key does not parse: {0}")]
    HostKey(ssh_key::Error),

    #[error("the host's signature does not parse: {0}")]
    Signature(ssh_key::Error),

    #[error("the host's signature does not verify: {0}")]
    Unverified(signature::Error),
}

/// The fields of a `session-bind@openssh.com` request, when `data` is one —
/// whole, with nothing after the forwarding flag.
pub fn session_bind(data: &[u8]) -> Option<SessionBindRequest<'_>> {
    let mut request = Wire(data);
    let host_key = request.string()?;
    let session_id = request.string()?;
    let signature = request.string()?;
    let is_forwarding = request.byte()? != 0;
    request.0.is_empty().then_some(SessionBindRequest {
        host_key,
        session_id,
        signature,
        is_forwarding,
    })
}

/// The key a binding's host proved itself with: the one it sent, or the one
/// inside the certificate it sent.
///
/// A server set up with `HostCertificate` presents the certificate as its
/// host key, and `ssh` binds whatever the server presented. The certificate
/// is not checked against any authority here, the same as in OpenSSH's own
/// agent: what a binding proves is that the far end holds the key it named,
/// and the key inside the certificate is what signed the session id. It is
/// also what `known_hosts` could record and what the prompt fingerprints.
///
/// So the key is all that is read of a certificate. Parsing the whole of it
/// would refuse a host over fields nothing here uses, and ssh-key's parser
/// does: it rejects the validity `ssh-keygen` writes for a certificate that
/// never expires. A refused binding costs the connection its host and its
/// forwarding warning, which is too much to hang on an expiry date.
pub fn bound_host_key(bind: &SessionBindRequest<'_>) -> Result<KeyData, BindError> {
    use signature::Verifier as _;

    let host_key = host_public_key(bind.host_key)
        .map_err(BindError::HostKey)?
        .key_data()
        .clone();

    let mut reader = bind.signature;
    let signature = Signature::decode(&mut reader).map_err(BindError::Signature)?;
    let signature = reader.finish(signature).map_err(trailing_signature_bytes)?;

    host_key
        .verify(bind.session_id, &signature)
        .map_err(BindError::Unverified)?;
    Ok(host_key)
}

/// The public key a host key blob holds: the blob itself, or the key the
/// certificate it is certifies.
///
/// A certificate opens with its algorithm, a nonce, and then the key's own
/// fields exactly as a plain key carries them — every one a length-prefixed
/// string, so all that differs by algorithm is how many there are. The key is
/// put back together as a plain one and nothing past it is read.
fn host_public_key(blob: &[u8]) -> Result<PublicKey, ssh_key::Error> {
    // The algorithm id is the first string in either encoding, and it is the
    // id — not whether the rest happens to parse as one or the other — that
    // says which the host sent.
    let mut fields = Wire(blob);
    let certificate = fields
        .string()
        .filter(|id| id.ends_with(b"-cert-v01@openssh.com"));
    let Some(id) = certificate else {
        return PublicKey::from_bytes(blob);
    };
    // ssh-key's own table of which key a certificate type certifies: the
    // plain name is not always the certificate's with its suffix off.
    let algorithm = std::str::from_utf8(id)
        .ok()
        .and_then(|id| Algorithm::new_certificate(id).ok())
        .ok_or(ssh_key::Error::AlgorithmUnknown)?;
    let key_fields = match algorithm {
        Algorithm::Ed25519 => 1,
        Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. } | Algorithm::SkEd25519 => 2,
        Algorithm::SkEcdsaSha2NistP256 => 3,
        _ => return Err(ssh_key::Error::AlgorithmUnknown),
    };
    let mut field = || fields.string().ok_or(ssh_key::Error::FormatEncoding);
    field()?; // the nonce
    let mut key = Vec::new();
    let mut put = |part: &[u8]| {
        // cut from a length-prefixed string, so no longer than a u32 counts
        key.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        key.extend_from_slice(part);
    };
    put(algorithm.as_str().as_bytes());
    for _ in 0..key_fields {
        put(field()?);
    }
    PublicKey::from_bytes(&key)
}

/// Bytes after a signature mean the blob is not one signature, however well
/// the front of it parsed.
fn trailing_signature_bytes(e: ssh_agent_lib::ssh_encoding::Error) -> BindError {
    BindError::Signature(e.into())
}

/// A cursor over SSH wire encoding: length-prefixed strings and single bytes.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn byte(&mut self) -> Option<u8> {
        self.0.split_off_first().copied()
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.0.split_first_chunk::<4>()?;
        let (value, rest) =
            rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
        self.0 = rest;
        Some(value)
    }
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

    /// A userauth request as `ssh` builds one, field by field.
    fn userauth(fields: &[&[u8]], message: u8, flag: u8) -> Vec<u8> {
        let string = |value: &[u8]| {
            let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(value);
            out
        };
        let mut data = string(fields[0]);
        data.push(message);
        data.extend(string(fields[1]));
        data.extend(string(fields[2]));
        data.extend(string(fields[3]));
        data.push(flag);
        for field in &fields[4..] {
            data.extend(string(field));
        }
        data
    }

    #[test]
    fn a_namespaced_signature_names_its_namespace_and_anything_else_does_not() {
        let string = |value: &[u8]| {
            let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(value);
            out
        };
        let signed = |fields: &[&[u8]]| {
            let mut data = b"SSHSIG".to_vec();
            for field in fields {
                data.extend(string(field));
            }
            data
        };
        let (sha256, sha512) = ([1; 32], [2; 64]);
        assert_eq!(
            sshsig_namespace(&signed(&[b"git", b"", b"sha512", &sha512])),
            Some(&b"git"[..])
        );
        assert_eq!(
            sshsig_namespace(&signed(&[b"file", b"", b"sha256", &sha256])),
            Some(&b"file"[..])
        );
        // no namespace, a hash of the wrong length, a hash this format does
        // not have, no magic, a field short, and bytes after the last: none
        // is one
        assert_eq!(
            sshsig_namespace(&signed(&[b"", b"", b"sha512", &sha512])),
            None
        );
        assert_eq!(
            sshsig_namespace(&signed(&[b"git", b"", b"sha512", &sha256])),
            None
        );
        assert_eq!(
            sshsig_namespace(&signed(&[b"git", b"", b"sha1", &[3; 20]])),
            None
        );
        assert_eq!(sshsig_namespace(b"anything"), None);
        assert_eq!(sshsig_namespace(b"SSHSIG"), None);
        assert_eq!(sshsig_namespace(&signed(&[b"git"])), None);
        assert_eq!(sshsig_namespace(&signed(&[b"git", b""])), None);
        assert_eq!(sshsig_namespace(&signed(&[b"git", b"", b"sha512"])), None);
        let mut trailing = signed(&[b"git", b"", b"sha512", &sha512]);
        trailing.push(0);
        assert_eq!(sshsig_namespace(&trailing), None);
    }

    #[test]
    fn a_userauth_request_names_its_session_and_anything_else_does_not() {
        let key = b"blob";
        let ok = userauth(
            &[
                b"sid",
                b"user",
                b"ssh-connection",
                b"publickey",
                b"ssh-ed25519",
                key,
            ],
            50,
            1,
        );
        let host = b"host key";
        assert_eq!(
            userauth_request(&ok, key, host),
            Some(Userauth {
                session_id: b"sid",
                user: b"user",
                host_bound: false
            })
        );
        let bound = userauth(
            &[
                b"sid",
                b"user",
                b"ssh-connection",
                b"publickey-hostbound-v00@openssh.com",
                b"ssh-ed25519",
                key,
                b"host key",
            ],
            50,
            1,
        );
        assert_eq!(
            userauth_request(&bound, key, host),
            Some(Userauth {
                session_id: b"sid",
                user: b"user",
                host_bound: true
            })
        );
        // bound to a host, for another: a host in the middle passing a
        // request off as one for the host beyond it
        assert_eq!(userauth_request(&bound, key, b"other host"), None);

        // another message, another service, another method, no signature
        // flag, another key, trailing bytes, and a host-bound request
        // without its host key: none of them is this request
        let fields: &[&[u8]] = &[
            b"sid",
            b"user",
            b"ssh-connection",
            b"publickey",
            b"ssh-ed25519",
            key,
        ];
        assert_eq!(userauth_request(&userauth(fields, 51, 1), key, host), None);
        assert_eq!(userauth_request(&userauth(fields, 50, 0), key, host), None);
        assert_eq!(userauth_request(&ok, b"other", host), None);
        let mut trailing = ok;
        trailing.push(0);
        assert_eq!(userauth_request(&trailing, key, host), None);
        let wrong_service = userauth(
            &[
                b"sid",
                b"user",
                b"ssh-userauth",
                b"publickey",
                b"ssh-ed25519",
                key,
            ],
            50,
            1,
        );
        assert_eq!(userauth_request(&wrong_service, key, host), None);
        let wrong_method = userauth(
            &[
                b"sid",
                b"user",
                b"ssh-connection",
                b"password",
                b"ssh-ed25519",
                key,
            ],
            50,
            1,
        );
        assert_eq!(userauth_request(&wrong_method, key, host), None);
        let mut unbound_host = bound.clone();
        unbound_host.truncate(bound.len() - 12);
        assert_eq!(userauth_request(&unbound_host, key, host), None);
        // and shapes that are not even a request
        assert_eq!(userauth_request(&[0, 0, 0, 3, b'a'], key, host), None);
        assert_eq!(userauth_request(&[0, 0], key, host), None);
        assert_eq!(userauth_request(&[0, 0, 0, 0], key, host), None);
        assert_eq!(userauth_request(b"x", key, host), None);
    }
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

    /// A host certificate over `host_key`, as a server with `HostCertificate`
    /// presents it.
    fn host_certificate(host_key: &KeyData) -> Vec<u8> {
        let ca = PrivateKey::from_openssh(ED25519).unwrap();
        let mut builder =
            ssh_key::certificate::Builder::new([0u8; 16], host_key.clone(), 0, u64::from(u32::MAX))
                .unwrap();
        builder
            .cert_type(ssh_key::certificate::CertType::Host)
            .unwrap()
            .all_principals_valid()
            .unwrap();
        builder.sign(&ca).unwrap().to_bytes().unwrap()
    }

    /// What a binding of `host_key` to the session `signature` is over proves.
    fn bound(host_key: &[u8], signature: &Signature) -> Result<KeyData, BindError> {
        let signature = Vec::<u8>::try_from(signature.clone()).unwrap();
        bound_host_key(&SessionBindRequest {
            host_key,
            session_id: b"session",
            signature: &signature,
            is_forwarding: false,
        })
    }

    /// The fingerprint `ssh-keygen -lf` prints for the key a certificate
    /// over `private` binds as, once that key has signed the session.
    fn bound_through_a_certificate(private: &str) -> String {
        let host = PrivateKey::from_openssh(private).unwrap();
        let signature = sign_with_key(&host, b"session", sigflag::RSA_SHA2_512).unwrap();
        bound(&host_certificate(host.public_key().key_data()), &signature)
            .unwrap()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    }

    #[test]
    fn an_ed25519_certificate_binds_as_the_key_inside_it() {
        assert_eq!(
            bound_through_a_certificate(ED25519),
            "SHA256:0WfFJFesqXKxE3C4SGTzZ/+mb3AzYvhjoxgKemT4FQw"
        );
    }

    #[test]
    fn an_rsa_certificate_binds_as_the_key_inside_it() {
        assert_eq!(
            bound_through_a_certificate(RSA),
            "SHA256:fiAu20K0bnruBsUUnoo1gqQ/J0FtMf+obtUUyZbCxcM"
        );
    }

    #[test]
    fn an_ecdsa_certificate_binds_as_the_key_inside_it() {
        assert_eq!(
            bound_through_a_certificate(ECDSA),
            "SHA256:9iIC/vxUqwaOV0iLTOZHMghGwURc7yLbiHyqKAWqwF4"
        );
    }

    #[test]
    fn a_p521_host_key_binds() {
        // A curve no key is served on, and one a host may well present.
        let host = PrivateKey::from_openssh(ECDSA_P521).unwrap();
        let signature = host.try_sign(b"session").unwrap();
        let key = bound(&host.public_key().to_bytes().unwrap(), &signature).unwrap();
        assert_eq!(
            key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
            "SHA256:PQomQr+Va3I0sI5hnAWHLKwk4LyzysbUtXK6EMbVCLE"
        );
    }

    /// The fingerprint of the key read out of a certificate over `public`. No
    /// signature: a security key signs only when touched, and its layout is
    /// what is under test.
    fn read_out_of_a_certificate(public: &str) -> String {
        let key = ssh_key::PublicKey::from_openssh(public.trim()).unwrap();
        host_public_key(&host_certificate(key.key_data()))
            .unwrap()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string()
    }

    #[test]
    fn a_security_key_ed25519_certificate_yields_the_key_inside_it() {
        assert_eq!(
            read_out_of_a_certificate(SK_ED25519_PUB),
            "SHA256:HNNzY4CDKR/084fVm4B3q3r4eignIRm+zynzUR7Jy6Q"
        );
    }

    #[test]
    fn a_security_key_ecdsa_certificate_yields_the_key_inside_it() {
        assert_eq!(
            read_out_of_a_certificate(SK_ECDSA_PUB),
            "SHA256:y8pM+HVoc4uqtvsz+vt5TWgArw46k0D904nb778poZg"
        );
    }

    #[test]
    fn a_certificate_no_key_can_be_read_out_of_is_refused() {
        let string = |value: &[u8]| {
            let mut out = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(value);
            out
        };
        let host = PrivateKey::from_openssh(ED25519).unwrap();
        let signature = sign_with_key(&host, b"session", 0).unwrap();

        // a kind of key no host presents
        let unknown = [string(b"ssh-dss-cert-v01@openssh.com"), string(b"nonce")].concat();
        assert_matches!(
            bound(&unknown, &signature),
            Err(BindError::HostKey(ssh_key::Error::AlgorithmUnknown))
        );
        // one that ends where its key should start
        let cut_short = [
            string(b"ssh-ed25519-cert-v01@openssh.com"),
            string(b"nonce"),
        ]
        .concat();
        assert_matches!(
            bound(&cut_short, &signature),
            Err(BindError::HostKey(ssh_key::Error::FormatEncoding))
        );
    }
}
