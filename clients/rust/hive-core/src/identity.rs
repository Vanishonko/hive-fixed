//! Identity: the P-256 key that signs every event.
//!
//! Hive has no accounts in the message path. A user is a keypair, and the id is
//! derived from the public point:
//!
//! ```text
//! uid = base64url(sha256(raw public point))[0..22]
//! ```
//!
//! Every event carries `{s: uid, v: 2, nc, ts, pk, sig}`. `pk` is the raw
//! uncompressed point (65 bytes, `0x04 || X || Y`) and `sig` is ECDSA P-256 over
//! SHA-256, in **raw `r‖s` form (64 bytes)**, base64url — not DER. That encoding
//! detail is the single easiest way to produce signatures that look valid and
//! verify nowhere, so it is pinned by an interop test against a WebCrypto-signed
//! fixture.

use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};

use crate::crypto::{b64u, hkdf32, unb64u, KEY_LEN};
use crate::{Error, Result};

/// A signing key and, separately, an ECDH key.
///
/// The two are deliberately distinct. The signing key proves who wrote a message;
/// the ECDH key receives wrapped server keys. Upstream keeps them apart (`ID.priv`
/// vs `ID.epriv`) because a key you sign with is used constantly and a key that
/// unwraps server keys is a much bigger prize — rotating one must not force the
/// other to change.
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
    ecdh: SecretKey,
}

impl Identity {
    /// A fresh random identity.
    pub fn generate() -> Self {
        let signing = SigningKey::random(&mut rand::rngs::OsRng);
        let ecdh = SecretKey::random(&mut rand::rngs::OsRng);
        Self { signing, ecdh }
    }

    /// Import both halves.
    pub fn from_parts(signing_scalar: &[u8], ecdh_scalar: &[u8]) -> Result<Self> {
        let signing = SigningKey::from_slice(signing_scalar)
            .map_err(|e| Error::Crypto(format!("not a valid signing scalar: {e}")))?;
        let ecdh = SecretKey::from_slice(ecdh_scalar)
            .map_err(|e| Error::Crypto(format!("not a valid ECDH scalar: {e}")))?;
        Ok(Self { signing, ecdh })
    }

    /// Import the 32-byte private scalar.
    pub fn from_scalar(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_LEN {
            return Err(Error::Crypto(format!(
                "private scalar must be {KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let signing = SigningKey::from_slice(bytes)
            .map_err(|e| Error::Crypto(format!("not a valid P-256 scalar: {e}")))?;
        let ecdh = SecretKey::random(&mut rand::rngs::OsRng);
        Ok(Self { signing, ecdh })
    }

    /// The ECDH private scalar, base64url. This is the key that receives server
    /// keys, so it is at least as sensitive as the signing key.
    pub fn ecdh_private_b64(&self) -> String {
        b64u(&self.ecdh.to_bytes())
    }

    /// The raw uncompressed ECDH public point (65 bytes), published in the roster
    /// so others can wrap a server key to this device.
    pub fn ecdh_public_bytes(&self) -> Vec<u8> {
        self.ecdh
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    pub fn ecdh_public_b64(&self) -> String {
        b64u(&self.ecdh_public_bytes())
    }

    /// The AES key that wraps server keys for one recipient.
    ///
    /// `wrapKeyFor` in the app: ECDH(ephemeral or mine, their public point) then
    /// HKDF with `hive/wrap/v1|<ctx>|<uid>`, where `ctx` is the server's public id.
    /// The uid is in the label so a wrap cannot be replayed to a different member.
    pub fn wrap_key_for(&self, peer_public: &[u8], ctx: &str, uid: &str) -> Result<[u8; KEY_LEN]> {
        use p256::ecdh::diffie_hellman;

        let peer = PublicKey::from_sec1_bytes(peer_public)
            .map_err(|e| Error::Crypto(format!("bad ECDH public key: {e}")))?;

        // Raw X coordinate, which is exactly what WebCrypto's deriveBits returns.
        let shared = diffie_hellman(self.ecdh.to_nonzero_scalar(), peer.as_affine());

        Ok(hkdf32(
            shared.raw_secret_bytes(),
            &format!("hive/wrap/v1|{ctx}|{uid}"),
        ))
    }

    /// Import from base64url, the form the app stores in its account vault.
    pub fn from_b64(secret: &str) -> Result<Self> {
        let raw = unb64u(secret)?;
        Self::from_scalar(&raw)
    }

    /// The 32-byte private scalar, base64url.
    pub fn private_b64(&self) -> String {
        b64u(&self.signing.to_bytes())
    }

    /// The raw uncompressed public point: `0x04 || X || Y`, 65 bytes.
    pub fn public_bytes(&self) -> Vec<u8> {
        self.signing
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    pub fn public_b64(&self) -> String {
        b64u(&self.public_bytes())
    }

    /// `base64url(sha256(public point))[0..22]` — the id others see.
    pub fn uid(&self) -> String {
        uid_of(&self.public_bytes())
    }

    /// Sign a payload. Returns base64url raw `r‖s`.
    pub fn sign(&self, payload: &[u8]) -> String {
        // `Signer` hashes with SHA-256 first, which is exactly what WebCrypto's
        // `{name: "ECDSA", hash: "SHA-256"}` does.
        let sig: Signature = self.signing.sign(payload);
        b64u(&sig.to_bytes())
    }
}

/// Derive the user id from a raw public point.
pub fn uid_of(public_uncompressed: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(public_uncompressed);
    let digest = h.finalize();
    // 22 base64url characters of a 32-byte hash: 132 bits of collision resistance,
    // which is far more than enough for a display id.
    b64u(&digest).chars().take(22).collect()
}

/// Verify a signature made by anyone.
///
/// Fails closed: bad encoding, wrong key, wrong payload and a tampered signature
/// are all just `Err`.
pub fn verify(public_uncompressed: &[u8], payload: &[u8], sig_b64: &str) -> Result<()> {
    let key = VerifyingKey::from_sec1_bytes(public_uncompressed)
        .map_err(|e| Error::Crypto(format!("bad public key: {e}")))?;

    let raw = unb64u(sig_b64)?;
    if raw.len() != 64 {
        return Err(Error::Crypto(format!(
            "ECDSA signature must be 64 raw bytes (r||s), got {} — DER is not accepted",
            raw.len()
        )));
    }
    let sig = Signature::from_slice(&raw)
        .map_err(|e| Error::Crypto(format!("bad signature: {e}")))?;

    key.verify(payload, &sig)
        .map_err(|_| Error::Crypto("signature does not verify".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_point_is_65_bytes_uncompressed() {
        let id = Identity::generate();
        let pub_bytes = id.public_bytes();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04, "must be an uncompressed SEC1 point");
    }

    #[test]
    fn uid_is_22_base64url_chars_and_stable() {
        let id = Identity::generate();
        let uid = id.uid();
        assert_eq!(uid.len(), 22, "uid was {uid}");
        assert!(uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(uid, id.uid(), "uid must be a pure function of the public key");
    }

    #[test]
    fn signature_round_trips() {
        let id = Identity::generate();
        let payload = b"canonical|server|room";
        let sig = id.sign(payload);
        assert_eq!(unb64u(&sig).unwrap().len(), 64, "raw r||s is 64 bytes");
        verify(&id.public_bytes(), payload, &sig).expect("own signature must verify");
    }

    #[test]
    fn a_tampered_payload_is_rejected() {
        let id = Identity::generate();
        let sig = id.sign(b"real payload");
        assert!(verify(&id.public_bytes(), b"other payload", &sig).is_err());
    }

    #[test]
    fn importing_a_scalar_reproduces_the_same_identity() {
        let id = Identity::generate();
        let again = Identity::from_b64(&id.private_b64()).unwrap();
        assert_eq!(id.uid(), again.uid());
        assert_eq!(id.public_bytes(), again.public_bytes());
    }

    #[test]
    fn rejects_a_bad_scalar() {
        assert!(Identity::from_scalar(&[0u8; 32]).is_err(), "zero is not a scalar");
    }

    #[test]
    fn two_identities_agree_on_the_wrap_key() {
        let a = Identity::generate();
        let b = Identity::generate();

        // A wraps for B, B unwraps: same shared secret, same label.
        let wrapped_by_a = a
            .wrap_key_for(&b.ecdh_public_bytes(), "server-pid", &b.uid())
            .unwrap();
        let unwrapped_by_b = b
            .wrap_key_for(&a.ecdh_public_bytes(), "server-pid", &b.uid())
            .unwrap();

        assert_eq!(wrapped_by_a, unwrapped_by_b);
    }

    #[test]
    fn the_wrap_key_is_bound_to_the_recipient_and_context() {
        let a = Identity::generate();
        let b = Identity::generate();

        let base = a
            .wrap_key_for(&b.ecdh_public_bytes(), "pid", &b.uid())
            .unwrap();
        let other_uid = a.wrap_key_for(&b.ecdh_public_bytes(), "pid", "someone-else").unwrap();
        let other_ctx = a.wrap_key_for(&b.ecdh_public_bytes(), "other-pid", &b.uid()).unwrap();

        assert_ne!(base, other_uid, "uid must be in the label");
        assert_ne!(base, other_ctx, "server id must be in the label");
    }

    #[test]
    fn ecdh_public_point_is_65_bytes_uncompressed() {
        let id = Identity::generate();
        let point = id.ecdh_public_bytes();
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);
    }

    #[test]
    fn identity_survives_a_round_trip_through_both_scalars() {
        let id = Identity::generate();
        let again = Identity::from_parts(
            &crate::crypto::unb64u(&id.private_b64()).unwrap(),
            &crate::crypto::unb64u(&id.ecdh_private_b64()).unwrap(),
        )
        .unwrap();

        assert_eq!(id.uid(), again.uid(), "signing identity");
        assert_eq!(
            id.ecdh_public_bytes(),
            again.ecdh_public_bytes(),
            "ECDH identity must be stable, or every wrap for this device is lost"
        );
    }
}
