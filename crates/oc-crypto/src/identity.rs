use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_kem::{KeyExport, TryKeyInit, ml_kem_768};
use oc_proto::{DeviceId, OneTimePrekey, PrekeyBundle, ProfileName, RosterDeviceEntry, Sha256Hex};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{
    b64url_decode, b64url_decode_fixed, b64url_encode, random_bytes, serde_seed64, sha256_hex,
};
use crate::error::CryptoError;

/// Secret material for a rotatable classical + post-quantum signed prekey pair.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SignedPrekeySecret {
    #[zeroize(skip)]
    pub spk_id: u32,
    pub dh_secret: [u8; 32],
    #[serde(with = "serde_seed64")]
    pub pq_seed: [u8; 64],
}

impl SignedPrekeySecret {
    pub fn generate(spk_id: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            spk_id,
            dh_secret: random_bytes::<32>()?,
            pq_seed: random_bytes::<64>()?,
        })
    }

    pub fn dh_public(&self) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.dh_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn pq_decapsulation_key(&self) -> ml_kem_768::DecapsulationKey {
        ml_kem_768::DecapsulationKey::from_seed(ml_kem::Seed::from(self.pq_seed))
    }

    pub fn pq_public_bytes(&self) -> Vec<u8> {
        self.pq_decapsulation_key()
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }
}

/// Secret material for a single-use classical + post-quantum prekey pair.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OneTimePrekeySecret {
    pub opk_id: u32,
    pub dh_secret: [u8; 32],
    #[serde(with = "serde_seed64")]
    pub pq_seed: [u8; 64],
}

impl OneTimePrekeySecret {
    pub fn generate(opk_id: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            opk_id,
            dh_secret: random_bytes::<32>()?,
            pq_seed: random_bytes::<64>()?,
        })
    }

    pub fn dh_public(&self) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.dh_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn pq_decapsulation_key(&self) -> ml_kem_768::DecapsulationKey {
        ml_kem_768::DecapsulationKey::from_seed(ml_kem::Seed::from(self.pq_seed))
    }

    pub fn pq_public_bytes(&self) -> Vec<u8> {
        self.pq_decapsulation_key()
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }
}

/// Complete long-term & prekey secrets for one enrolled `OC` device.
///
/// Designed to be serialized into `oo7` OS keyring (never sent over the network).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecrets {
    #[zeroize(skip)]
    pub device_id: DeviceId,
    #[zeroize(skip)]
    pub profile: ProfileName,
    pub ik_sign_seed: [u8; 32],
    pub ik_dh_secret: [u8; 32],
    #[zeroize(skip)]
    pub spk_id: u32,
    pub spk_dh_secret: [u8; 32],
    #[serde(with = "serde_seed64")]
    pub spk_pq_seed: [u8; 64],
    /// Previously active signed prekeys retained briefly after rotation so in-flight
    /// offline messages encrypted to the prior SPK still decrypt cleanly.
    #[zeroize(skip)]
    #[serde(default)]
    pub previous_spks: BTreeMap<u32, SignedPrekeySecret>,
    #[zeroize(skip)]
    pub next_opk_id: u32,
    /// Highest `opk_id` already exported to the mailbox server (prevents OPK resurrection).
    #[zeroize(skip)]
    #[serde(default)]
    pub uploaded_up_to_opk_id: u32,
    #[zeroize(skip)]
    pub one_time_prekeys: BTreeMap<u32, OneTimePrekeySecret>,
}

impl DeviceSecrets {
    /// Generates a brand-new device identity, signed prekeys, and an initial pool of one-time prekeys.
    pub fn generate(profile: ProfileName, initial_opk_count: u32) -> Result<Self, CryptoError> {
        let mut secrets = Self {
            device_id: DeviceId::new_v4(),
            profile,
            ik_sign_seed: random_bytes::<32>()?,
            ik_dh_secret: random_bytes::<32>()?,
            spk_id: 1,
            spk_dh_secret: random_bytes::<32>()?,
            spk_pq_seed: random_bytes::<64>()?,
            previous_spks: BTreeMap::new(),
            next_opk_id: 1,
            uploaded_up_to_opk_id: 0,
            one_time_prekeys: BTreeMap::new(),
        };
        secrets.replenish_opks(initial_opk_count)?;
        Ok(secrets)
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ik_sign_seed)
    }

    pub fn ik_sign_pub_bytes(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    pub fn ik_sign_pub_b64(&self) -> String {
        b64url_encode(&self.ik_sign_pub_bytes())
    }

    pub fn ik_dh_pub_bytes(&self) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.ik_dh_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn ik_dh_pub_b64(&self) -> String {
        b64url_encode(&self.ik_dh_pub_bytes())
    }

    pub fn spk_dh_pub_bytes(&self) -> [u8; 32] {
        let secret = X25519StaticSecret::from(self.spk_dh_secret);
        X25519PublicKey::from(&secret).to_bytes()
    }

    pub fn spk_pq_decapsulation_key(&self) -> ml_kem_768::DecapsulationKey {
        ml_kem_768::DecapsulationKey::from_seed(ml_kem::Seed::from(self.spk_pq_seed))
    }

    pub fn spk_pq_pub_bytes(&self) -> Vec<u8> {
        self.spk_pq_decapsulation_key()
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }

    pub fn roster_entry(&self) -> RosterDeviceEntry {
        RosterDeviceEntry {
            device_id: self.device_id,
            ik_sign_pub: self.ik_sign_pub_b64(),
            ik_dh_pub: self.ik_dh_pub_b64(),
        }
    }

    pub fn safety_fingerprint(&self) -> Sha256Hex {
        safety_fingerprint(
            &self.profile,
            self.device_id,
            &self.ik_sign_pub_b64(),
            &self.ik_dh_pub_b64(),
        )
    }

    /// Generates `count` additional single-use classical + ML-KEM-768 prekeys.
    pub fn replenish_opks(&mut self, count: u32) -> Result<(), CryptoError> {
        for _ in 0..count {
            let id = self.next_opk_id;
            self.next_opk_id = self.next_opk_id.wrapping_add(1).max(1);
            let opk = OneTimePrekeySecret::generate(id)?;
            self.one_time_prekeys.insert(id, opk);
        }
        Ok(())
    }

    /// Rotates the device's signed prekeys (`SPK_dh` + `SPK_pq`), retaining the prior SPK
    /// in `previous_spks` (bounded to the 2 most recent prior SPKs) so in-flight offline
    /// handshakes still succeed.
    pub fn rotate_signed_prekey(&mut self) -> Result<(), CryptoError> {
        let old = SignedPrekeySecret {
            spk_id: self.spk_id,
            dh_secret: self.spk_dh_secret,
            pq_seed: self.spk_pq_seed,
        };
        self.previous_spks.insert(old.spk_id, old);
        while self.previous_spks.len() > 2 {
            if let Some(oldest_key) = self.previous_spks.keys().next().copied() {
                self.previous_spks.remove(&oldest_key);
            }
        }
        self.spk_id = self.spk_id.wrapping_add(1).max(1);
        self.spk_dh_secret = random_bytes::<32>()?;
        self.spk_pq_seed = random_bytes::<64>()?;
        Ok(())
    }

    /// Looks up the active or recently-rotated signed prekey secret by `spk_id`.
    pub fn find_spk(&self, spk_id: u32) -> Result<SignedPrekeySecret, CryptoError> {
        if spk_id == self.spk_id {
            Ok(SignedPrekeySecret {
                spk_id: self.spk_id,
                dh_secret: self.spk_dh_secret,
                pq_seed: self.spk_pq_seed,
            })
        } else {
            self.previous_spks
                .get(&spk_id)
                .cloned()
                .ok_or(CryptoError::UnknownSignedPrekey(spk_id))
        }
    }

    /// Signs arbitrary canonical bytes with `IK_sign`.
    pub fn sign(&self, payload: &[u8]) -> String {
        let sig = self.signing_key().sign(payload);
        b64url_encode(&sig.to_bytes())
    }

    /// Builds a fresh public `PrekeyBundle` signed by `IK_sign`, exporting only OPKs whose
    /// `opk_id > min_opk_id` (0 exports all currently held OPKs).
    pub fn prekey_bundle_since(&self, tls_cert_pem: Option<String>, min_opk_id: u32) -> PrekeyBundle {
        let ik_sign_pub = self.ik_sign_pub_b64();
        let ik_dh_pub = self.ik_dh_pub_b64();
        let spk_dh_pub = b64url_encode(&self.spk_dh_pub_bytes());
        let spk_pq_pub = b64url_encode(&self.spk_pq_pub_bytes());

        let spk_payload = canonical_spk_signable(
            self.device_id,
            &self.profile,
            &ik_sign_pub,
            &ik_dh_pub,
            self.spk_id,
            &spk_dh_pub,
            &spk_pq_pub,
        );
        let spk_sig = self.sign(&spk_payload);

        let one_time_prekeys = self
            .one_time_prekeys
            .values()
            .filter(|opk| opk.opk_id > min_opk_id)
            .map(|opk| {
                let opk_dh_pub = b64url_encode(&opk.dh_public());
                let opk_pq_pub = b64url_encode(&opk.pq_public_bytes());
                let opk_payload = canonical_opk_signable(
                    self.device_id,
                    opk.opk_id,
                    &opk_dh_pub,
                    &opk_pq_pub,
                );
                OneTimePrekey {
                    opk_id: opk.opk_id,
                    opk_dh_pub,
                    opk_pq_pub,
                    sig: self.sign(&opk_payload),
                }
            })
            .collect();

        PrekeyBundle {
            device_id: self.device_id,
            profile: self.profile.clone(),
            ik_sign_pub,
            ik_dh_pub,
            spk_id: self.spk_id,
            spk_dh_pub,
            spk_pq_pub,
            spk_sig,
            one_time_prekeys,
            tls_cert_pem,
        }
    }

    /// Builds a fresh public `PrekeyBundle` containing all currently held OPKs.
    pub fn prekey_bundle(&self, tls_cert_pem: Option<String>) -> PrekeyBundle {
        self.prekey_bundle_since(tls_cert_pem, 0)
    }

    /// Builds a `PrekeyBundle` carrying ONLY newly generated OPKs (`opk_id > uploaded_up_to_opk_id`)
    /// and returns `(bundle, new_watermark)` so callers advance `uploaded_up_to_opk_id` after upload.
    pub fn prekey_bundle_new_opks(&self, tls_cert_pem: Option<String>) -> (PrekeyBundle, u32) {
        let bundle = self.prekey_bundle_since(tls_cert_pem, self.uploaded_up_to_opk_id);
        let max_id = bundle
            .one_time_prekeys
            .iter()
            .map(|o| o.opk_id)
            .max()
            .unwrap_or(self.uploaded_up_to_opk_id);
        (bundle, max_id)
    }

    /// Removes and returns a single-use prekey by ID (ensuring one-time prekeys are never reused).
    pub fn consume_opk(&mut self, opk_id: u32) -> Result<OneTimePrekeySecret, CryptoError> {
        self.one_time_prekeys
            .remove(&opk_id)
            .ok_or(CryptoError::UnknownOneTimePrekey(opk_id))
    }
}

/// Zeroizing Ed25519 HTTP/WebSocket request-proof signer used by `ocd` to prove device key
/// possession on every request (mandatory in `oc-server --proxy-mode`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceRequestSigner {
    #[zeroize(skip)]
    device_id: DeviceId,
    ik_sign_seed: [u8; 32],
}

impl DeviceRequestSigner {
    pub fn new(device_id: DeviceId, ik_sign_seed: [u8; 32]) -> Self {
        Self {
            device_id,
            ik_sign_seed,
        }
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn sign(&self, payload: &[u8]) -> String {
        let sig = SigningKey::from_bytes(&self.ik_sign_seed).sign(payload);
        b64url_encode(&sig.to_bytes())
    }
}

/// Decoded and signature-verified representation of a remote device's `PrekeyBundle`.
pub struct VerifiedPrekeyBundle {
    pub device_id: DeviceId,
    pub profile: ProfileName,
    pub ik_sign_pub: VerifyingKey,
    pub ik_dh_pub: [u8; 32],
    pub spk_id: u32,
    pub spk_dh_pub: [u8; 32],
    pub spk_pq_pub: ml_kem_768::EncapsulationKey,
    pub selected_opk: Option<VerifiedOneTimePrekey>,
}

pub struct VerifiedOneTimePrekey {
    pub opk_id: u32,
    pub opk_dh_pub: [u8; 32],
    pub opk_pq_pub: ml_kem_768::EncapsulationKey,
}

/// Verifies all `Ed25519` signatures and ML-KEM/X25519 key encodings on a `PrekeyBundle`.
///
/// If `expected_ik_sign_pub` is supplied (from a pinned device or verified `DeviceRoster`),
/// this also verifies that the bundle matches the trusted identity key.
pub fn verify_prekey_bundle(
    bundle: &PrekeyBundle,
    expected_ik_sign_pub: Option<&str>,
) -> Result<VerifiedPrekeyBundle, CryptoError> {
    if let Some(expected) = expected_ik_sign_pub
        && bundle.ik_sign_pub != expected
    {
        return Err(CryptoError::UntrustedRoster(
            "prekey bundle identity key does not match trusted device key".into(),
        ));
    }

    let ik_sign_pub = decode_verifying_key(&bundle.ik_sign_pub)?;
    let ik_dh_pub = b64url_decode_fixed::<32>(&bundle.ik_dh_pub)?;
    let spk_dh_pub = b64url_decode_fixed::<32>(&bundle.spk_dh_pub)?;
    let spk_pq_raw = b64url_decode(&bundle.spk_pq_pub)?;
    let spk_pq_pub = ml_kem_768::EncapsulationKey::new_from_slice(&spk_pq_raw)
        .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 signed prekey".into()))?;

    let spk_payload = canonical_spk_signable(
        bundle.device_id,
        &bundle.profile,
        &bundle.ik_sign_pub,
        &bundle.ik_dh_pub,
        bundle.spk_id,
        &bundle.spk_dh_pub,
        &bundle.spk_pq_pub,
    );
    verify_ed25519(&ik_sign_pub, &spk_payload, &bundle.spk_sig)?;

    let mut selected_opk = None;
    for opk in &bundle.one_time_prekeys {
        let opk_payload = canonical_opk_signable(
            bundle.device_id,
            opk.opk_id,
            &opk.opk_dh_pub,
            &opk.opk_pq_pub,
        );
        verify_ed25519(&ik_sign_pub, &opk_payload, &opk.sig)?;

        let opk_dh_pub = b64url_decode_fixed::<32>(&opk.opk_dh_pub)?;
        let opk_pq_raw = b64url_decode(&opk.opk_pq_pub)?;
        let opk_pq_pub = ml_kem_768::EncapsulationKey::new_from_slice(&opk_pq_raw)
            .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-768 one-time prekey".into()))?;

        if selected_opk.is_none() {
            selected_opk = Some(VerifiedOneTimePrekey {
                opk_id: opk.opk_id,
                opk_dh_pub,
                opk_pq_pub,
            });
        }
    }

    Ok(VerifiedPrekeyBundle {
        device_id: bundle.device_id,
        profile: bundle.profile.clone(),
        ik_sign_pub,
        ik_dh_pub,
        spk_id: bundle.spk_id,
        spk_dh_pub,
        spk_pq_pub,
        selected_opk,
    })
}

pub fn decode_verifying_key(b64: &str) -> Result<VerifyingKey, CryptoError> {
    let bytes = b64url_decode_fixed::<32>(b64)?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed25519 public key: {e}")))
}

pub fn verify_ed25519(
    key: &VerifyingKey,
    payload: &[u8],
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let sig_bytes = b64url_decode_fixed::<64>(sig_b64)?;
    let sig = Signature::from_bytes(&sig_bytes);
    key.verify_strict(payload, &sig)
        .map_err(|_| CryptoError::InvalidSignature("Ed25519 strict verification failed".into()))
}

/// Computes the canonical Safety Fingerprint for out-of-band `/verify` checks.
pub fn safety_fingerprint(
    profile: &ProfileName,
    device_id: DeviceId,
    ik_sign_pub: &str,
    ik_dh_pub: &str,
) -> Sha256Hex {
    #[derive(Serialize)]
    struct FingerprintPayload<'a> {
        domain: &'static str,
        profile: &'a ProfileName,
        device_id: DeviceId,
        ik_sign_pub: &'a str,
        ik_dh_pub: &'a str,
    }

    let bytes = serde_json::to_vec(&FingerprintPayload {
        domain: "OC-v1-SAFETY-FINGERPRINT",
        profile,
        device_id,
        ik_sign_pub,
        ik_dh_pub,
    })
    .expect("canonical fingerprint serialization is infallible");

    sha256_hex(&bytes)
}

/// Formats a 64-char SHA-256 hex fingerprint into readable 4-character blocks for terminal `/verify`.
pub fn format_safety_blocks(fp: &Sha256Hex) -> String {
    fp.as_str()
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn canonical_spk_signable(
    device_id: DeviceId,
    profile: &ProfileName,
    ik_sign_pub: &str,
    ik_dh_pub: &str,
    spk_id: u32,
    spk_dh_pub: &str,
    spk_pq_pub: &str,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct SpkPayload<'a> {
        domain: &'static str,
        device_id: DeviceId,
        profile: &'a ProfileName,
        ik_sign_pub: &'a str,
        ik_dh_pub: &'a str,
        spk_id: u32,
        spk_dh_pub: &'a str,
        spk_pq_pub: &'a str,
    }

    serde_json::to_vec(&SpkPayload {
        domain: "OC-v1-PREKEY-BUNDLE",
        device_id,
        profile,
        ik_sign_pub,
        ik_dh_pub,
        spk_id,
        spk_dh_pub,
        spk_pq_pub,
    })
    .expect("canonical SPK serialization is infallible")
}

fn canonical_opk_signable(
    device_id: DeviceId,
    opk_id: u32,
    opk_dh_pub: &str,
    opk_pq_pub: &str,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct OpkPayload<'a> {
        domain: &'static str,
        device_id: DeviceId,
        opk_id: u32,
        opk_dh_pub: &'a str,
        opk_pq_pub: &'a str,
    }

    serde_json::to_vec(&OpkPayload {
        domain: "OC-v1-OPK",
        device_id,
        opk_id,
        opk_dh_pub,
        opk_pq_pub,
    })
    .expect("canonical OPK serialization is infallible")
}
