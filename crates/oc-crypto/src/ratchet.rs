use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use oc_proto::RatchetHeader;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{b64url_decode_fixed, b64url_encode, random_bytes};
use crate::error::CryptoError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of skipped message keys cached per pairwise session (prevents memory DoS).
pub const MAX_SKIP: usize = 1000;

/// Maximum age of cached skipped message keys (7 days per `docs/PROTOCOL.md` Section 2.1).
pub const MAX_SKIP_AGE_SECS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedKeyEntry {
    key: [u8; 32],
    #[zeroize(skip)]
    stored_at_unix: i64,
}

/// Exact Signal Double Ratchet session state for one pairwise `(local_device <-> remote_device)` link.
///
/// Decryption is transactional: failed AEAD verification never mutates the live ratchet state.
#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetSession {
    /// Local DH ratchet private key.
    dhs_secret: [u8; 32],
    /// Remote peer's current DH ratchet public key (`None` until responder receives first message).
    dhr_pub: Option<[u8; 32]>,
    /// 32-byte root key (`RK`).
    rk: [u8; 32],
    /// Current sending chain key (`CKs`).
    cks: Option<[u8; 32]>,
    /// Current receiving chain key (`CKr`).
    ckr: Option<[u8; 32]>,
    /// Number of messages sent in the current sending chain (`Ns`).
    ns: u32,
    /// Number of messages expected in the current receiving chain (`Nr`).
    nr: u32,
    /// Length of the previous sending chain (`PN`).
    pn: u32,
    /// Out-of-order skipped message keys keyed by `"{dh_pub_b64}:{msg_num}"` (JSON-safe key).
    skipped_keys: BTreeMap<String, SkippedKeyEntry>,
}

impl Drop for RatchetSession {
    fn drop(&mut self) {
        self.dhs_secret.zeroize();
        self.rk.zeroize();
        if let Some(ref mut k) = self.cks {
            k.zeroize();
        }
        if let Some(ref mut k) = self.ckr {
            k.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl RatchetSession {
    /// Initializes a Double Ratchet session as the PQXDH initiator (`Alice`) using `root_key`
    /// and the responder's signed prekey public key (`SPK_dh_b`).
    pub fn init_initiator(root_key: [u8; 32], remote_dh_pub: [u8; 32]) -> Result<Self, CryptoError> {
        let dhs_secret = random_bytes::<32>()?;
        let dh_out = Zeroizing::new(dh_checked(&dhs_secret, &remote_dh_pub)?);
        let (rk, cks) = kdf_rk(&root_key, &dh_out);
        Ok(Self {
            dhs_secret,
            dhr_pub: Some(remote_dh_pub),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped_keys: BTreeMap::new(),
        })
    }

    /// Initializes a Double Ratchet session as the PQXDH responder (`Bob`) using `root_key`
    /// and the local signed prekey secret (`SPK_dh_b`).
    pub fn init_responder(root_key: [u8; 32], local_dh_secret: [u8; 32]) -> Self {
        Self {
            dhs_secret: local_dh_secret,
            dhr_pub: None,
            rk: root_key,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped_keys: BTreeMap::new(),
        }
    }

    /// Returns the number of currently cached skipped message keys (useful for diagnostics/tests).
    pub fn skipped_key_count(&self) -> usize {
        self.skipped_keys.len()
    }

    /// Evicts skipped message keys older than `MAX_SKIP_AGE_SECS` (7 days) to preserve
    /// forward secrecy and prevent long-lived sessions from exhausting `MAX_SKIP`.
    pub fn prune_skipped_keys(&mut self, now_unix: i64) -> usize {
        let cutoff = now_unix - MAX_SKIP_AGE_SECS;
        let before = self.skipped_keys.len();
        self.skipped_keys.retain(|_, entry| entry.stored_at_unix > cutoff);
        before - self.skipped_keys.len()
    }

    /// Returns `true` if this session has successfully decrypted at least one incoming message.
    pub fn has_received_message(&self) -> bool {
        self.nr > 0 || self.ckr.is_some()
    }

    /// Encrypts `plaintext` with the next sending message key and advances the sending chain.
    ///
    /// `build_aad` receives the exact `RatchetHeader` so callers can bind the header into
    /// `WrapperAAD` before AEAD encryption.
    pub fn encrypt<F>(
        &mut self,
        plaintext: &[u8],
        build_aad: F,
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError>
    where
        F: FnOnce(&RatchetHeader) -> Vec<u8>,
    {
        let cks = self.cks.ok_or(CryptoError::MissingSendingChain)?;
        let (next_cks, mut mk) = kdf_ck(&cks);
        let header = RatchetHeader {
            dh_pub: b64url_encode(&dh_public(&self.dhs_secret)),
            prev_chain_len: self.pn,
            msg_num: self.ns,
        };
        let aad = build_aad(&header);
        let ciphertext = aead_encrypt(&mk, plaintext, &aad);
        mk.zeroize();
        let ciphertext = ciphertext?;

        self.cks = Some(next_cks);
        self.ns = self.ns.checked_add(1).ok_or(CryptoError::EncryptFailed)?;
        Ok((header, ciphertext))
    }

    /// Decrypts `ciphertext` under `header` and `aad` transactionally.
    ///
    /// If decryption or authentication fails, `self` is left completely untouched.
    pub fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut staged = self.clone();
        let plaintext = staged.decrypt_in_place(header, ciphertext, aad)?;
        *self = staged;
        Ok(plaintext)
    }

    fn decrypt_in_place(
        &mut self,
        header: &RatchetHeader,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        // 1. Prune aged skipped keys (> 7 days) and check whether this message matches one.
        let now = now_unix();
        self.prune_skipped_keys(now);
        let lookup = skipped_key_id(&header.dh_pub, header.msg_num);
        if let Some(entry) = self.skipped_keys.remove(&lookup) {
            return aead_decrypt(&entry.key, ciphertext, aad);
        }

        let remote_dh_pub = b64url_decode_fixed::<32>(&header.dh_pub)?;

        // 2. If the peer rotated their DH ratchet key, skip remaining keys on the old chain
        //    and advance the DH ratchet. Otherwise reject stale replayed message numbers.
        if self.dhr_pub != Some(remote_dh_pub) {
            self.skip_message_keys(header.prev_chain_len)?;
            self.dh_ratchet(remote_dh_pub)?;
        } else if header.msg_num < self.nr {
            return Err(CryptoError::DecryptFailed);
        }

        // 3. Skip any missing messages ahead of `header.msg_num` in the current receiving chain.
        self.skip_message_keys(header.msg_num)?;

        let ckr = self.ckr.ok_or(CryptoError::DecryptFailed)?;
        let (next_ckr, mut mk) = kdf_ck(&ckr);
        self.ckr = Some(next_ckr);
        self.nr = self.nr.checked_add(1).ok_or(CryptoError::DecryptFailed)?;

        let result = aead_decrypt(&mk, ciphertext, aad);
        mk.zeroize();
        result
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<(), CryptoError> {
        if self.nr > until {
            return Ok(());
        }
        let Some(ckr_init) = self.ckr else {
            return Ok(());
        };
        let now = now_unix();
        self.prune_skipped_keys(now);

        let to_skip = (until - self.nr) as usize;
        if to_skip > MAX_SKIP || self.skipped_keys.len() + to_skip > MAX_SKIP {
            return Err(CryptoError::TooManySkippedMessages(MAX_SKIP));
        }
        let dh_pub_b64 = b64url_encode(
            &self
                .dhr_pub
                .ok_or(CryptoError::DecryptFailed)?,
        );
        let mut ckr = Zeroizing::new(ckr_init);
        while self.nr < until {
            let (next_ckr, mk) = kdf_ck(&ckr);
            *ckr = next_ckr;
            self.skipped_keys.insert(
                skipped_key_id(&dh_pub_b64, self.nr),
                SkippedKeyEntry {
                    key: mk,
                    stored_at_unix: now,
                },
            );
            self.nr += 1;
        }
        self.ckr = Some(*ckr);
        Ok(())
    }

    fn dh_ratchet(&mut self, remote_dh_pub: [u8; 32]) -> Result<(), CryptoError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr_pub = Some(remote_dh_pub);

        let dh_recv = Zeroizing::new(dh_checked(&self.dhs_secret, &remote_dh_pub)?);
        let (rk1, ckr) = kdf_rk(&self.rk, &dh_recv);
        self.rk = rk1;
        self.ckr = Some(ckr);

        let new_dhs = Zeroizing::new(random_bytes::<32>()?);
        let dh_send = Zeroizing::new(dh_checked(&new_dhs, &remote_dh_pub)?);
        let (rk2, cks) = kdf_rk(&self.rk, &dh_send);
        self.dhs_secret.zeroize();
        self.dhs_secret = *new_dhs;
        self.rk = rk2;
        self.cks = Some(cks);
        Ok(())
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn skipped_key_id(dh_pub_b64: &str, msg_num: u32) -> String {
    format!("{dh_pub_b64}:{msg_num}")
}

pub(crate) fn dh_public(secret: &[u8; 32]) -> [u8; 32] {
    let s = X25519StaticSecret::from(*secret);
    X25519PublicKey::from(&s).to_bytes()
}

pub(crate) fn dh_checked(
    secret: &[u8; 32],
    remote_pub: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let s = X25519StaticSecret::from(*secret);
    let p = X25519PublicKey::from(*remote_pub);
    let shared = s.diffie_hellman(&p);
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryDh);
    }
    Ok(shared.to_bytes())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Okm64([u8; 64]);

#[derive(Zeroize, ZeroizeOnDrop)]
struct Okm44([u8; 44]);

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut okm = Okm64([0u8; 64]);
    hk.expand(b"OC-v1-DR-RK", &mut okm.0)
        .expect("64 bytes is valid HKDF-SHA256 output");
    let mut new_rk = [0u8; 32];
    let mut new_ck = [0u8; 32];
    new_rk.copy_from_slice(&okm.0[..32]);
    new_ck.copy_from_slice(&okm.0[32..]);
    (new_rk, new_ck)
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut mac_mk = HmacSha256::new_from_slice(ck).expect("HMAC accepts 32-byte key");
    mac_mk.update(&[0x01]);
    let mk: [u8; 32] = mac_mk.finalize().into_bytes().into();

    let mut mac_ck = HmacSha256::new_from_slice(ck).expect("HMAC accepts 32-byte key");
    mac_ck.update(&[0x02]);
    let next_ck: [u8; 32] = mac_ck.finalize().into_bytes().into();

    (next_ck, mk)
}

fn derive_aead_params(mk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let hk = Hkdf::<Sha256>::new(None, mk);
    let mut okm = Okm44([0u8; 44]);
    hk.expand(b"OC-v1-DR-AEAD", &mut okm.0)
        .expect("44 bytes is valid HKDF-SHA256 output");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm.0[..32]);
    nonce.copy_from_slice(&okm.0[32..]);
    (key, nonce)
}

fn aead_encrypt(mk: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (mut key_bytes, mut nonce_bytes) = derive_aead_params(mk);
    let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
    let nonce = Nonce::from(nonce_bytes);
    let res = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed);
    key_bytes.zeroize();
    nonce_bytes.zeroize();
    res
}

fn aead_decrypt(mk: &[u8; 32], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (mut key_bytes, mut nonce_bytes) = derive_aead_params(mk);
    let cipher = ChaCha20Poly1305::new(&Key::from(key_bytes));
    let nonce = Nonce::from(nonce_bytes);
    let res = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed);
    key_bytes.zeroize();
    nonce_bytes.zeroize();
    res
}
