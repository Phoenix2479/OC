use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use oc_proto::{
    Address, BlobId, BodyAadContext, ConversationId, DeviceId, EpochId, InboxEnvelope, MessageId,
    MessageKind, PermitId, PlaintextFrame, PqxdhInitHeader, Sha256Hex, SuiteId, WrappedKeyEntry,
    WrapperAadContext,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{
    b64std_decode, b64std_encode, b64url_decode_fixed, b64url_encode, random_bytes, sha256_bytes,
    sha256_hex,
};
use crate::error::CryptoError;
use crate::ratchet::RatchetSession;

/// Result of encrypting a shared message body once (Layer A).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptedBody {
    pub content_key: [u8; 32],
    #[zeroize(skip)]
    pub encrypted_body_b64: String,
    #[zeroize(skip)]
    pub body_hash: Sha256Hex,
    pub body_hash_bytes: [u8; 32],
}

/// Parameters identifying one Layer B per-device wrapper context.
pub struct WrapContext<'a> {
    pub suite_id: SuiteId,
    pub conversation_id: ConversationId,
    pub sender_address: &'a Address,
    pub sender_device: DeviceId,
    pub target_device: DeviceId,
    pub self_sync: bool,
    pub message_id: MessageId,
    pub epoch: EpochId,
    pub kind: MessageKind,
    pub permit: Option<PermitId>,
}

/// Layer A: Encrypts a validated `PlaintextFrame` once under a fresh single-use 32-byte
/// `content_key`, binding `BodyAAD` (no `target_device`).
pub fn encrypt_shared_body(
    frame: &PlaintextFrame,
    body_aad: &BodyAadContext<'_>,
) -> Result<EncryptedBody, CryptoError> {
    frame.validate()?;
    let plaintext = Zeroizing::new(serde_json::to_vec(frame).map_err(|_| CryptoError::EncryptFailed)?);
    let content_key = random_bytes::<32>()?;
    let cipher = ChaCha20Poly1305::new(&Key::from(content_key));
    let nonce = Nonce::from([0u8; 12]);
    let aad = body_aad.canonical_bytes();

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;

    let body_hash_bytes = sha256_bytes(&ciphertext);
    let body_hash = Sha256Hex::from_bytes(&body_hash_bytes);

    Ok(EncryptedBody {
        content_key,
        encrypted_body_b64: b64std_encode(&ciphertext),
        body_hash,
        body_hash_bytes,
    })
}

/// Layer A: Verifies `SHA-256(encrypted_body) == expected_body_hash` in constant time,
/// decrypts with `content_key` and `BodyAAD`, and validates the resulting `PlaintextFrame`.
pub fn decrypt_shared_body(
    content_key: &[u8; 32],
    encrypted_body_b64: &str,
    expected_body_hash: &[u8; 32],
    body_aad: &BodyAadContext<'_>,
) -> Result<PlaintextFrame, CryptoError> {
    let ciphertext = b64std_decode(encrypted_body_b64)?;
    let actual_hash = sha256_bytes(&ciphertext);
    if !bool::from(actual_hash.ct_eq(expected_body_hash)) {
        return Err(CryptoError::BodyHashMismatch);
    }

    let cipher = ChaCha20Poly1305::new(&Key::from(*content_key));
    let nonce = Nonce::from([0u8; 12]);
    let aad = body_aad.canonical_bytes();

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptFailed)?,
    );

    let frame: PlaintextFrame =
        serde_json::from_slice(plaintext.as_slice()).map_err(|_| CryptoError::DecryptFailed)?;
    frame.validate()?;
    Ok(frame)
}

/// Layer B: Wraps `content_key (32B) || body_hash_bytes (32B)` for one target device over
/// its pairwise Double Ratchet session, binding `WrapperAAD` (including `target_device` and
/// `ratchet_header`).
pub fn wrap_content_key(
    session: &mut RatchetSession,
    body: &EncryptedBody,
    ctx: &WrapContext<'_>,
    pqxdh_init: Option<PqxdhInitHeader>,
) -> Result<WrappedKeyEntry, CryptoError> {
    let mut payload = [0u8; 64];
    payload[..32].copy_from_slice(&body.content_key);
    payload[32..].copy_from_slice(&body.body_hash_bytes);

    let encrypt_result = session.encrypt(&payload, |ratchet_header| {
        WrapperAadContext::new(
            ctx.suite_id,
            ctx.conversation_id,
            ctx.sender_address,
            ctx.sender_device,
            ctx.target_device,
            ctx.message_id,
            ctx.epoch,
            ctx.kind,
            ctx.permit,
            ratchet_header,
        )
        .canonical_bytes()
    });
    payload.zeroize();

    let (ratchet_header, ciphertext) = encrypt_result?;
    Ok(WrappedKeyEntry {
        target_device: ctx.target_device,
        self_sync: ctx.self_sync,
        ratchet_header,
        pqxdh_init,
        ciphertext: b64std_encode(&ciphertext),
    })
}

/// Layer B: Unwraps `content_key (32B) || body_hash_bytes (32B)` from a `WrappedKeyEntry`
/// using the pairwise Double Ratchet session and verifying `WrapperAAD`.
pub fn unwrap_content_key(
    session: &mut RatchetSession,
    entry: &WrappedKeyEntry,
    ctx: &WrapContext<'_>,
) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    let ciphertext = b64std_decode(&entry.ciphertext)?;
    let aad = WrapperAadContext::new(
        ctx.suite_id,
        ctx.conversation_id,
        ctx.sender_address,
        ctx.sender_device,
        ctx.target_device,
        ctx.message_id,
        ctx.epoch,
        ctx.kind,
        ctx.permit,
        &entry.ratchet_header,
    )
    .canonical_bytes();

    let mut plain = session.decrypt(&entry.ratchet_header, &ciphertext, &aad)?;
    if plain.len() != 64 {
        plain.zeroize();
        return Err(CryptoError::DecryptFailed);
    }
    let mut content_key = [0u8; 32];
    let mut body_hash = [0u8; 32];
    content_key.copy_from_slice(&plain[..32]);
    body_hash.copy_from_slice(&plain[32..]);
    plain.zeroize();
    Ok((content_key, body_hash))
}

/// End-to-end two-layer decryption of an incoming `InboxEnvelope` for `local_device_id`.
///
/// Transactional: if Layer B unwraps cleanly but Layer A (`body_hash` or `BodyAAD`) fails,
/// `session` is NOT mutated.
pub fn decrypt_inbox_envelope(
    session: &mut RatchetSession,
    envelope: &InboxEnvelope,
    local_device_id: DeviceId,
) -> Result<PlaintextFrame, CryptoError> {
    if envelope.wrapped_key.target_device != local_device_id {
        return Err(CryptoError::DecryptFailed);
    }

    let wrap_ctx = WrapContext {
        suite_id: envelope.suite_id,
        conversation_id: envelope.conversation_id,
        sender_address: &envelope.sender_address,
        sender_device: envelope.sender_device,
        target_device: local_device_id,
        self_sync: envelope.wrapped_key.self_sync,
        message_id: envelope.message_id,
        epoch: envelope.epoch,
        kind: envelope.kind,
        permit: envelope.permit,
    };

    let mut staged = session.clone();
    let (mut content_key, body_hash_bytes) =
        unwrap_content_key(&mut staged, &envelope.wrapped_key, &wrap_ctx)?;

    // Ensure the outer body_hash claim also matches the authenticated hash inside the wrapper.
    let expected_hex = Sha256Hex::from_bytes(&body_hash_bytes);
    if !bool::from(expected_hex.as_str().as_bytes().ct_eq(envelope.body_hash.as_str().as_bytes()))
    {
        content_key.zeroize();
        return Err(CryptoError::BodyHashMismatch);
    }

    let body_aad = BodyAadContext::new(
        envelope.suite_id,
        envelope.conversation_id,
        &envelope.sender_address,
        envelope.sender_device,
        envelope.message_id,
        envelope.epoch,
        envelope.kind,
        envelope.permit,
    );

    let frame = decrypt_shared_body(
        &content_key,
        &envelope.encrypted_body,
        &body_hash_bytes,
        &body_aad,
    );
    content_key.zeroize();

    let frame = frame?;
    if frame.kind != envelope.kind {
        return Err(CryptoError::DecryptFailed);
    }
    *session = staged;
    Ok(frame)
}

/// Computes the canonical SHA-256 hex digest of raw bytes (exported for server/cert pin checks).
pub fn sha256_digest_hex(data: &[u8]) -> Sha256Hex {
    sha256_hex(data)
}

/// Encrypted out-of-band media blob (Phase 2C) ready for blind upload to `PUT /v1/blobs/{blob_id}`.
pub struct EncryptedMediaBlob {
    pub blob_key_b64: String,
    pub ciphertext: Vec<u8>,
    pub sha256: Sha256Hex,
}

fn media_blob_aad(blob_id: BlobId, permit_id: PermitId) -> Vec<u8> {
    format!("OC-v1-MEDIA-BLOB:{blob_id}:{permit_id}").into_bytes()
}

/// Encrypts raw media bytes (original-quality photo, file, or Opus voice note) under a fresh
/// single-use 32-byte ChaCha20-Poly1305 key bound to `(blob_id, permit_id)`.
pub fn encrypt_media_blob(
    blob_id: BlobId,
    permit_id: PermitId,
    plaintext: &[u8],
) -> Result<EncryptedMediaBlob, CryptoError> {
    let key = Zeroizing::new(random_bytes::<32>()?);
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let nonce = Nonce::from([0u8; 12]);
    let aad = media_blob_aad(blob_id, permit_id);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let sha256 = sha256_hex(&ciphertext);
    Ok(EncryptedMediaBlob {
        blob_key_b64: b64url_encode(key.as_slice()),
        ciphertext,
        sha256,
    })
}

/// Verifies `SHA-256(ciphertext) == expected_sha256` in constant time, then decrypts the media
/// blob under `(blob_id, permit_id)` AAD.
pub fn decrypt_media_blob(
    blob_id: BlobId,
    permit_id: PermitId,
    blob_key_b64: &str,
    expected_sha256: &Sha256Hex,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let actual_hex = sha256_hex(ciphertext);
    if !bool::from(
        actual_hex
            .as_str()
            .as_bytes()
            .ct_eq(expected_sha256.as_str().as_bytes()),
    ) {
        return Err(CryptoError::BodyHashMismatch);
    }
    let key = Zeroizing::new(b64url_decode_fixed::<32>(blob_key_b64)?);
    let cipher = ChaCha20Poly1305::new(&Key::from(*key));
    let nonce = Nonce::from([0u8; 12]);
    let aad = media_blob_aad(blob_id, permit_id);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptFailed)
}
