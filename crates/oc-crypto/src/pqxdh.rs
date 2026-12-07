use hkdf::Hkdf;
use ml_kem::{Decapsulate, Encapsulate, ml_kem_768};
use oc_proto::{
    ConversationId, DeviceId, EpochId, InboxEnvelope, PlaintextFrame, PqxdhInitHeader, PrekeyBundle,
};
use serde::Serialize;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{b64url_decode, b64url_decode_fixed, b64url_encode, random_bytes};
use crate::envelope::decrypt_inbox_envelope;
use crate::error::CryptoError;
use crate::identity::{DeviceSecrets, verify_prekey_bundle};
use crate::ratchet::{RatchetSession, dh_checked, dh_public};

/// Initiates an offline Hybrid Post-Quantum session (Signal PQXDH: X25519 + ML-KEM-768)
/// from `sender` to a remote device described by `recipient_bundle`.
///
/// `trusted_recipient_ik_sign_pub` MUST come from a locally pinned device or a verified
/// `DeviceRoster` so a compromised mailbox server cannot substitute keys.
pub fn initiate_session(
    sender: &DeviceSecrets,
    recipient_bundle: &PrekeyBundle,
    trusted_recipient_ik_sign_pub: &str,
    conversation_id: ConversationId,
    epoch: EpochId,
) -> Result<(RatchetSession, PqxdhInitHeader), CryptoError> {
    let verified = verify_prekey_bundle(recipient_bundle, Some(trusted_recipient_ik_sign_pub))?;

    let ek_secret = Zeroizing::new(random_bytes::<32>()?);
    let ek_pub = dh_public(&ek_secret);

    let dh1 = Zeroizing::new(dh_checked(&sender.ik_dh_secret, &verified.spk_dh_pub)?);
    let dh2 = Zeroizing::new(dh_checked(&ek_secret, &verified.ik_dh_pub)?);
    let dh3 = Zeroizing::new(dh_checked(&ek_secret, &verified.spk_dh_pub)?);

    let (dh4, opk_id, pq_ct_bytes, pq_ss) = if let Some(ref opk) = verified.selected_opk {
        let dh4 = Zeroizing::new(dh_checked(&ek_secret, &opk.opk_dh_pub)?);
        let (ct, ss) = opk.opk_pq_pub.encapsulate();
        let ss_arr: [u8; 32] = ss.into();
        (Some(dh4), Some(opk.opk_id), ct.to_vec(), Zeroizing::new(ss_arr))
    } else {
        let (ct, ss) = verified.spk_pq_pub.encapsulate();
        let ss_arr: [u8; 32] = ss.into();
        (None, None, ct.to_vec(), Zeroizing::new(ss_arr))
    };

    let rk0 = Zeroizing::new(derive_pqxdh_root_key(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_deref(),
        &pq_ss,
        sender.device_id,
        verified.device_id,
        &sender.ik_dh_pub_b64(),
        &recipient_bundle.ik_dh_pub,
        conversation_id,
        epoch,
    ));

    let session = RatchetSession::init_initiator(*rk0, verified.spk_dh_pub)?;

    let header = PqxdhInitHeader {
        sender_ik_sign_pub: sender.ik_sign_pub_b64(),
        sender_ik_dh_pub: sender.ik_dh_pub_b64(),
        sender_ek_dh_pub: b64url_encode(&ek_pub),
        spk_id: verified.spk_id,
        opk_id,
        pq_ciphertext: b64url_encode(&pq_ct_bytes),
    };

    Ok((session, header))
}

/// Accepts an incoming Hybrid PQXDH handshake header on `recipient`, deriving the matching
/// initial Double Ratchet session.
///
/// Consumes `init.opk_id` (if present). For untrusted network envelopes, prefer
/// [`accept_session_and_decrypt`], which only consumes the OPK after AEAD authentication succeeds.
pub fn accept_session(
    recipient: &mut DeviceSecrets,
    init: &PqxdhInitHeader,
    sender_device_id: DeviceId,
    trusted_sender_ik_sign_pub: &str,
    trusted_sender_ik_dh_pub: &str,
    conversation_id: ConversationId,
    epoch: EpochId,
) -> Result<RatchetSession, CryptoError> {
    let session = derive_responder_session_readonly(
        recipient,
        init,
        sender_device_id,
        trusted_sender_ik_sign_pub,
        trusted_sender_ik_dh_pub,
        conversation_id,
        epoch,
    )?;
    if let Some(opk_id) = init.opk_id {
        recipient.consume_opk(opk_id)?;
    }
    Ok(session)
}

/// Staging variant of [`accept_session_and_decrypt`] that does NOT remove the consumed OPK
/// from `recipient` yet. Callers persist the new `RatchetSession` + decrypted message to
/// SQLite first, and only call `recipient.consume_opk(opk_id)` + `keystore.save()` afterwards
/// so a crash before SQLite commit can never burn an OPK.
pub fn accept_session_and_decrypt_staged(
    recipient: &DeviceSecrets,
    envelope: &InboxEnvelope,
    trusted_sender_ik_sign_pub: &str,
    trusted_sender_ik_dh_pub: &str,
) -> Result<(RatchetSession, PlaintextFrame, Option<u32>), CryptoError> {
    let init = envelope
        .wrapped_key
        .pqxdh_init
        .as_ref()
        .ok_or(CryptoError::DecryptFailed)?;

    let mut session = derive_responder_session_readonly(
        recipient,
        init,
        envelope.sender_device,
        trusted_sender_ik_sign_pub,
        trusted_sender_ik_dh_pub,
        envelope.conversation_id,
        envelope.epoch,
    )?;

    let frame = decrypt_inbox_envelope(&mut session, envelope, recipient.device_id)?;
    Ok((session, frame, init.opk_id))
}

/// Atomically accepts a PQXDH handshake AND decrypts/authenticates the first `InboxEnvelope`.
///
/// Transactional: if the envelope's `WrapperAAD`, `body_hash`, `BodyAAD`, or `PlaintextFrame`
/// fails verification, `recipient`'s one-time prekey is NOT consumed (blocking OPK exhaustion
/// attacks from a rogue mailbox server).
pub fn accept_session_and_decrypt(
    recipient: &mut DeviceSecrets,
    envelope: &InboxEnvelope,
    trusted_sender_ik_sign_pub: &str,
    trusted_sender_ik_dh_pub: &str,
) -> Result<(RatchetSession, PlaintextFrame), CryptoError> {
    let (session, frame, consumed_opk) = accept_session_and_decrypt_staged(
        recipient,
        envelope,
        trusted_sender_ik_sign_pub,
        trusted_sender_ik_dh_pub,
    )?;

    // Only remove the single-use OPK after full AEAD authentication has succeeded.
    if let Some(opk_id) = consumed_opk {
        recipient.consume_opk(opk_id)?;
    }
    Ok((session, frame))
}

fn derive_responder_session_readonly(
    recipient: &DeviceSecrets,
    init: &PqxdhInitHeader,
    sender_device_id: DeviceId,
    trusted_sender_ik_sign_pub: &str,
    trusted_sender_ik_dh_pub: &str,
    conversation_id: ConversationId,
    epoch: EpochId,
) -> Result<RatchetSession, CryptoError> {
    if init.sender_ik_sign_pub != trusted_sender_ik_sign_pub
        || init.sender_ik_dh_pub != trusted_sender_ik_dh_pub
    {
        return Err(CryptoError::UntrustedRoster(
            "PQXDH sender identity keys do not match locally trusted sender device".into(),
        ));
    }

    let spk = recipient.find_spk(init.spk_id)?;

    let sender_ik_dh_pub = b64url_decode_fixed::<32>(&init.sender_ik_dh_pub)?;
    let sender_ek_dh_pub = b64url_decode_fixed::<32>(&init.sender_ek_dh_pub)?;

    let pq_ct_raw = b64url_decode(&init.pq_ciphertext)?;
    let pq_ct = ml_kem_768::Ciphertext::try_from(pq_ct_raw.as_slice())
        .map_err(|_| CryptoError::InvalidCiphertext("invalid ML-KEM-768 ciphertext length".into()))?;

    let dh1 = Zeroizing::new(dh_checked(&spk.dh_secret, &sender_ik_dh_pub)?);
    let dh2 = Zeroizing::new(dh_checked(&recipient.ik_dh_secret, &sender_ek_dh_pub)?);
    let dh3 = Zeroizing::new(dh_checked(&spk.dh_secret, &sender_ek_dh_pub)?);

    let (dh4, pq_ss) = if let Some(opk_id) = init.opk_id {
        let opk = recipient
            .one_time_prekeys
            .get(&opk_id)
            .ok_or(CryptoError::UnknownOneTimePrekey(opk_id))?;
        let dh4 = Zeroizing::new(dh_checked(&opk.dh_secret, &sender_ek_dh_pub)?);
        let ss: [u8; 32] = opk.pq_decapsulation_key().decapsulate(&pq_ct).into();
        (Some(dh4), Zeroizing::new(ss))
    } else {
        let ss: [u8; 32] = spk.pq_decapsulation_key().decapsulate(&pq_ct).into();
        (None, Zeroizing::new(ss))
    };

    let rk0 = Zeroizing::new(derive_pqxdh_root_key(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_deref(),
        &pq_ss,
        sender_device_id,
        recipient.device_id,
        &init.sender_ik_dh_pub,
        &recipient.ik_dh_pub_b64(),
        conversation_id,
        epoch,
    ));

    Ok(RatchetSession::init_responder(*rk0, spk.dh_secret))
}

/// Produces the exact compact-JSON HKDF `info` bytes used by the OC v1 Hybrid PQXDH profile.
pub fn pqxdh_info_bytes(
    sender_device: DeviceId,
    recipient_device: DeviceId,
    sender_ik_dh_b64: &str,
    recipient_ik_dh_b64: &str,
    conversation_id: ConversationId,
    epoch: EpochId,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct PqxdhInfo<'a> {
        domain: &'static str,
        sender_device: DeviceId,
        recipient_device: DeviceId,
        sender_ik_dh: &'a str,
        recipient_ik_dh: &'a str,
        conversation_id: ConversationId,
        epoch: EpochId,
    }

    serde_json::to_vec(&PqxdhInfo {
        domain: "OC_v1_PQXDH",
        sender_device,
        recipient_device,
        sender_ik_dh: sender_ik_dh_b64,
        recipient_ik_dh: recipient_ik_dh_b64,
        conversation_id,
        epoch,
    })
    .expect("canonical PQXDH info serialization is infallible")
}

/// Derives the 32-byte initial root key `RK_0` for the OC v1 Hybrid PQXDH profile:
/// `HKDF-SHA256(salt = 0x00*32, ikm = 0xFF*32 || DH1 || DH2 || DH3 [|| DH4] || PQ_ss, info = pqxdh_info_bytes(...))`.
#[allow(clippy::too_many_arguments)]
pub fn derive_pqxdh_root_key(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&[u8; 32]>,
    pq_ss: &[u8; 32],
    sender_device: DeviceId,
    recipient_device: DeviceId,
    sender_ik_dh_b64: &str,
    recipient_ik_dh_b64: &str,
    conversation_id: ConversationId,
    epoch: EpochId,
) -> [u8; 32] {
    // OC v1 PQXDH profile: 32-byte 0xFF prefix + DH outputs + ML-KEM-768 shared secret.
    let mut ikm = Vec::with_capacity(32 * 6);
    ikm.extend_from_slice(&[0xFFu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(d4) = dh4 {
        ikm.extend_from_slice(d4);
    }
    ikm.extend_from_slice(pq_ss);

    let info = pqxdh_info_bytes(
        sender_device,
        recipient_device,
        sender_ik_dh_b64,
        recipient_ik_dh_b64,
        conversation_id,
        epoch,
    );

    let salt = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut rk0 = [0u8; 32];
    hk.expand(&info, &mut rk0)
        .expect("32 bytes is valid HKDF-SHA256 output");
    ikm.zeroize();
    rk0
}
