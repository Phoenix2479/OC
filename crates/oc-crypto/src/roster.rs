use std::collections::BTreeMap;

use oc_proto::{ConversationId, DeviceId, DeviceRoster, GroupRoster, ProfileName, RosterDeviceEntry};

use crate::encoding::b64url_decode_fixed;
use crate::error::CryptoError;
use crate::identity::{DeviceSecrets, decode_verifying_key, verify_ed25519};

/// Validates that a `RosterDeviceEntry` carries syntactically valid 32-byte Ed25519 + X25519 keys.
pub fn validate_roster_entry_keys(entry: &RosterDeviceEntry) -> Result<(), CryptoError> {
    let _ = decode_verifying_key(&entry.ik_sign_pub)?;
    let _ = b64url_decode_fixed::<32>(&entry.ik_dh_pub)?;
    Ok(())
}

/// Signs a new `DeviceRoster` (`roster_seq`) using an existing device's `IK_sign`.
pub fn sign_device_roster(
    signer: &DeviceSecrets,
    roster_seq: u64,
    active_devices: Vec<RosterDeviceEntry>,
    revoked_devices: Vec<DeviceId>,
) -> Result<DeviceRoster, CryptoError> {
    let mut roster = DeviceRoster {
        profile: signer.profile.clone(),
        roster_seq,
        active_devices,
        revoked_devices,
        signed_by: signer.device_id,
        signature: String::new(),
    };
    let signable = roster.canonical_signable_bytes();
    roster.signature = signer.sign(&signable);
    roster.validate_structure()?;
    Ok(roster)
}

/// Verifies a candidate `DeviceRoster` update against the locally trusted state for `profile`.
///
/// Rules enforced (zero server trust for device membership):
/// 1. Structural validity (`roster_seq >= 1`, no duplicates/overlaps).
/// 2. `candidate.profile == expected_profile`.
/// 3. Strictly monotonic sequence number (`candidate.roster_seq > last_seen_seq`).
/// 4. `candidate.signed_by` MUST be in `trusted_active_devices`, and the `Ed25519` signature
///    MUST verify under that trusted device's locally pinned `ik_sign_pub`.
///
/// Note: For initial device pinning (`last_seen_seq == 0`), callers pin the first verified
/// device into `trusted_active_devices` (via Safety Fingerprint check) and pass `last_seen_seq = 0`.
pub fn verify_device_roster_update(
    expected_profile: &ProfileName,
    last_seen_seq: u64,
    trusted_active_devices: &BTreeMap<DeviceId, RosterDeviceEntry>,
    candidate: &DeviceRoster,
) -> Result<(), CryptoError> {
    candidate.validate_structure()?;
    for entry in &candidate.active_devices {
        validate_roster_entry_keys(entry)?;
    }

    if &candidate.profile != expected_profile {
        return Err(CryptoError::UntrustedRoster(format!(
            "roster profile '{}' does not match expected '{expected_profile}'",
            candidate.profile
        )));
    }
    if candidate.roster_seq <= last_seen_seq {
        return Err(CryptoError::UntrustedRoster(format!(
            "non-monotonic roster_seq {} (last seen {last_seen_seq})",
            candidate.roster_seq
        )));
    }

    let signer_entry = trusted_active_devices.get(&candidate.signed_by).ok_or_else(|| {
        CryptoError::UntrustedRoster(format!(
            "roster signer device {} is not in locally trusted active devices for '{expected_profile}'",
            candidate.signed_by
        ))
    })?;

    let verifying_key = decode_verifying_key(&signer_entry.ik_sign_pub)?;
    let signable = candidate.canonical_signable_bytes();
    verify_ed25519(&verifying_key, &signable, &candidate.signature)?;
    Ok(())
}

/// Signs a new `GroupRoster` (`group_epoch`) using an admin device's `IK_sign`.
pub fn sign_group_roster(
    signer: &DeviceSecrets,
    group_id: ConversationId,
    name: String,
    group_epoch: u64,
    admins: Vec<ProfileName>,
    members: Vec<ProfileName>,
) -> Result<GroupRoster, CryptoError> {
    let mut roster = GroupRoster {
        group_id,
        name,
        group_epoch,
        admins,
        members,
        signed_by_profile: signer.profile.clone(),
        signed_by_device: signer.device_id,
        signature: String::new(),
    };
    let signable = roster.canonical_signable_bytes();
    roster.signature = signer.sign(&signable);
    roster.validate_structure()?;
    Ok(roster)
}

/// Verifies a candidate `GroupRoster` against an optional previous `GroupRoster` and a
/// trusted-device lookup closure returning `(profile, device_id) -> Option<ik_sign_pub_b64>`.
pub fn verify_group_roster_update<F>(
    previous: Option<&GroupRoster>,
    candidate: &GroupRoster,
    lookup_trusted_sign_pub: F,
) -> Result<(), CryptoError>
where
    F: Fn(&ProfileName, DeviceId) -> Option<String>,
{
    candidate.validate_structure()?;

    if let Some(prev) = previous {
        if candidate.group_id != prev.group_id {
            return Err(CryptoError::UntrustedRoster(
                "group_id mismatch on roster update".into(),
            ));
        }
        if candidate.group_epoch <= prev.group_epoch {
            return Err(CryptoError::UntrustedRoster(format!(
                "non-monotonic group_epoch {} (previous {})",
                candidate.group_epoch, prev.group_epoch
            )));
        }
        if !prev.admins.contains(&candidate.signed_by_profile) {
            return Err(CryptoError::UntrustedRoster(format!(
                "signer '{}' is not an authorized admin in previous group epoch {}",
                candidate.signed_by_profile, prev.group_epoch
            )));
        }
    } else if !candidate.admins.contains(&candidate.signed_by_profile) {
        return Err(CryptoError::UntrustedRoster(format!(
            "initial group roster signer '{}' must be listed as a group admin",
            candidate.signed_by_profile
        )));
    }

    let sign_pub_b64 = lookup_trusted_sign_pub(&candidate.signed_by_profile, candidate.signed_by_device)
        .ok_or_else(|| {
            CryptoError::UntrustedRoster(format!(
                "group roster signer device {} is not a locally trusted device for '{}'",
                candidate.signed_by_device, candidate.signed_by_profile
            ))
        })?;

    let verifying_key = decode_verifying_key(&sign_pub_b64)?;
    let signable = candidate.canonical_signable_bytes();
    verify_ed25519(&verifying_key, &signable, &candidate.signature)?;
    Ok(())
}
