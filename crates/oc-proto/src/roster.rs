use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::ProtoError;
use crate::id::{ConversationId, DeviceId, ProfileName};
use crate::validate::MAX_GROUP_MEMBERS;

/// Single-use prekey pair (classical X25519 + post-quantum ML-KEM-768),
/// base64url-encoded without padding on the wire, signed by `IK_sign` so a
/// compromised mailbox server cannot substitute an attacker's ML-KEM key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimePrekey {
    pub opk_id: u32,
    pub opk_dh_pub: String,
    pub opk_pq_pub: String,
    pub sig: String,
}

/// Public key material uploaded by a device and fetched by peers before initiating PQXDH.
///
/// A valid `spk_sig` proves possession of `ik_sign_pub`, NOT that the profile owner
/// approved this device. Device authorization is established separately via `DeviceRoster`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrekeyBundle {
    pub device_id: DeviceId,
    pub profile: ProfileName,
    pub ik_sign_pub: String,
    pub ik_dh_pub: String,
    pub spk_id: u32,
    pub spk_dh_pub: String,
    pub spk_pq_pub: String,
    pub spk_sig: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub one_time_prekeys: Vec<OneTimePrekey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_pem: Option<String>,
}

/// Public identity tuple for one active device inside a signed `DeviceRoster`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterDeviceEntry {
    pub device_id: DeviceId,
    pub ik_sign_pub: String,
    pub ik_dh_pub: String,
}

/// Monotonically numbered device roster signed by an already-trusted device of `profile`.
///
/// Clients verify the signature chain locally so a compromised mailbox server cannot
/// silently inject an unapproved device into either contact fan-out or self-sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRoster {
    pub profile: ProfileName,
    pub roster_seq: u64,
    pub active_devices: Vec<RosterDeviceEntry>,
    #[serde(default)]
    pub revoked_devices: Vec<DeviceId>,
    pub signed_by: DeviceId,
    pub signature: String,
}

impl DeviceRoster {
    /// Structural validation (cryptographic signature verification lives in `oc-crypto`).
    pub fn validate_structure(&self) -> Result<(), ProtoError> {
        if self.roster_seq == 0 {
            return Err(ProtoError::InvalidRoster("roster_seq must be >= 1".into()));
        }
        if self.active_devices.is_empty() {
            return Err(ProtoError::InvalidRoster(
                "device roster must contain at least one active device".into(),
            ));
        }

        let mut active_ids = BTreeSet::new();
        for entry in &self.active_devices {
            if !active_ids.insert(entry.device_id) {
                return Err(ProtoError::InvalidRoster(format!(
                    "duplicate active device {}",
                    entry.device_id
                )));
            }
            if entry.ik_sign_pub.is_empty() || entry.ik_dh_pub.is_empty() {
                return Err(ProtoError::InvalidRoster(format!(
                    "device {} is missing identity public keys",
                    entry.device_id
                )));
            }
        }

        let mut revoked_ids = BTreeSet::new();
        for &revoked in &self.revoked_devices {
            if !revoked_ids.insert(revoked) {
                return Err(ProtoError::InvalidRoster(format!(
                    "duplicate revoked device {revoked}"
                )));
            }
            if active_ids.contains(&revoked) {
                return Err(ProtoError::InvalidRoster(format!(
                    "device {revoked} cannot be both active and revoked"
                )));
            }
        }

        if self.signature.is_empty() {
            return Err(ProtoError::InvalidRoster("missing roster signature".into()));
        }
        Ok(())
    }

    /// Deterministic canonical bytes covered by `signature` (with devices sorted by `device_id`).
    pub fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut active = self.active_devices.clone();
        active.sort_by_key(|d| d.device_id);
        let mut revoked = self.revoked_devices.clone();
        revoked.sort();

        #[derive(Serialize)]
        struct Payload<'a> {
            domain: &'static str,
            profile: &'a ProfileName,
            roster_seq: u64,
            active_devices: Vec<RosterDeviceEntry>,
            revoked_devices: Vec<DeviceId>,
            signed_by: DeviceId,
        }

        serde_json::to_vec(&Payload {
            domain: "OC-v1-DEVICE-ROSTER",
            profile: &self.profile,
            roster_seq: self.roster_seq,
            active_devices: active,
            revoked_devices: revoked,
            signed_by: self.signed_by,
        })
        .expect("canonical roster serialization is infallible")
    }
}

/// Monotonically numbered group membership roster signed by a trusted device of a current admin
/// (activated in Milestone 1.1 / Phase 1G).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRoster {
    pub group_id: ConversationId,
    pub name: String,
    pub group_epoch: u64,
    pub admins: Vec<ProfileName>,
    pub members: Vec<ProfileName>,
    pub signed_by_profile: ProfileName,
    pub signed_by_device: DeviceId,
    pub signature: String,
}

impl GroupRoster {
    pub fn validate_structure(&self) -> Result<(), ProtoError> {
        if self.name.trim().is_empty() || self.name.len() > 64 {
            return Err(ProtoError::InvalidRoster(
                "group name must be 1..=64 bytes and non-blank".into(),
            ));
        }
        if self.group_epoch == 0 {
            return Err(ProtoError::InvalidRoster(
                "group_epoch must be >= 1".into(),
            ));
        }
        if self.members.is_empty() || self.members.len() > MAX_GROUP_MEMBERS {
            return Err(ProtoError::InvalidRoster(format!(
                "group must have 1..={MAX_GROUP_MEMBERS} members"
            )));
        }
        if self.admins.is_empty() {
            return Err(ProtoError::InvalidRoster(
                "group must have at least one admin".into(),
            ));
        }

        let mut member_set = BTreeSet::new();
        for m in &self.members {
            if !member_set.insert(m) {
                return Err(ProtoError::InvalidRoster(format!(
                    "duplicate group member '{m}'"
                )));
            }
        }

        let mut admin_set = BTreeSet::new();
        for a in &self.admins {
            if !admin_set.insert(a) {
                return Err(ProtoError::InvalidRoster(format!(
                    "duplicate group admin '{a}'"
                )));
            }
            if !member_set.contains(a) {
                return Err(ProtoError::InvalidRoster(format!(
                    "group admin '{a}' must also be a member"
                )));
            }
        }

        if self.signature.is_empty() {
            return Err(ProtoError::InvalidRoster(
                "missing group roster signature".into(),
            ));
        }
        Ok(())
    }

    /// Deterministic canonical bytes covered by `signature` (with members/admins sorted).
    pub fn canonical_signable_bytes(&self) -> Vec<u8> {
        let mut admins = self.admins.clone();
        admins.sort();
        let mut members = self.members.clone();
        members.sort();

        #[derive(Serialize)]
        struct Payload<'a> {
            domain: &'static str,
            group_id: ConversationId,
            name: &'a str,
            group_epoch: u64,
            admins: Vec<ProfileName>,
            members: Vec<ProfileName>,
            signed_by_profile: &'a ProfileName,
            signed_by_device: DeviceId,
        }

        serde_json::to_vec(&Payload {
            domain: "OC-v1-GROUP-ROSTER",
            group_id: self.group_id,
            name: &self.name,
            group_epoch: self.group_epoch,
            admins,
            members,
            signed_by_profile: &self.signed_by_profile,
            signed_by_device: self.signed_by_device,
        })
        .expect("canonical group roster serialization is infallible")
    }
}
