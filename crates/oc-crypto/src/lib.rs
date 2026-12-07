//! Cryptographic engine for `OC` (implemented in Phase 1B).
//!
//! Planned `suite_id = 1` construction (pending final review before Phase 1B):
//! - Signal PQXDH (`X25519` + `ML-KEM-768` + `Ed25519` + `HKDF-SHA256`)
//! - Signal Double Ratchet (`X25519` + `ChaCha20-Poly1305`)
//! - Two-layer authenticated envelope (`BodyAAD` + `WrapperAAD` with `body_hash`)
//! - Signed `DeviceRoster` and `GroupRoster` verification

use oc_proto::SuiteId;

/// Returns the default cipher suite targeted by Milestone 1.
pub fn default_suite() -> SuiteId {
    SuiteId::HybridPqxdhDoubleRatchetV1
}
