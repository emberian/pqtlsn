// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The vendor-neutral types the SNP and Nitro verifiers share.
//!
//! pqtlsn trim: the source's unified `Evidence` / `TrustAnchors` / `VerifyPolicy` (which carry
//! Intel TDX and `dcap-qvl`) are removed; pqtlsn checks TDX with its own `pqtlsn-attest`, and
//! pqtlsn's entry point is [`crate::seat`].

use std::time::{SystemTime, UNIX_EPOCH};

use crate::nitro;

/// Outcome of platform TCB / firmware evaluation.
///
/// Separates "TCB met the configured floor" from "the platform exposes no TCB rung" (AWS Nitro).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TcbStatus {
    /// Platform TCB / firmware version was evaluated against policy and met the floor.
    MetPolicy,
    /// Platform TCB / firmware version was evaluated and fell below the configured floor.
    BelowPolicy,
    /// Platform attestation format carries no microcode/firmware TCB version (AWS Nitro).
    NoPolicyOnPlatform,
}

impl TcbStatus {
    /// `true` iff a TCB policy ran and actively rejected the platform as down-level.
    pub fn is_refusal(self) -> bool {
        matches!(self, TcbStatus::BelowPolicy)
    }

    /// `true` iff a TCB policy ran and succeeded.
    pub fn is_met(self) -> bool {
        matches!(self, TcbStatus::MetPolicy)
    }
}

/// Verification clock and Nitro freshness window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyTime {
    /// Seconds since the Unix epoch used for X.509 validity, CRL currency, and Nitro freshness.
    pub now_unix: i64,
    /// Maximum age (seconds) of a Nitro document relative to `now_unix`. `None` disables the
    /// wall-clock age gate (certificate validity is still checked at both the document's
    /// timestamp and `now_unix`).
    pub nitro_max_age_secs: Option<u64>,
}

impl VerifyTime {
    /// Verify at `now_unix` with the default 3600s Nitro freshness window.
    pub fn at(now_unix: i64) -> Self {
        Self { now_unix, nitro_max_age_secs: Some(nitro::DEFAULT_MAX_DOC_AGE_SECS) }
    }

    /// Verify at `now_unix` without enforcing Nitro document age.
    pub fn at_without_nitro_freshness(now_unix: i64) -> Self {
        Self { now_unix, nitro_max_age_secs: None }
    }

    /// Fail-closed wall-clock time; refuses if the host system clock reads before the Unix epoch.
    pub fn now() -> Result<Self, String> {
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock is before the Unix epoch; refused".to_string())?.as_secs();
        let now_unix = i64::try_from(secs).map_err(|_| "system clock seconds overflow i64; refused".to_string())?;
        Ok(Self::at(now_unix))
    }
}
