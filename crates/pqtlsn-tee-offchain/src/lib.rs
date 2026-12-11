// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Off-chain check of an attested pqtlsn seat on AMD SEV-SNP or AWS Nitro Enclaves.
//!
//! Neither platform can be checked by a Solana program: both sign with ECDSA P-384, for which
//! Solana has no precompile (see `pqtlsn_sol_wire::attest_doc`). So a seat's owner stores the
//! document where anyone can fetch it and writes its SHA-256 on-chain, and a reader checks it
//! here: [`seat::verify_seat`] (the record, the digest, then [`seat::verify_document`]).
//!
//! # Provenance
//!
//! The vendor verifiers ([`nitro`], [`snp`], [`snp_chain`], [`x509_chain`], and the test-only
//! `synthetic`) are vendored from `tee-verify-core` in ember's `dregg-winter-workshop` repository
//! (`tee-verify/crates/tee-verify-core`, at commit `1dff7a125d3ffc6fef3f729f4af5cd8451cc80ca`,
//! whose last change to the crate is `82c748c9bc2cd1cb1e0b968d23cee4d18fee8f55`, 2026-12-08). Its
//! licence is `Apache-2.0 OR MIT` (workspace `license`, SPDX headers), the same terms as pqtlsn's
//! `MIT OR Apache-2.0`, by the same author; the texts are `LICENSE-MIT` and `LICENSE-APACHE`
//! beside this crate. Trimmed for pqtlsn: the Intel TDX verifier and its `dcap-qvl` dependency
//! (pqtlsn checks TDX with `pqtlsn-attest`), the unified `Evidence` / `TrustAnchors` entry point,
//! the P-256 and RSA PKCS#1 v1.5 signature arms and the WebPKI server-auth path of `x509_chain`,
//! and the synthetic PKI's TDX builder and directory I/O. What remains is otherwise unchanged but
//! for formatting to pqtlsn's `rustfmt.toml`.
//!
//! Test vectors (`tests/data`): `nitro_att.bin` (a real document from an enclave in debug mode)
//! and the AMD CRLs from `tee-verify-core`; an Azure SEV-SNP report (`azure_hcl_report_snp.bin`,
//! an HCL report whose bytes 32..1216 are the SNP report) from Microsoft's `az-snp-vtpm` 0.7.4
//! (`az-cvm-vtpm` commit `29ef1581561e85a3a2313f80c738aabe064c4bc4`), MIT, licence in
//! `tests/data/LICENSE-az-snp-vtpm`; and that report's VCEK (`azure_snp_vcek_kds.der`), fetched
//! from AMD's KDS on 2026-12-10 for the report's `CHIP_ID` and `REPORTED_TCB` (`az-snp-vtpm`'s own
//! `certs.pem` holds another chip's VCEK).

pub mod nitro;
pub mod seat;
pub mod snp;
pub mod snp_chain;
pub mod types;
pub mod x509_chain;

#[cfg(any(test, feature = "synthetic-pki"))]
pub mod synthetic;

pub use seat::{verify_document, verify_seat, Pins, Policy, Refusal, SeatRefusal, Verified};
pub use snp::{SnpProduct, TcbVersion};
pub use types::{TcbStatus, VerifyTime};
