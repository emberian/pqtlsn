//! Key files: one reader for each kind, one owner-only writer.
//!
//! - A Solana keypair file is JSON as `solana-keygen` writes it ([`keypair`], through
//!   `pqtlsn_sol_seat::soltx::Keypair::read`).
//! - A seed file is 64 hex digits and a newline, readable by its owner only ([`seed`], [`new_seed`]:
//!   pqtlsn's own reader and writer).

use crate::profile::{expand, Res};
use pqtlsn_sol_seat::soltx::Keypair;
use std::path::Path;

/// The Solana keypair in `path` (`~/` expanded).
pub fn keypair(path: &Path) -> Res<Keypair> {
    let p = expand(path);
    Keypair::read(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Write `bytes` to a new file at `path` readable and writable by its owner only (mode 0600 on Unix,
/// an owner-only DACL on Windows: `pqtlsn_private_file`); an existing file is replaced, and narrowed.
pub fn write_private(path: &Path, bytes: &[u8]) -> Res<()> {
    use pqtlsn_private_file::{Access, Create};
    use std::io::Write;
    let mut f = pqtlsn_private_file::open(path, Create::Truncate, Access::Write).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// The 32-byte seed in `path` (`~/` expanded): pqtlsn's one seed reader
/// (`pqtlsn_cli::keys::read_seed`, which refuses a seed others can read).
pub fn seed(path: &Path) -> Res<[u8; 32]> {
    pqtlsn_cli::keys::read_seed(&expand(path))
}

/// A fresh seed written to `path` (owner-only, its directory made); refused if the file exists.
pub fn new_seed(path: &Path) -> Res<[u8; 32]> {
    let p = expand(path);
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    pqtlsn_cli::keys::new_seed(&p)
}

/// A fresh Solana keypair file at `path` (as `solana-keygen new` writes it); refused if it exists.
pub fn new_keypair(path: &Path) -> Res<Keypair> {
    let p = expand(path);
    if p.exists() {
        return Err(format!("{}: exists; a keypair is never overwritten", p.display()));
    }
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut s = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut s);
    let k = Keypair::from_seed(&s);
    let mut bytes = s.to_vec();
    bytes.extend_from_slice(&k.address());
    write_private(&p, serde_json::to_string(&bytes).map_err(|e| e.to_string())?.as_bytes())?;
    Ok(k)
}

/// A fresh keypair kept in memory only: an account's address for one transaction (a lockfile
/// attestation's account, which signs its own creation).
#[must_use]
pub fn fresh_keypair() -> Keypair {
    let mut s = [0u8; 32];
    pqtlsn_crypto::rng::os_random(&mut s);
    Keypair::from_seed(&s)
}
