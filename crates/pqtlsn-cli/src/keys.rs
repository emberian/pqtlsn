//! Seed files: 32 bytes as 64 hex digits, owner-only.

use std::path::Path;

/// The seed in `path`, a file only its owner can read (a seed others can read is refused: whoever
/// reads it holds the key).
pub fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{}: a seed must be readable by its owner only (mode {:o}; chmod 600 it)", path.display(), mode & 0o777));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("{}: not hex ({e})", path.display()))?;
    bytes.try_into().map_err(|_| format!("{}: a seed is 32 bytes (64 hex digits)", path.display()))
}

/// A new seed from the operating system, written to `path` owner-only (`0600`); refused if `path`
/// exists, so no key is ever overwritten.
pub fn new_seed(path: &Path) -> Result<[u8; 32], String> {
    let seed = pqtlsn_crypto::rng::os_seed();
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("{}: exists; a seed is never overwritten", path.display())
        } else {
            at(e)
        }
    })?;
    std::io::Write::write_all(&mut f, format!("{}\n", hex::encode(seed)).as_bytes()).and_then(|()| f.sync_all()).map_err(at)?;
    Ok(seed)
}

/// The ML-DSA-87 verification key of `seed` and its pin (SHA3-256), the value `--pin` takes.
#[must_use]
pub fn notary_key(seed: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let pk = pqtlsn_crypto::mldsa::SigningKey::from_seed(seed).public_key();
    let pin = pqtlsn_crypto::keccak::sha3_256(&pk);
    (pk, pin)
}

/// A pin given as 64 hex digits.
pub fn parse_pin(hex_text: &str) -> Result<[u8; 32], String> {
    hex::decode(hex_text.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| format!("{hex_text}: a pin is the SHA3-256 of a seat's ML-DSA-87 key, 64 hex digits (`pqtlsn notary key` prints it)"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_new_seed_is_owner_only_never_overwritten_and_read_back() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("n.seed");
        let seed = super::new_seed(&path).unwrap();
        assert_eq!(super::read_seed(&path).unwrap(), seed);
        assert!(super::new_seed(&path).unwrap_err().contains("never overwritten"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(super::read_seed(&path).unwrap_err().contains("owner only"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
