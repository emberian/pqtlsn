//! Seed files: 32 bytes as 64 hex digits, owner-only.

use std::path::Path;

/// The seed in `path`, a file only its owner can read (a seed others can read is refused: whoever
/// reads it holds the key). Unix: no group or other mode bit; Windows: no DACL entry letting anyone
/// but this user, `SYSTEM` or the Administrators read it (`pqtlsn_private_file::others_may_read`).
pub fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    if let Some(why) = pqtlsn_private_file::others_may_read(path).map_err(|e| format!("{}: {e}", path.display()))? {
        return Err(format!("{}: a seed must be readable by its owner only ({why})", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim()).map_err(|e| format!("{}: not hex ({e})", path.display()))?;
    bytes.try_into().map_err(|_| format!("{}: a seed is 32 bytes (64 hex digits)", path.display()))
}

/// A new seed from the operating system, written to `path` owner-only (mode 0600 on Unix, an
/// owner-only DACL on Windows); refused if `path` exists, so no key is ever overwritten.
pub fn new_seed(path: &Path) -> Result<[u8; 32], String> {
    use pqtlsn_private_file::{Access, Create};
    let seed = pqtlsn_crypto::rng::os_seed();
    let at = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut f = pqtlsn_private_file::open(path, Create::New, Access::Write).map_err(|e| {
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
        // Windows: a seed the Users group may also read (granted by icacls, as a user would) is
        // refused, naming that group.
        #[cfg(windows)]
        {
            let s = std::process::Command::new("icacls").arg(&path).args(["/grant", "*S-1-5-32-545:(R)"]).status().unwrap();
            assert!(s.success());
            let e = super::read_seed(&path).unwrap_err();
            assert!(e.contains("owner only") && e.contains("S-1-5-32-545"), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
