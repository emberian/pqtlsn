//! The notary's key in its own process (`pqtlsn notary signer`): it signs link transcripts and
//! statements only, one statement per session id, for the uids it serves
//! (`pqtlsn_mpc::signer`). An application adds operations of its own with a [`SignerExtension`].

use pqtlsn_mpc::signer::{bind_socket, my_uid, serve_signer, Signer, SignerExtension, SignerPolicy};
use std::path::Path;
use std::sync::Arc;

/// What a signer serves.
pub struct SignerArgs<'a> {
    /// Its socket; the directory must be the user's and not group- or world-writable.
    pub socket: &'a Path,
    /// The key's seed file.
    pub seed_file: &'a Path,
    /// The append-only journal of signed statements, read back at start.
    pub journal: Option<&'a Path>,
    /// Server names whose statements are signed; empty: any.
    pub servers: Vec<String>,
    /// Further uids allowed to connect (this user always may).
    pub allow_uids: &'a [u32],
}

/// Serve the signer until the socket fails. `extension` adds an application's operations
/// (opcodes it owns); `on_start` is told the key's pin and the uids served once it listens.
pub fn serve(a: &SignerArgs<'_>, extension: Option<Arc<dyn SignerExtension>>, on_start: impl FnOnce(&[u8; 32], &[u32])) -> Result<(), String> {
    let key = pqtlsn_crypto::mldsa::SigningKey::from_seed(&crate::keys::read_seed(a.seed_file)?);
    let policy = SignerPolicy { servers: (!a.servers.is_empty()).then(|| a.servers.clone()), ..SignerPolicy::default() };
    let mut signer = Signer::new(key, policy, a.journal).map_err(|e| e.to_string())?;
    if let Some(x) = extension {
        signer = signer.with_extension(x);
    }
    let signer = Arc::new(signer);
    let mut uids = vec![my_uid()];
    uids.extend_from_slice(a.allow_uids);
    let listener = bind_socket(a.socket, &uids).map_err(|e| format!("{}: {e}", a.socket.display()))?;
    on_start(&pqtlsn_crypto::keccak::sha3_256(&signer.public_key()), &uids);
    serve_signer(&listener, &signer, &uids, 64).map_err(|e| e.to_string())
}
