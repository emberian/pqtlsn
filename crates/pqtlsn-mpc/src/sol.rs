//! sol-pqtlsn's files for the client in another process (`sol/client`, `pqtlsn-sol`), which
//! builds and submits the program's transactions.
//!
//! * The prover's session directory, written at the commitment, during the session
//!   ([`FileCommitter`]): [`STATEMENT_FILE`], the statement `H_C` the seats will sign, and
//!   [`RECORDS_FILE`], the response records as received (`header || ciphertext || tag` each,
//!   concatenated). The client posts `Commit { H_C, R, n_records }` from them (`pqtlsn-sol commit
//!   --session DIR --finalized`) and, once the seat has released, streams the records
//!   (`pqtlsn-sol open --session DIR`).
//! * The seat's release file ([`FileReleaser`]): `masked || signature`, which the seat posts
//!   itself (`pqtlsn-sol release --file F`); the prover never holds a release the chain has not
//!   seen. Under a fact (`crate::fact`) the file is the signature alone, posted by the same
//!   command as `FactRelease`; the prover's [`FACT_FILE`] is the fact it posts (`pqtlsn-sol
//!   post-fact --file F`).
//!
//! [`write_session`] writes the prover's directory from a chain-ordered receipt.

use crate::chain::{wait_committed, ChainView, Committer, Releaser};
use crate::error::{MpcError, Result};
use crate::quorum::{signed_part, statement_digest, ReleaseOrder, SignedMessage};
use crate::receipt::Receipt;
use pqtlsn_sol_wire::jorts::SIG_LEN;
use pqtlsn_sol_wire::statement::STATEMENT_LEN;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const STATEMENT_FILE: &str = "statement.bin";
pub const RECORDS_FILE: &str = "resp_records.bin";
/// The prover's pad on the released secret, then the salt of its commitment (32 + 32 bytes).
pub const PAD_FILE: &str = "pad.bin";

/// The seat's release for one request ([`FileReleaser`]): `release-<request, base58>.bin`, so
/// concurrent sessions of one seat never write or post each other's release (review K5).
#[must_use]
pub fn release_file(request: &[u8; 32]) -> String {
    format!("release-{}.bin", crate::chain::base58(request))
}
/// Under a fact, the prover's `PostFact` data ([`pqtlsn_sol_wire::fact::FactBody::post_bytes`]).
pub const FACT_FILE: &str = "fact.bin";

/// Write `bytes` to `dir/name` whole or not at all (a reader polling the directory never sees half
/// a file): a temporary file in `dir` that did not exist before (created exclusively, owner-only,
/// so nothing planted in `dir`, a link included, is ever written through), synced, then renamed
/// over `name` (which replaces a link there, never what it points at) (review K4).
fn put(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    use std::io::Write;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let io = |_| MpcError::Protocol("session directory");
    std::fs::create_dir_all(dir).map_err(io)?;
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".{name}.{}.{n}.partial", std::process::id()));
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let mut f = open.open(&tmp).map_err(io)?;
    let path = dir.join(name);
    let written = f.write_all(bytes).and_then(|()| f.sync_all()).and_then(|()| std::fs::rename(&tmp, &path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(io)?;
    Ok(path)
}

/// `dir`, made owner-only if missing; refused unless it is a directory (not a link) of this
/// process's user that no other user may write: what the seat's release files are kept in, read
/// by its release command (review K4: a shared, stranger-made directory is refused).
fn private_dir(dir: &Path) -> Result<()> {
    let refuse = |_| MpcError::Refused("the release directory: not one only this user writes");
    let mut make = std::fs::DirBuilder::new();
    make.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
    make.create(dir).map_err(refuse)?;
    let m = std::fs::symlink_metadata(dir).map_err(refuse)?;
    if !m.is_dir() {
        return Err(MpcError::Refused("the release directory: not a directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o002 != 0 {
            return Err(MpcError::Refused("the release directory: another user's, or writable by anyone"));
        }
    }
    Ok(())
}

/// The commitment's files: the statement, the response records, and the pad with its salt.
pub fn write_commit(dir: &Path, statement: &[u8; STATEMENT_LEN], records: &[Vec<u8>], pad: &[u8; 32], salt: &[u8; 32]) -> Result<Vec<PathBuf>> {
    Ok(vec![put(dir, STATEMENT_FILE, statement)?, put(dir, RECORDS_FILE, &records.concat())?, put(dir, PAD_FILE, &[&pad[..], salt].concat())?])
}

/// The prover's session directory from a chain-ordered receipt.
pub fn write_session(dir: &Path, receipt: &Receipt) -> Result<Vec<PathBuf>> {
    let m = SignedMessage::parse(&receipt.signed_message)?;
    if m.statement.release != ReleaseOrder::ChainOrdered {
        return Err(MpcError::Refused("the receipt is not for chain-ordered release"));
    }
    // What `pqtlsn-sol open` streams: the pad went on-chain with the commitment.
    Ok(vec![
        put(dir, STATEMENT_FILE, signed_part(&receipt.signed_message).expect("parsed"))?,
        put(dir, RECORDS_FILE, &receipt.response_records.concat())?,
    ])
}

/// A seat's [`Releaser`] for a client in another process: it writes the release into
/// `dir/`[`release_file`] (`masked (32) || signature (868)`; `dir` must be this user's and
/// writable by no other, [`FileReleaser::new`]) and runs `cmd` (`sh -c`,
/// with `PQTLSN_SOL_RELEASE` set to that file and `PQTLSN_SOL_REQUEST` to the request account in
/// base58; for example `pqtlsn-sol release --request "$PQTLSN_SOL_REQUEST" --file
/// "$PQTLSN_SOL_RELEASE" ...`), which returns once the transaction is confirmed.
pub struct FileReleaser {
    pub dir: PathBuf,
    pub cmd: String,
}

impl FileReleaser {
    /// A releaser into `dir`, made owner-only if missing, refused if another user's or writable
    /// by anyone: checked when the seat starts, and again at each release.
    pub fn new(dir: PathBuf, cmd: String) -> Result<Self> {
        private_dir(&dir)?;
        Ok(Self { dir, cmd })
    }
}

impl Releaser for FileReleaser {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> Result<()> {
        if sig.len() != SIG_LEN {
            return Err(MpcError::Malformed("release signature"));
        }
        private_dir(&self.dir)?;
        let file = put(&self.dir, &release_file(request), &[&masked[..], sig].concat())?;
        let ok = std::process::Command::new("sh")
            .arg("-c")
            .arg(&self.cmd)
            .env("PQTLSN_SOL_RELEASE", &file)
            .env("PQTLSN_SOL_REQUEST", crate::chain::base58(request))
            .status()
            .map_err(|_| MpcError::Protocol("the release command did not start"))?
            .success();
        if ok {
            Ok(())
        } else {
            Err(MpcError::Refused("the release command failed"))
        }
    }

    /// A fact release: the file is the signature alone (868 bytes), and the same command posts it.
    fn fact_release(&self, request: &[u8; 32], sig: &[u8]) -> Result<()> {
        if sig.len() != SIG_LEN {
            return Err(MpcError::Malformed("release signature"));
        }
        private_dir(&self.dir)?;
        let file = put(&self.dir, &release_file(request), sig)?;
        let ok = std::process::Command::new("sh")
            .arg("-c")
            .arg(&self.cmd)
            .env("PQTLSN_SOL_RELEASE", &file)
            .env("PQTLSN_SOL_REQUEST", crate::chain::base58(request))
            .status()
            .map_err(|_| MpcError::Protocol("the release command did not start"))?
            .success();
        if ok {
            Ok(())
        } else {
            Err(MpcError::Refused("the release command failed"))
        }
    }
}

/// The prover's [`Committer`] for a client in another process: it writes the commitment's files
/// into `dir`, runs `submit` if given (`sh -c`, with `PQTLSN_SOL_SESSION` set to `dir`; for
/// example `pqtlsn-sol commit ... --session "$PQTLSN_SOL_SESSION" --finalized`), and then waits
/// until the chain it reads shows the commitment finalized for the request account. Without
/// `submit`, someone else submits the files meanwhile. Under a fact it writes [`FACT_FILE`] and
/// runs `post_fact` if given (`PQTLSN_SOL_FACT` the file, `PQTLSN_SOL_REQUEST` the account; for
/// example `pqtlsn-sol post-fact --request "$PQTLSN_SOL_REQUEST" --file "$PQTLSN_SOL_FACT" ...`),
/// else someone else posts it meanwhile; then it waits until the chain shows the post.
pub struct FileCommitter {
    pub dir: PathBuf,
    pub view: Arc<dyn ChainView>,
    pub submit: Option<String>,
    pub post_fact: Option<String>,
    pub poll: Duration,
    pub timeout: Duration,
}

impl Committer for FileCommitter {
    fn commit(&self, statement: &[u8; STATEMENT_LEN], _resp_commit: &[u8; 32], records: &[Vec<u8>], pad: &[u8; 32], salt: &[u8; 32]) -> Result<()> {
        let w = pqtlsn_sol_wire::statement::Statement::from_bytes(statement).map_err(|_| MpcError::Malformed("statement"))?;
        write_commit(&self.dir, statement, records, pad, salt)?;
        if let Some(cmd) = &self.submit {
            let ok = std::process::Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .env("PQTLSN_SOL_SESSION", &self.dir)
                .status()
                .map_err(|_| MpcError::Protocol("the commit command did not start"))?
                .success();
            if !ok {
                return Err(MpcError::Refused("the commit command failed"));
            }
        }
        let digest = statement_digest(statement).expect("a whole statement");
        wait_committed(&*self.view, &w.request_account, &digest, self.poll, self.timeout).map(|_| ())
    }

    fn post_fact(&self, request: &[u8; 32], post: &[u8]) -> Result<()> {
        let file = put(&self.dir, FACT_FILE, post)?;
        if let Some(cmd) = &self.post_fact {
            let ok = std::process::Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .env("PQTLSN_SOL_FACT", &file)
                .env("PQTLSN_SOL_REQUEST", crate::chain::base58(request))
                .status()
                .map_err(|_| MpcError::Protocol("the post-fact command did not start"))?
                .success();
            if !ok {
                return Err(MpcError::Refused("the post-fact command failed"));
            }
        }
        crate::fact::wait_fact_posted(&*self.view, request, u64::MAX, self.poll, self.timeout).map(|_| ())
    }
}

/// The response records in a [`RECORDS_FILE`], one by one.
pub fn read_records(buf: &[u8]) -> Result<Vec<Vec<u8>>> {
    let bad = MpcError::Malformed("response records file");
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let len = 5 + usize::from(u16::from_be_bytes([*buf.get(at + 3).ok_or(bad.clone())?, *buf.get(at + 4).ok_or(bad.clone())?]));
        let r = buf.get(at..at + len).ok_or(bad.clone())?;
        pqtlsn_sol_wire::records::split(r).ok_or(bad.clone())?;
        out.push(r.to_vec());
        at += len;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqtlsn-sol-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Review K4 (Kimi, product path): a file planted in the release directory, at the name the
    /// seat writes through, is never followed: the file it points at is left as it was.
    #[cfg(unix)]
    #[test]
    fn the_release_never_writes_through_a_planted_link() {
        let d = scratch("planted");
        std::fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        let rel = FileReleaser::new(d.join("rel"), "true".into()).unwrap();
        let name = release_file(&[1; 32]);
        // The final name, and every temporary name this process would try first.
        std::os::unix::fs::symlink(&victim, rel.dir.join(&name)).unwrap();
        for n in 0..64 {
            std::os::unix::fs::symlink(&victim, rel.dir.join(format!(".{name}.{}.{n}.partial", std::process::id()))).unwrap();
        }
        let _ = rel.release(&[1; 32], &[2; 32], &[3; SIG_LEN]);
        assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
        // A directory anyone may write is refused, at start and at a release.
        let open = d.join("open");
        std::fs::create_dir_all(&open).unwrap();
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777)).unwrap();
        assert!(FileReleaser::new(open.clone(), "true".into()).is_err());
        assert!(FileReleaser { dir: open, cmd: "true".into() }.release(&[1; 32], &[2; 32], &[3; SIG_LEN]).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review K5 (Kimi, product path): two requests' releases from one seat are two files, so a
    /// later session's release never replaces one whose command is still reading it.
    #[test]
    fn each_request_has_its_own_release_file() {
        let d = scratch("two");
        let rel = FileReleaser::new(d.join("rel"), "cp \"$PQTLSN_SOL_RELEASE\" \"$PQTLSN_SOL_RELEASE.seen\"".into()).unwrap();
        rel.release(&[1; 32], &[0xa1; 32], &[0xa2; SIG_LEN]).unwrap();
        rel.release(&[2; 32], &[0xb1; 32], &[0xb2; SIG_LEN]).unwrap();
        let mut seen: Vec<Vec<u8>> = std::fs::read_dir(&rel.dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "seen"))
            .map(|p| std::fs::read(p.with_extension("")).unwrap())
            .collect();
        seen.sort();
        assert_eq!(seen.len(), 2, "one file per request");
        assert_eq!(seen[0][..32], [0xa1; 32]);
        assert_eq!(seen[1][..32], [0xb1; 32]);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn rec(len: usize) -> Vec<u8> {
        let mut r = vec![0x17, 0x03, 0x03];
        r.extend_from_slice(&((len + 16) as u16).to_be_bytes());
        r.extend((0..len + 16).map(|i| i as u8));
        r
    }

    /// The records file reads back as the records, and the commitment the program fixes when they
    /// are uploaded and sealed (`Keccak-256` of the file's bytes) is the prover's.
    #[test]
    fn the_records_file_reads_back_and_commits_alike() {
        use pqtlsn_crypto::keccak::Keccak256;
        let records = vec![rec(10), rec(2000), rec(64 * 14)];
        let dir = std::env::temp_dir().join(format!("pqtlsn-sol-session-{}", std::process::id()));
        let st = [0u8; STATEMENT_LEN];
        write_commit(&dir, &st, &records, &[5; 32], &[6; 32]).unwrap();
        assert_eq!(std::fs::read(dir.join(PAD_FILE)).unwrap(), [[5u8; 32], [6; 32]].concat());
        let back = read_records(&std::fs::read(dir.join(RECORDS_FILE)).unwrap()).unwrap();
        assert_eq!(back, records);
        assert_eq!(std::fs::read(dir.join(STATEMENT_FILE)).unwrap(), st);
        let file = std::fs::read(dir.join(RECORDS_FILE)).unwrap();
        let on_chain = pqtlsn_sol_wire::Keccak::hash(&Keccak256, &file);
        assert_eq!(Some(on_chain), crate::quorum::chain_response_commitment(&records));
        // A cut-short file is refused, not read as fewer records.
        let mut cut = records.concat();
        cut.pop();
        assert!(read_records(&cut).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
