//! The notary's ML-DSA-87 identity, held outside the process that serves sessions.
//!
//! A seat uses its identity key twice: to authenticate its sealed links
//! ([`crate::net::Net::secure_links`], context `pqtlsn/link/v1`) and to sign the statement
//! ([`crate::quorum::signed_message`], context [`pqtlsn_wire::statement::MLDSA_CONTEXT`]). Every
//! use goes through [`Identity`]. In a deployment the serving process holds a [`RemoteSigner`], and the key
//! lives in a small [`Signer`] process reached over a Unix socket ([`serve_signer`]).
//!
//! What this protects, and what it does not:
//! * The key cannot be read out of the serving process, which parses network input and runs the
//!   MPC: a compromise there ends when the process is replaced, and the key need not be rotated.
//! * The signer signs only the two contexts above, never arbitrary bytes. A statement must parse
//!   as a [`crate::quorum::SignedMessage`], name a server the signer's own policy lists, carry a
//!   time within the allowed skew, and be the first statement for its session id: **a second,
//!   different statement for the same session is refused by the signer**, so even a compromised
//!   serving process cannot make this seat sign two responses for one session (the anti-reroll
//!   property of [`crate::session::Mode::Quorum`] rests on that). Statements are capped per minute,
//!   and every signature is appended to a journal file, which is read back at start.
//! * It cannot make a compromised serving process honest: that process runs the computation the
//!   statement attests, so it can obtain a signature on a statement for a session it never ran
//!   (with a fresh session id), up to the rate cap, and each such signature is in the journal.
//!   The link context is signed for any 32 to 64 byte transcript hash, so a compromised process can
//!   also authenticate links as this seat while it is compromised.
//!
//! * An application that needs the seat to sign something of its own (a release under a key a
//!   program pins) keeps that key here too ([`Signer::with_extension`]): requests whose opcode is
//!   [`FIRST_EXTENSION_OP`] or above are the extension's, and it can hold the statement they name
//!   to this signer's policy ([`Signer::admit_statement`]).
//!
//! Access to the socket: it is created `0600` inside a directory that must belong to the signer's
//! user and must not be group- or world-writable. On Linux the signer also reads the connecting
//! process's uid from the kernel (`SO_PEERCRED`, through `rustix`) and serves only the uids it was
//! given; the client checks the signer's uid the same way. Connecting needs write permission on the
//! socket, so when it is given another user's uid the socket is `0666` and that check is the guard.
//! Other Unix systems rely on the file permissions alone (there is no safe `getpeereid` binding in
//! the workspace's dependencies): there the socket stays `0600`, and a signer asked to serve another
//! user's uid refuses to start rather than open the socket to everyone.

use crate::error::{MpcError, Result};
use crate::quorum::SignedMessage;
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::{hex, parse_hex_array};
use pqtlsn_wire::statement::MLDSA_CONTEXT;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use crate::identity::{Identity, LINK_CONTEXT};

/// What the signer agrees to sign.
#[derive(Clone, Debug)]
pub struct SignerPolicy {
    /// Server names whose statements it signs; `None`: any.
    pub servers: Option<Vec<String>>,
    /// Largest difference between a statement's time and the signer's clock.
    pub max_skew: Duration,
    /// Statements per minute.
    pub statements_per_minute: usize,
}

impl Default for SignerPolicy {
    fn default() -> Self {
        Self { servers: None, max_skew: Duration::from_secs(300), statements_per_minute: 120 }
    }
}

/// The signing key with its policy and journal, and the application's extension, if it has one.
pub struct Signer {
    key: mldsa::SigningKey,
    policy: SignerPolicy,
    state: Mutex<SignerState>,
    extension: Option<Arc<dyn SignerExtension>>,
}

/// What an application adds to the signer process: the requests whose opcode is
/// [`FIRST_EXTENSION_OP`] or above ([`RemoteSigner::extension`] sends them).
pub trait SignerExtension: Send + Sync {
    /// The answer to request `op` with body `body`, or the refusal. `signer` is the signer that
    /// holds this extension: [`Signer::admit_statement`] holds a statement the request names to
    /// the signer's policy and to its one statement per session.
    fn handle(&self, signer: &Signer, op: u8, body: &[u8]) -> Result<Vec<u8>>;
}

/// How long the serving process waits for the signer's answer (an extension that waits for
/// something answers within it).
pub const SIGNER_REPLY: Duration = Duration::from_secs(60);

struct SignerState {
    /// Session id -> SHA3-256 of the statement message signed for it.
    signed: HashMap<[u8; 32], [u8; 32]>,
    recent: Vec<Instant>,
    journal: Option<std::fs::File>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Signer {
    /// A signer for `key`. With `journal`, every statement signature is appended to that file
    /// (`unix-time statement sid-hex digest-hex` per line; created `0600`), and the sessions already
    /// in it are never signed for again.
    pub fn new(key: mldsa::SigningKey, policy: SignerPolicy, journal: Option<&Path>) -> std::io::Result<Self> {
        let mut signed = HashMap::new();
        let file = match journal {
            None => None,
            Some(p) => {
                // Only a missing journal is an empty one; one this signer cannot read entirely is an
                // error, never a licence to sign a session again. Held exclusively while this signer
                // lives, and read only once held: two signers on one journal would each admit a
                // different statement for one session (review K6).
                let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "signer journal");
                let mut f = std::fs::OpenOptions::new().create(true).read(true).append(true).mode(0o600).open(p)?;
                f.try_lock().map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "signer journal: held by another signer"))?;
                let mut text = String::new();
                f.read_to_string(&mut text)?;
                // The journal is one key's: `key <SHA3-256 of the public key>` first (a journal from
                // before this line has none, and is taken as this key's).
                let header = format!("key {}", hex(&sha3_256(&key.public_key())));
                let mut lines = text.lines().filter(|l| !l.is_empty()).peekable();
                match lines.peek() {
                    None => writeln!(f, "{header}").and_then(|()| f.sync_data())?,
                    Some(first) if *first == header => {
                        lines.next();
                    }
                    Some(first) if first.starts_with("key ") => {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "signer journal: another key's"))
                    }
                    Some(_) => {}
                }
                for line in lines {
                    let f: Vec<&str> = line.split(' ').collect();
                    let [_, "statement", sid, digest] = f[..] else { return Err(bad()) };
                    signed.insert(parse_hex_array::<32>(sid).ok_or_else(bad)?, parse_hex_array::<32>(digest).ok_or_else(bad)?);
                }
                Some(f)
            }
        };
        Ok(Self { key, policy, state: Mutex::new(SignerState { signed, recent: Vec::new(), journal: file }), extension: None })
    }

    /// This signer answering the requests at [`FIRST_EXTENSION_OP`] and above with `extension`.
    #[must_use]
    pub fn with_extension(mut self, extension: Arc<dyn SignerExtension>) -> Self {
        self.extension = Some(extension);
        self
    }

    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key()
    }

    /// Sign `message` under `ctx` if the policy allows it.
    pub fn decide(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx == LINK_CONTEXT {
            if !(32..=64).contains(&message.len()) {
                return Err(MpcError::Refused("a link signature is over a transcript hash"));
            }
            return Ok(self.key.sign(message, ctx, &mut Prg::from_os()));
        }
        if ctx != MLDSA_CONTEXT {
            return Err(MpcError::Refused("the signer signs links and statements only"));
        }
        self.admit(message, true)?;
        Ok(self.key.sign(crate::identity::to_sign(message, ctx)?, ctx, &mut Prg::from_os()))
    }

    /// The policy on a statement message an extension acts on, as for a statement signature
    /// ([`Signer::decide`]) but without this signer's clock (what the extension signs comes later
    /// than the statement, and it judges the time itself): it parses, names a server the policy
    /// lists, and is the first statement for its session (journaled) or that one. So an extension
    /// that admits its statement here acts for at most one statement per session, the one this
    /// signer signs.
    pub fn admit_statement(&self, message: &[u8]) -> Result<SignedMessage> {
        self.admit(message, false)?;
        SignedMessage::parse(message).map_err(|_| MpcError::Refused("not a statement"))
    }

    /// The policy on a statement message: it parses, names a server the policy lists, carries a
    /// time within the skew of this signer's clock (`clock`; a release checks the commitment
    /// instead), and is the first statement for its session (journaled) or that one.
    fn admit(&self, message: &[u8], clock: bool) -> Result<()> {
        let m = SignedMessage::parse(message).map_err(|_| MpcError::Refused("not a statement"))?;
        if let Some(servers) = &self.policy.servers {
            if !servers.contains(&m.statement.server_name) {
                return Err(MpcError::Refused("the signer does not attest this server"));
            }
        }
        if clock && unix_now().abs_diff(m.statement.time_unix) > self.policy.max_skew.as_secs() {
            return Err(MpcError::Refused("the statement's time is outside the allowed skew"));
        }
        let digest = sha3_256(message);
        let mut st = self.state.lock().map_err(|_| MpcError::Protocol("signer state"))?;
        match st.signed.get(&m.sid) {
            Some(d) if *d != digest => return Err(MpcError::Refused("a different statement was already signed for this session")),
            Some(_) => {}
            None => {
                let now = Instant::now();
                st.recent.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
                if st.recent.len() >= self.policy.statements_per_minute {
                    return Err(MpcError::Refused("statement rate limit"));
                }
                st.recent.push(now);
                if let Some(f) = st.journal.as_mut() {
                    writeln!(f, "{} statement {} {}", unix_now(), hex(&m.sid), hex(&digest))
                        .and_then(|()| f.sync_data())
                        .map_err(|_| MpcError::Protocol("signer journal"))?;
                }
                st.signed.insert(m.sid, digest);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The socket.
// ---------------------------------------------------------------------------------------------

/// Largest request or response frame.
pub const MAX_FRAME: usize = 1 << 20;
const OP_PUBLIC_KEY: u8 = 1;
const OP_SIGN: u8 = 2;
/// The first opcode an extension answers ([`Signer::with_extension`]); every one below is the
/// signer's own.
pub const FIRST_EXTENSION_OP: u8 = 16;

fn write_frame(s: &mut UnixStream, body: &[u8]) -> std::io::Result<()> {
    s.write_all(&(body.len() as u32).to_le_bytes())?;
    s.write_all(body)
}

fn read_frame(s: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut v = vec![0u8; n];
    s.read_exact(&mut v)?;
    Ok(v)
}

/// The uid of the process at the other end of `s`, where the kernel reports it.
#[must_use]
pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        rustix::net::sockopt::socket_peercred(s).ok().map(|c| c.uid.as_raw())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = s;
        None
    }
}

/// This process's uid.
#[must_use]
pub fn my_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Bind the signer's socket at `path` for the uids [`serve_signer`] will serve: its directory must
/// belong to this user and not be group- or world-writable; the socket is `0600`, or on Linux
/// `0666` when `allowed_uids` names another user (the peer's uid is the check there). Elsewhere a
/// list naming another user is an error: nothing would check the peer. A stale socket of ours is
/// replaced; anything else at the path is an error.
pub fn bind_socket(path: &Path, allowed_uids: &[u32]) -> std::io::Result<UnixListener> {
    let others = allowed_uids.iter().any(|&u| u != my_uid());
    if others && !cfg!(target_os = "linux") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "serving another user's uid needs Linux: here the socket's mode is the only check, and 0600 keeps that user out",
        ));
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the socket path names no file"))?;
    // On Linux the directory is opened once and every later step goes through that descriptor: the
    // directory checked is the one the socket is bound, restricted and published in, even if a path
    // above it is swapped meanwhile (a `0666` restriction must not land on another file of ours).
    #[cfg(target_os = "linux")]
    let pinned = rustix::fs::open(dir, rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty())?;
    #[cfg(target_os = "linux")]
    let (base, owner, mode) = {
        use std::os::fd::AsRawFd;
        let st = rustix::fs::fstat(&pinned)?;
        (PathBuf::from(format!("/proc/self/fd/{}", pinned.as_raw_fd())), st.st_uid, st.st_mode)
    };
    #[cfg(not(target_os = "linux"))]
    let (base, owner, mode) = {
        let meta = std::fs::metadata(dir)?;
        (dir.to_path_buf(), meta.uid(), meta.mode())
    };
    if owner != my_uid() || mode & 0o022 != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the socket directory must be ours and not group- or world-writable"));
    }
    let at = base.join(name);
    if let Ok(m) = std::fs::symlink_metadata(&at) {
        use std::os::unix::fs::FileTypeExt;
        if !m.file_type().is_socket() || m.uid() != my_uid() {
            return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "something other than our socket is at the path"));
        }
        if UnixStream::connect(&at).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "a signer is already serving this socket"));
        }
        std::fs::remove_file(&at)?;
    }
    // Bind under a fresh name, restrict it, then move it into place.
    let staging: PathBuf = base.join(format!(".s{}", hex(&Prg::from_os().bytes(6))));
    let listener = UnixListener::bind(&staging)?;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(if others { 0o666 } else { 0o600 }))?;
    std::fs::rename(&staging, &at)?;
    Ok(listener)
}

/// Serve `signer` on `listener` until it fails: one thread per connection, at most
/// `max_connections` at once; a frame must complete within 5 s of the connection's last request,
/// and an idle connection is closed after 60 s. On Linux only processes whose uid is in
/// `allowed_uids` are served.
pub fn serve_signer(listener: &UnixListener, signer: &Arc<Signer>, allowed_uids: &[u32], max_connections: usize) -> std::io::Result<()> {
    let live = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        // On Linux the peer's uid is the guard (a socket for another user is `0666`): a connection
        // whose uid the kernel does not give is not served either.
        match peer_uid(&s) {
            Some(u) if !allowed_uids.contains(&u) => continue,
            None if cfg!(target_os = "linux") => continue,
            _ => {}
        }
        if live.fetch_add(1, Ordering::SeqCst) >= max_connections {
            live.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (signer, live) = (signer.clone(), live.clone());
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            while let Ok(req) = read_frame(&mut s) {
                let resp = handle(&signer, &req);
                if write_frame(&mut s, &resp).is_err() {
                    break;
                }
            }
            live.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Response: status `0` and the body, or status `1` and the refusal reason, in words (UTF-8, as
/// the error displays): the serving process passes it on ([`MpcError::Signer`]).
fn handle(signer: &Signer, req: &[u8]) -> Vec<u8> {
    let r = match req.first() {
        Some(&OP_PUBLIC_KEY) if req.len() == 1 => Ok(signer.public_key()),
        Some(&OP_SIGN) if req.len() >= 2 && req.len() >= 2 + usize::from(req[1]) => {
            let (ctx, msg) = req[2..].split_at(usize::from(req[1]));
            signer.decide(msg, ctx)
        }
        Some(&op) if op >= FIRST_EXTENSION_OP => match &signer.extension {
            Some(ext) => ext.handle(signer, op, &req[1..]),
            None => Err(MpcError::Refused("this signer holds no extension")),
        },
        _ => Err(MpcError::Malformed("signer request")),
    };
    match r {
        Ok(body) => [&[0u8][..], &body].concat(),
        Err(e) => [&[1u8][..], e.to_string().as_bytes()].concat(),
    }
}

/// An [`Identity`] whose key is in a [`Signer`] process: one connection per request.
pub struct RemoteSigner {
    path: PathBuf,
    public_key: Vec<u8>,
    signer_uid: u32,
}

impl RemoteSigner {
    /// Connect to the signer at `path`, which must run as `signer_uid` (checked where the kernel
    /// reports it), and learn its public key.
    pub fn connect(path: &Path, signer_uid: u32) -> Result<Self> {
        let mut r = Self { path: path.to_path_buf(), public_key: Vec::new(), signer_uid };
        r.public_key = r.request(&[OP_PUBLIC_KEY])?;
        if r.public_key.len() != mldsa::PK_LEN {
            return Err(MpcError::Malformed("signer public key"));
        }
        Ok(r)
    }

    /// Request `op` (at least [`FIRST_EXTENSION_OP`]) of the signer's extension with `body`: its
    /// answer, or [`MpcError::Signer`] (the signer refused, or holds no extension, in its words).
    pub fn extension(&self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        if op < FIRST_EXTENSION_OP {
            return Err(MpcError::Protocol("an extension opcode is 16 or above"));
        }
        self.request(&[&[op][..], body].concat())
    }

    fn request(&self, req: &[u8]) -> Result<Vec<u8>> {
        let mut s = UnixStream::connect(&self.path).map_err(MpcError::io("connecting to the signer"))?;
        if peer_uid(&s).is_some_and(|u| u != self.signer_uid) {
            return Err(MpcError::Refused("the signer socket belongs to another user"));
        }
        s.set_read_timeout(Some(SIGNER_REPLY)).map_err(MpcError::io("the signer socket"))?;
        write_frame(&mut s, req).map_err(MpcError::io("writing to the signer"))?;
        let resp = read_frame(&mut s).map_err(MpcError::io("reading the signer's answer"))?;
        match resp.split_first() {
            Some((0, body)) => Ok(body.to_vec()),
            // Its reason, as it gave it (bounded: it is a line for a log).
            Some((1, why)) => Err(MpcError::Signer(String::from_utf8_lossy(&why[..why.len().min(512)]).into_owned())),
            _ => Err(MpcError::Malformed("signer response")),
        }
    }
}

impl Identity for RemoteSigner {
    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| MpcError::Protocol("context too long"))?;
        let sig = self.request(&[&[OP_SIGN, ctx_len][..], ctx, message].concat())?;
        // A signer that returns anything but a valid signature is not trusted further.
        if !mldsa::verify(&self.public_key, crate::identity::to_sign(message, ctx)?, ctx, &sig) {
            return Err(MpcError::Malformed("signature from the signer"));
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::quorum::{signed_message, Statement};
    use crate::session::Engine;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    fn statement(server: &str, time_unix: u64, resp: u8) -> Statement {
        Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix,
            server_name: server.to_string(),
            server_key: [4; 32],
            req_commit: [5; 32],
            sats_commitment: [7; 32],
            cats_commitment: [9; 32],
            seat_keys: [0; 32],
            request_template: [8; 32],
            context: [0; 32],
            part: crate::quorum::Part::Shared {
                hello_hash: vec![1; 32],
                handshake_hash: vec![2; 32],
                server_handshake_traffic_secret: vec![3; 32],
                release: pqtlsn_wire::statement::Release::Relayed { resp_commit: [resp; 32] },
            },
        }
    }

    fn message(sid: u8, st: &Statement) -> Vec<u8> {
        signed_message(
            &[sid; 32],
            1,
            1,
            Engine::Asymmetric,
            crate::relay::RequestBinding::Prover,
            crate::keyupdate::RequestSplit::Joint,
            &[[9; 32]],
            st,
        )
    }

    fn dir(tag: &str) -> PathBuf {
        // Short: a Unix socket path is limited to about 100 bytes, and macOS's temp_dir is long.
        let d = PathBuf::from("/tmp").join(format!("pqs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    /// Over the socket: the public key, a link signature, a statement and its repetition are
    /// signed and verify; a second statement for the same session, a server outside the policy,
    /// a stale time, an unknown context and an over-long link message are refused. A restarted
    /// signer reads its journal and still refuses the second statement.
    #[test]
    fn the_signer_signs_only_what_its_policy_allows() {
        let d = dir("policy");
        let sock = d.join("signer.sock");
        let journal = d.join("journal");
        let key = mldsa::SigningKey::from_seed(&[3; 32]);
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let signer = Arc::new(Signer::new(key, policy.clone(), Some(&journal)).unwrap());
        let me = my_uid();
        let listener = bind_socket(&sock, &[me]).unwrap();
        assert_eq!(std::fs::metadata(&sock).unwrap().mode() & 0o777, 0o600);
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = RemoteSigner::connect(&sock, me).unwrap();
        assert_eq!(remote.public_key(), mldsa::SigningKey::from_seed(&[3; 32]).public_key());

        let th = [7u8; 32];
        let sig = remote.sign(&th, LINK_CONTEXT).unwrap();
        assert!(mldsa::verify(&remote.public_key(), &th, LINK_CONTEXT, &sig));
        assert!(remote.sign(&[7u8; 200], LINK_CONTEXT).is_err());
        assert!(remote.sign(&th, b"anything/else").is_err());

        let now = unix_now();
        let m1 = message(1, &statement("a.test", now, 6));
        let sig = remote.sign(&m1, MLDSA_CONTEXT).unwrap();
        assert!(mldsa::verify(&remote.public_key(), crate::quorum::signed_part(&m1).unwrap(), MLDSA_CONTEXT, &sig));
        remote.sign(&m1, MLDSA_CONTEXT).unwrap();
        let m1b = message(1, &statement("a.test", now, 99));
        // Audit N6: the signer's own reason reaches the serving process.
        assert_eq!(
            remote.sign(&m1b, MLDSA_CONTEXT).unwrap_err(),
            MpcError::Signer("refused: a different statement was already signed for this session".into())
        );
        assert_eq!(remote.extension(FIRST_EXTENSION_OP, &[]).unwrap_err(), MpcError::Signer("refused: this signer holds no extension".into()));
        assert!(signer.decide(&m1b, MLDSA_CONTEXT).is_err());
        assert!(remote.sign(&message(2, &statement("b.test", now, 6)), MLDSA_CONTEXT).is_err());
        assert!(remote.sign(&message(3, &statement("a.test", now - 3600, 6)), MLDSA_CONTEXT).is_err());
        assert!(remote.sign(b"not a statement at all", MLDSA_CONTEXT).is_err());

        // A restarted signer remembering the session from its journal:
        // one_signer_per_journal_and_a_restart_remembers.
        let _ = (policy, journal);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review K6 (Kimi, product path): two live signers on one key and journal would each admit a
    /// different statement for one session; the journal is held by one signer at a time (a
    /// second is refused at start), is the journal of one key, and a restarted signer still
    /// refuses a second statement for a session it signed.
    #[test]
    fn one_signer_per_journal_and_a_restart_remembers() {
        let d = dir("one-journal");
        let journal = d.join("journal");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let key = || mldsa::SigningKey::from_seed(&[3; 32]);
        let now = unix_now();
        let (m1, m1b) = (message(1, &statement("a.test", now, 6)), message(1, &statement("a.test", now, 99)));
        let first = Signer::new(key(), policy.clone(), Some(&journal)).unwrap();
        assert!(Signer::new(key(), policy.clone(), Some(&journal)).is_err(), "a second live signer on the journal");
        assert!(first.decide(&m1, MLDSA_CONTEXT).is_ok());
        drop(first);
        assert!(Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), policy.clone(), Some(&journal)).is_err(), "another key's journal");
        let again = Signer::new(key(), policy, Some(&journal)).unwrap();
        assert!(again.decide(&m1b, MLDSA_CONTEXT).is_err());
        assert!(again.decide(&m1, MLDSA_CONTEXT).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An extension answers the opcodes from [`FIRST_EXTENSION_OP`] up, over the socket, and can
    /// hold a statement to the signer's policy: a statement for a server outside it, or a second
    /// statement for a session the signer signed, is refused there too. Below 16 nothing reaches
    /// it, and a signer without one refuses every such request.
    #[test]
    fn an_extension_answers_its_opcodes_under_the_signers_policy() {
        struct Echo;
        impl SignerExtension for Echo {
            fn handle(&self, signer: &Signer, op: u8, body: &[u8]) -> Result<Vec<u8>> {
                if op == 17 {
                    signer.admit_statement(body)?;
                }
                Ok([&[op][..], body].concat())
            }
        }
        let d = dir("ext");
        let sock = d.join("signer.sock");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_extension(Arc::new(Echo)));
        let me = my_uid();
        let listener = bind_socket(&sock, &[me]).unwrap();
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = RemoteSigner::connect(&sock, me).unwrap();
        assert_eq!(remote.extension(16, b"xyz").unwrap(), b"\x10xyz");
        assert!(remote.extension(OP_SIGN, b"xyz").is_err(), "the signer's own opcodes are not an extension's");
        let now = unix_now();
        let m1 = message(1, &statement("a.test", now, 6));
        assert!(remote.extension(17, &m1).is_ok());
        assert!(remote.extension(17, &message(2, &statement("b.test", now, 6))).is_err(), "a server outside the policy");
        assert!(remote.extension(17, &message(1, &statement("a.test", now, 7))).is_err(), "a second statement for the session");
        assert!(remote.sign(&message(1, &statement("a.test", now, 7)), MLDSA_CONTEXT).is_err(), "nor signed by the key");
        let plain = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap();
        assert!(handle(&plain, &[16, 1, 2]).starts_with(&[1]), "no extension: refused");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A socket directory others can write to is refused, and so is a second signer on a live
    /// socket; the statement rate is capped.
    #[test]
    fn the_socket_and_the_rate_are_guarded() {
        let d = dir("guard");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        let me = my_uid();
        assert!(bind_socket(&d.join("s"), &[me]).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let l = bind_socket(&d.join("s"), &[me]).unwrap();
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), SignerPolicy::default(), None).unwrap());
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&l, &s2, &[me], 8));
        let _ = RemoteSigner::connect(&d.join("s"), me).unwrap();
        assert!(bind_socket(&d.join("s"), &[me]).is_err(), "a live signer's socket is not replaced");

        let capped =
            Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), SignerPolicy { statements_per_minute: 2, ..SignerPolicy::default() }, None).unwrap();
        let now = unix_now();
        for sid in 0..2 {
            capped.decide(&message(sid, &statement("x", now, 1)), MLDSA_CONTEXT).unwrap();
        }
        assert_eq!(capped.decide(&message(9, &statement("x", now, 1)), MLDSA_CONTEXT), Err(MpcError::Refused("statement rate limit")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `--allow-uid`: connecting needs write permission on the socket, so on Linux a socket that
    /// serves another user is `0666` (the kernel refused that user at `connect` while it was
    /// `0600`), and the peer's uid decides: a uid off the list reaches the socket and the signer
    /// closes it. A socket for this user alone stays `0600`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_for_another_uid_is_open_to_connect_and_the_signer_decides() {
        let d = dir("allow");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        let me = my_uid();
        let other = me.wrapping_add(1);
        let _ours = bind_socket(&d.join("a"), &[me]).unwrap();
        assert_eq!(mode(&d.join("a")), 0o600);
        let l = bind_socket(&d.join("b"), &[me, other]).unwrap();
        assert_eq!(mode(&d.join("b")), 0o666);
        drop(l);
        let l = bind_socket(&d.join("b"), &[other]).unwrap();
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), SignerPolicy::default(), None).unwrap());
        std::thread::spawn(move || serve_signer(&l, &signer, &[other], 8));
        let e = RemoteSigner::connect(&d.join("b"), me).err().expect("a uid off the list is not served");
        assert!(matches!(e, MpcError::Io { what: "writing to the signer" | "reading the signer's answer", .. }), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Off Linux nothing checks the peer's uid, so a signer asked to serve another user does not
    /// start: no socket is bound, rather than one open to every user or one that user cannot reach.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_a_socket_for_another_uid_is_refused() {
        let d = dir("allow-off-linux");
        let me = my_uid();
        let e = bind_socket(&d.join("s"), &[me, me.wrapping_add(1)]).err().expect("refused");
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
        assert!(std::fs::symlink_metadata(d.join("s")).is_err(), "nothing is left at the path");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "no staging socket either");
        let _ours = bind_socket(&d.join("t"), &[me]).unwrap();
        assert_eq!(std::fs::metadata(d.join("t")).unwrap().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The statement journal is the signer's own: created `0600`, not as the umask leaves it.
    #[test]
    fn the_statement_journal_is_created_owner_only() {
        let d = dir("journal-mode");
        let journal = d.join("journal");
        drop(Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), Some(&journal)).unwrap());
        assert_eq!(std::fs::metadata(&journal).unwrap().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }
}
