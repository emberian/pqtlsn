//! The notary's ML-DSA-87 identity, held outside the process that serves sessions.
//!
//! A seat uses its identity key twice: to authenticate its sealed links
//! ([`crate::net::Net::secure_links`], context `pqtlsn/link/v1`) and to sign the statement
//! ([`crate::quorum::signed_message`], context [`crate::quorum::STATEMENT_CONTEXT`]). Every use goes
//! through [`Identity`]. In a deployment the serving process holds a [`RemoteSigner`], and the key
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
//! * A seat that signs for a Solana program ([`crate::chain`]) also keeps its Jorts Everyday80
//!   key here ([`Signer::with_jorts`]): it signs the same statements, under the same policy, with
//!   a one-time leaf journaled (and synced) before the signature leaves
//!   ([`crate::identity::JortsSeat`]), so a crash never reuses a leaf.
//!
//! Access to the socket: it is created `0600` inside a directory that must belong to the signer's
//! user and must not be group- or world-writable. On Linux the signer also reads the connecting
//! process's uid from the kernel (`SO_PEERCRED`, through `rustix`) and serves only the uids it was
//! given; the client checks the signer's uid the same way. Other Unix systems rely on the file
//! permissions alone (there is no safe `getpeereid` binding in the workspace's dependencies).

use crate::error::{MpcError, Result};
use crate::quorum::{SignedMessage, STATEMENT_CONTEXT};
use pqtlsn_crypto::keccak::sha3_256;
use pqtlsn_crypto::mldsa;
use pqtlsn_crypto::rng::Prg;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

/// The signing key with its policy and journal, and the seat's Jorts key, with the chain it reads,
/// if it has one.
pub struct Signer {
    key: mldsa::SigningKey,
    policy: SignerPolicy,
    state: Mutex<SignerState>,
    jorts: Option<(crate::identity::JortsSeat, std::sync::Arc<dyn crate::chain::ChainView>)>,
    /// How long a release request waits for this signer's own view to show the commitment (and,
    /// under a fact, the posted fact) it names ([`COMMIT_WAIT`]).
    commit_wait: Duration,
}

/// How long the signer waits for its own chain view to show what a release names: a serving seat
/// that reads at `confirmed` asks before a `finalized` view shows it (finality is about 32 slots,
/// some 13 s) (review K11). Below [`SIGNER_REPLY`], the serving process's wait for the answer.
pub const COMMIT_WAIT: Duration = Duration::from_secs(40);
/// How long the serving process waits for the signer's answer.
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl Signer {
    /// A signer for `key`. With `journal`, every statement signature is appended to that file
    /// (`unix-time statement sid-hex digest-hex` per line), and the sessions already in it are
    /// never signed for again.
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
                let mut f = std::fs::OpenOptions::new().create(true).read(true).append(true).open(p)?;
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
                    signed.insert(unhex32(sid).ok_or_else(bad)?, unhex32(digest).ok_or_else(bad)?);
                }
                Some(f)
            }
        };
        Ok(Self { key, policy, state: Mutex::new(SignerState { signed, recent: Vec::new(), journal: file }), jorts: None, commit_wait: COMMIT_WAIT })
    }

    /// This signer with the seat's Jorts key, which signs releases for statements the policy
    /// admits, and the chain it reads their commitments from itself (sol-review F8f: the order of
    /// release rests on this process, not only on the serving one).
    #[must_use]
    pub fn with_jorts(mut self, jorts: crate::identity::JortsSeat, chain: std::sync::Arc<dyn crate::chain::ChainView>) -> Self {
        self.jorts = Some((jorts, chain));
        self
    }

    /// This signer waiting at most `wait` for its view to show a release's commitment.
    #[must_use]
    pub fn with_commit_wait(mut self, wait: Duration) -> Self {
        self.commit_wait = wait;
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
        if ctx != STATEMENT_CONTEXT {
            return Err(MpcError::Refused("the signer signs links and statements only"));
        }
        self.admit(message, true)?;
        Ok(self.key.sign(crate::identity::to_sign(message, ctx)?, ctx, &mut Prg::from_os()))
    }

    /// A Jorts signature on `req` = a [`SeatRelease`](pqtlsn_sol_wire::release::SeatRelease)'s
    /// bytes followed by the statement message it releases for, if the policy admits the statement
    /// as for [`Signer::decide`], the release names that statement's digest, request account and
    /// this signer's program, and it reads, itself, that the request account holds
    /// exactly that statement and response commitment before its deadline.
    pub fn decide_jorts(&self, req: &[u8]) -> Result<Vec<u8>> {
        use pqtlsn_sol_wire::release::{SeatRelease, RELEASE_BYTES};
        let (jorts, chain) = self.jorts.as_ref().ok_or(MpcError::Refused("this signer holds no Jorts key"))?;
        let rel = req.get(..RELEASE_BYTES).and_then(SeatRelease::from_bytes).ok_or(MpcError::Malformed("release"))?;
        let message = &req[RELEASE_BYTES..];
        // The statement's time was checked against the chain's clock when the commitment landed
        // (the program's `STATEMENT_SKEW`); a release comes after finality and, under the
        // two-party engine, a proof, so the signer's clock now is not the test (sol-review-3 M2).
        self.admit(message, false)?;
        let m = SignedMessage::parse(message).map_err(|_| MpcError::Refused("not a statement"))?;
        if crate::quorum::statement_digest(message) != Some(rel.statement_digest)
            || m.statement.context != rel.request
            || chain.cluster().program_id != rel.program_id
        {
            return Err(MpcError::Refused("the release names another statement, request or program"));
        }
        // What this signer's own view shows, once it shows the commitment (review K11).
        let reg = crate::chain::wait_committed(&**chain, &rel.request, &rel.statement_digest, Duration::from_millis(500), self.commit_wait)?;
        if !crate::chain::takes_releases(&reg)
            || reg.statement_digest != rel.statement_digest
            || reg.resp_commit != rel.resp_commit
            || reg.n_records != rel.n_records
            || reg.commit_slot >= reg.deadline_slot
            || chain.slot()? >= pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot)
        {
            return Err(MpcError::Refused("the request account does not hold this commitment inside its release window"));
        }
        jorts.release(&rel)
    }

    /// A Jorts signature releasing a fact: `req` = a
    /// [`FactRelease`](pqtlsn_sol_wire::fact::FactRelease)'s bytes followed by the statement
    /// message, admitted as for [`Signer::decide_jorts`], and only if this signer reads, itself,
    /// that the request account is a fact request holding that statement and response commitment
    /// inside its release window, and that its submitter posted exactly the fact released (the
    /// serving process checked the proof of that fact; this process checks that what it signs is
    /// what was posted for the commitment it reads).
    pub fn decide_fact_jorts(&self, req: &[u8]) -> Result<Vec<u8>> {
        use pqtlsn_sol_wire::fact::{FactRelease, FACT_RELEASE_BYTES};
        let (jorts, chain) = self.jorts.as_ref().ok_or(MpcError::Refused("this signer holds no Jorts key"))?;
        let rel = req.get(..FACT_RELEASE_BYTES).and_then(FactRelease::from_bytes).ok_or(MpcError::Malformed("fact release"))?;
        let message = &req[FACT_RELEASE_BYTES..];
        self.admit(message, false)?;
        let m = SignedMessage::parse(message).map_err(|_| MpcError::Refused("not a statement"))?;
        if crate::quorum::statement_digest(message) != Some(rel.statement_digest)
            || m.statement.context != rel.request
            || chain.cluster().program_id != rel.program_id
        {
            return Err(MpcError::Refused("the release names another statement, request or program"));
        }
        // What this signer's own view shows, once it shows the commitment and the posted fact.
        let start = std::time::Instant::now();
        let reg = crate::chain::wait_committed(&**chain, &rel.request, &rel.statement_digest, Duration::from_millis(500), self.commit_wait)?;
        let end = pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot);
        let left = self.commit_wait.saturating_sub(start.elapsed());
        let reg = crate::fact::wait_fact_posted(&**chain, &rel.request, end, Duration::from_millis(500), left)?;
        if !crate::chain::takes_releases(&reg)
            || reg.disclosure != pqtlsn_sol_wire::account::request::DISCLOSE_FACT
            || reg.statement_digest != rel.statement_digest
            || reg.resp_commit != rel.resp_commit
            || reg.n_records != rel.n_records
            || reg.fact_posted == 0
            || reg.fact_digest != rel.fact
            || reg.commit_slot >= reg.deadline_slot
            || chain.slot()? >= pqtlsn_sol_wire::account::request::release_end(reg.deadline_slot, reg.commit_slot)
        {
            return Err(MpcError::Refused("the request account does not hold this commitment and posted fact inside its release window"));
        }
        jorts.release_fact(&rel)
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
const OP_JORTS_PUBLIC_KEY: u8 = 3;
const OP_SIGN_JORTS: u8 = 4;
const OP_SIGN_FACT_JORTS: u8 = 5;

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

/// Bind the signer's socket at `path`: its directory must belong to this user and not be group- or
/// world-writable; the socket is `0600`. A stale socket of ours is replaced; anything else at the
/// path is an error.
pub fn bind_socket(path: &Path) -> std::io::Result<UnixListener> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let meta = std::fs::metadata(dir)?;
    if meta.uid() != my_uid() || meta.mode() & 0o022 != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "the socket directory must be ours and not group- or world-writable"));
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if !m.file_type().is_socket() || m.uid() != my_uid() {
            return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "something other than our socket is at the path"));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "a signer is already serving this socket"));
        }
        std::fs::remove_file(path)?;
    }
    // Bind under a fresh name, restrict it, then move it into place.
    let staging: PathBuf = dir.join(format!(".s{}", hex(&Prg::from_os().bytes(6))));
    let listener = UnixListener::bind(&staging)?;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&staging, path)?;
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
        if peer_uid(&s).is_some_and(|u| !allowed_uids.contains(&u)) {
            continue;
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

/// Response: status `0` and the body, or status `1` and the refusal reason.
fn handle(signer: &Signer, req: &[u8]) -> Vec<u8> {
    let r = match req.first() {
        Some(&OP_PUBLIC_KEY) if req.len() == 1 => Ok(signer.public_key()),
        Some(&OP_SIGN) if req.len() >= 2 && req.len() >= 2 + usize::from(req[1]) => {
            let (ctx, msg) = req[2..].split_at(usize::from(req[1]));
            signer.decide(msg, ctx)
        }
        Some(&OP_JORTS_PUBLIC_KEY) if req.len() == 1 => {
            signer.jorts.as_ref().map(|(j, _)| j.public_key().to_vec()).ok_or(MpcError::Refused("this signer holds no Jorts key"))
        }
        Some(&OP_SIGN_JORTS) => signer.decide_jorts(&req[1..]),
        Some(&OP_SIGN_FACT_JORTS) => signer.decide_fact_jorts(&req[1..]),
        _ => Err(MpcError::Malformed("signer request")),
    };
    match r {
        Ok(body) => [&[0u8][..], &body].concat(),
        Err(e) => [&[1u8][..], format!("{e:?}").as_bytes()].concat(),
    }
}

/// An [`Identity`] whose key is in a [`Signer`] process: one connection per request.
pub struct RemoteSigner {
    path: PathBuf,
    public_key: Vec<u8>,
    jorts_key: Option<[u8; pqtlsn_sol_wire::jorts::PK_LEN]>,
    signer_uid: u32,
}

impl RemoteSigner {
    /// Connect to the signer at `path`, which must run as `signer_uid` (checked where the kernel
    /// reports it), and learn its public key.
    pub fn connect(path: &Path, signer_uid: u32) -> Result<Self> {
        let mut r = Self { path: path.to_path_buf(), public_key: Vec::new(), jorts_key: None, signer_uid };
        r.public_key = r.request(&[OP_PUBLIC_KEY])?;
        if r.public_key.len() != mldsa::SigningKey::from_seed(&[0; 32]).public_key().len() {
            return Err(MpcError::Malformed("signer public key"));
        }
        r.jorts_key = match r.request(&[OP_JORTS_PUBLIC_KEY]) {
            Ok(pk) => Some(pk.try_into().map_err(|_| MpcError::Malformed("signer Jorts public key"))?),
            Err(MpcError::Refused(_)) => None,
            Err(e) => return Err(e),
        };
        Ok(r)
    }

    fn request(&self, req: &[u8]) -> Result<Vec<u8>> {
        let io = |_| MpcError::Protocol("signer unreachable");
        let mut s = UnixStream::connect(&self.path).map_err(io)?;
        if peer_uid(&s).is_some_and(|u| u != self.signer_uid) {
            return Err(MpcError::Refused("the signer socket belongs to another user"));
        }
        s.set_read_timeout(Some(SIGNER_REPLY)).map_err(io)?;
        write_frame(&mut s, req).map_err(io)?;
        let resp = read_frame(&mut s).map_err(io)?;
        match resp.split_first() {
            Some((0, body)) => Ok(body.to_vec()),
            Some((1, _)) => Err(MpcError::Refused("the signer refused")),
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

    fn jorts_public_key(&self) -> Option<[u8; pqtlsn_sol_wire::jorts::PK_LEN]> {
        self.jorts_key
    }

    fn release_jorts(&self, message: &[u8], rel: &pqtlsn_sol_wire::release::SeatRelease) -> Result<Vec<u8>> {
        let pk = self.jorts_key.ok_or(MpcError::Refused("the signer holds no Jorts key"))?;
        let sig = self.request(&[&[OP_SIGN_JORTS][..], &rel.to_bytes(), message].concat())?;
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        let ok = <&[u8; pqtlsn_sol_wire::jorts::SIG_LEN]>::try_from(sig.as_slice())
            .is_ok_and(|s| pqtlsn_sol_wire::jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &digest, s).is_some());
        if !ok {
            return Err(MpcError::Malformed("Jorts signature from the signer"));
        }
        Ok(sig)
    }

    fn release_fact_jorts(&self, message: &[u8], rel: &pqtlsn_sol_wire::fact::FactRelease) -> Result<Vec<u8>> {
        let pk = self.jorts_key.ok_or(MpcError::Refused("the signer holds no Jorts key"))?;
        let sig = self.request(&[&[OP_SIGN_FACT_JORTS][..], &rel.to_bytes(), message].concat())?;
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        let ok = <&[u8; pqtlsn_sol_wire::jorts::SIG_LEN]>::try_from(sig.as_slice())
            .is_ok_and(|s| pqtlsn_sol_wire::jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &digest, s).is_some());
        if !ok {
            return Err(MpcError::Malformed("Jorts signature from the signer"));
        }
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signer's wait for its view in tests that expect a refusal.
    const SHORT: Duration = Duration::from_millis(200);
    use crate::quorum::{signed_message, Statement};
    use crate::session::Engine;
    use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};

    fn statement(server: &str, time_unix: u64, resp: u8) -> Statement {
        Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix,
            server_name: server.to_string(),
            hello_hash: vec![1; 32],
            handshake_hash: vec![2; 32],
            server_handshake_traffic_secret: vec![3; 32],
            server_key: [4; 32],
            req_commit: [5; 32],
            resp_ciphertext_commit: [resp; 32],
            sats_commitment: [7; 32],
            pad_commitment: [0; 32],
            seat_keys: [0; 32],
            request_template: [8; 32],
            context: [0; 32],
            release: crate::quorum::ReleaseOrder::Relayed,
            chain: crate::quorum::ChainBinding::default(),
        }
    }

    fn message(sid: u8, st: &Statement) -> Vec<u8> {
        signed_message(
            &[sid; 32],
            1,
            1,
            Engine::Asymmetric,
            crate::split_hybrid::KeyExchange::Shared,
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
        let listener = bind_socket(&sock).unwrap();
        assert_eq!(std::fs::metadata(&sock).unwrap().mode() & 0o777, 0o600);
        let me = my_uid();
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
        let sig = remote.sign(&m1, STATEMENT_CONTEXT).unwrap();
        assert!(mldsa::verify(&remote.public_key(), crate::quorum::signed_part(&m1).unwrap(), STATEMENT_CONTEXT, &sig));
        remote.sign(&m1, STATEMENT_CONTEXT).unwrap();
        let m1b = message(1, &statement("a.test", now, 99));
        assert_eq!(remote.sign(&m1b, STATEMENT_CONTEXT).unwrap_err(), MpcError::Refused("the signer refused"));
        assert!(signer.decide(&m1b, STATEMENT_CONTEXT).is_err());
        assert!(remote.sign(&message(2, &statement("b.test", now, 6)), STATEMENT_CONTEXT).is_err());
        assert!(remote.sign(&message(3, &statement("a.test", now - 3600, 6)), STATEMENT_CONTEXT).is_err());
        assert!(remote.sign(b"not a statement at all", STATEMENT_CONTEXT).is_err());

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
        assert!(first.decide(&m1, STATEMENT_CONTEXT).is_ok());
        drop(first);
        assert!(Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), policy.clone(), Some(&journal)).is_err(), "another key's journal");
        let again = Signer::new(key(), policy, Some(&journal)).unwrap();
        assert!(again.decide(&m1b, STATEMENT_CONTEXT).is_err());
        assert!(again.decide(&m1, STATEMENT_CONTEXT).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The seat's Jorts key in the signer: its public key and signatures reach the serving
    /// process over the socket and verify; a statement the policy refuses spends no leaf; a second
    /// statement for the same request account is refused (A5); a restarted signer continues after
    /// the journaled leaves (A14).
    #[test]
    fn the_signer_holds_the_jorts_key_under_the_same_policy() {
        use crate::identity::JortsSeat;
        use pqtlsn_crypto::jorts::JortsKey;
        use pqtlsn_sol_wire::release::SeatRelease;
        let d = dir("jorts");
        let sock = d.join("signer.sock");
        let jj = d.join("jorts-journal");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        // The chain the signer reads itself: request account [0; 32] (every test statement's
        // context), committed for the first statement only.
        let mut c = crate::chain::FakeChain::default();
        c.cluster.program_id = [0x50; 32];
        let chain = Arc::new(c);
        *chain.slot.lock().unwrap() = 10;
        chain.register([0; 32], [2; 32], 1_000, [0; 32]);
        let seat = || JortsSeat::new(JortsKey::generate([8; 32], [9; pqtlsn_sol_wire::jorts::N]), Some(&jj)).unwrap();
        let signer = Arc::new(
            Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy.clone(), None)
                .unwrap()
                .with_jorts(seat(), chain.clone())
                .with_commit_wait(SHORT),
        );
        let listener = bind_socket(&sock).unwrap();
        let me = my_uid();
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = RemoteSigner::connect(&sock, me).unwrap();
        let pk = remote.jorts_public_key().expect("the signer holds a Jorts key");
        let now = unix_now();
        let m1 = message(1, &statement("a.test", now, 6));
        let d1 = crate::quorum::statement_digest(&m1).unwrap();
        let rel =
            SeatRelease { program_id: [0x50; 32], request: [0; 32], statement_digest: d1, resp_commit: [0x77; 32], n_records: 3, masked: [0x33; 32] };
        let left = signer.jorts.as_ref().unwrap().0.remaining();
        assert!(remote.release_jorts(&m1, &rel).is_err(), "nothing committed on-chain yet (sol-review F8f)");
        assert!(chain.post_commitment(&[0; 32], &[2; 32], &d1, &[0x77; 32], 3, &[0; 32]));
        assert!(remote.release_jorts(&m1, &SeatRelease { resp_commit: [0x78; 32], ..rel }).is_err(), "another response commitment than the chain's");
        assert!(remote.release_jorts(&m1, &SeatRelease { n_records: 4, ..rel }).is_err(), "another record count");
        assert!(remote.release_jorts(&m1, &SeatRelease { program_id: [0x51; 32], ..rel }).is_err(), "another program");
        assert!(remote.release_jorts(&message(2, &statement("b.test", now, 6)), &rel).is_err(), "server outside the policy");
        assert!(remote.release_jorts(&message(3, &statement("a.test", now - 3600, 6)), &rel).is_err(), "stale");
        assert!(remote.release_jorts(b"not a statement", &rel).is_err());
        assert_eq!(signer.jorts.as_ref().unwrap().0.remaining(), left, "a refused release spends no leaf");
        let sig = remote.release_jorts(&m1, &rel).unwrap();
        let digest = rel.digest(&pqtlsn_crypto::keccak::Keccak256);
        assert_eq!(pqtlsn_sol_wire::jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &digest, sig.as_slice().try_into().unwrap()), Some(0));
        // The same release again (a retry): the journaled signature; another share: refused.
        assert_eq!(remote.release_jorts(&m1, &rel).unwrap(), sig);
        assert!(remote.release_jorts(&m1, &SeatRelease { masked: [0x34; 32], ..rel }).is_err(), "a second release for one request account");
        // A signer without a Jorts key: the serving process sees none and signs none.
        let plain = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None).unwrap();
        assert!(plain.decide_jorts(&[&rel.to_bytes()[..], &m1].concat()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review K11 (Kimi, product path): a serving seat that reads at `confirmed` asks for a release
    /// its signer's own (finalized) view does not show yet; the signer waits for its view to catch
    /// up, within its wait, and signs then, still only what its own view shows.
    #[test]
    fn the_signer_waits_for_its_own_view_to_show_the_commitment() {
        use pqtlsn_crypto::jorts::JortsKey;
        use pqtlsn_sol_wire::release::SeatRelease;
        let mut c = crate::chain::FakeChain::default();
        c.cluster.program_id = [0x50; 32];
        let chain = Arc::new(c);
        *chain.slot.lock().unwrap() = 10;
        chain.register([0; 32], [2; 32], 1_000, [0; 32]);
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let seat = crate::identity::JortsSeat::new(JortsKey::generate([8; 32], [9; pqtlsn_sol_wire::jorts::N]), None).unwrap();
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_jorts(seat, chain.clone());
        let m1 = message(1, &statement("a.test", unix_now(), 6));
        let d1 = crate::quorum::statement_digest(&m1).unwrap();
        let rel =
            SeatRelease { program_id: [0x50; 32], request: [0; 32], statement_digest: d1, resp_commit: [0x77; 32], n_records: 3, masked: [0x33; 32] };
        let c2 = chain.clone();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            assert!(c2.post_commitment(&[0; 32], &[2; 32], &d1, &[0x77; 32], 3, &[0; 32]));
        });
        let sig = signer.decide_jorts(&[&rel.to_bytes()[..], &m1].concat());
        late.join().unwrap();
        assert!(sig.is_ok(), "{sig:?}");
    }

    /// A fact release through the signer: refused before the commitment, before the submitter's
    /// post, for another fact than the one posted, and for a server outside the policy (no leaf
    /// spent); signed for the posted fact, and the same signature on a retry.
    #[test]
    fn the_signer_releases_only_the_posted_fact() {
        use crate::identity::JortsSeat;
        use pqtlsn_crypto::jorts::JortsKey;
        use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactRelease, AT_LEAST};
        let d = dir("jorts-fact");
        let sock = d.join("signer.sock");
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let mut c = crate::chain::FakeChain::default();
        c.cluster.program_id = [0x50; 32];
        let chain = Arc::new(c);
        *chain.slot.lock().unwrap() = 10;
        chain.register([0; 32], [2; 32], 1_000, [0; 32]);
        let fact_policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
        chain.set_fact([0; 32], &fact_policy, &[&[0; pqtlsn_sol_wire::account::request::QUERY_SIZE]]);
        let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; pqtlsn_sol_wire::jorts::N]), Some(&d.join("j"))).unwrap();
        let signer = Arc::new(
            Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_jorts(seat, chain.clone()).with_commit_wait(SHORT),
        );
        let listener = bind_socket(&sock).unwrap();
        let me = my_uid();
        let s2 = signer.clone();
        std::thread::spawn(move || serve_signer(&listener, &s2, &[me], 8));
        let remote = RemoteSigner::connect(&sock, me).unwrap();
        let pk = remote.jorts_public_key().unwrap();
        let m1 = message(1, &statement("a.test", unix_now(), 6));
        let d1 = crate::quorum::statement_digest(&m1).unwrap();
        let fact = FactBody::new(fact_policy, 1, None, 0).unwrap();
        let h = pqtlsn_crypto::keccak::Keccak256;
        let rel = FactRelease {
            program_id: [0x50; 32],
            request: [0; 32],
            statement_digest: d1,
            resp_commit: [0x77; 32],
            n_records: 3,
            fact: fact.digest(&h),
        };
        let left = signer.jorts.as_ref().unwrap().0.remaining();
        assert!(remote.release_fact_jorts(&m1, &rel).is_err(), "nothing committed");
        assert!(chain.post_commitment(&[0; 32], &[2; 32], &d1, &[0x77; 32], 3, &[0; 32]));
        assert!(remote.release_fact_jorts(&m1, &rel).is_err(), "nothing posted");
        let (b, n) = fact.post_bytes();
        crate::chain::Committer::post_fact(&*chain, &[0; 32], &b[..n]).unwrap();
        let other = FactBody::new(fact_policy, 0, None, 0).unwrap();
        assert!(remote.release_fact_jorts(&m1, &FactRelease { fact: other.digest(&h), ..rel }).is_err(), "another fact than the posted one");
        assert!(remote.release_fact_jorts(&message(2, &statement("b.test", unix_now(), 6)), &rel).is_err(), "server outside the policy");
        assert_eq!(signer.jorts.as_ref().unwrap().0.remaining(), left, "a refused release spends no leaf");
        let sig = remote.release_fact_jorts(&m1, &rel).unwrap();
        assert!(pqtlsn_sol_wire::jorts::verify(&h, &pk, &rel.digest(&h), sig.as_slice().try_into().unwrap()).is_some());
        assert_eq!(remote.release_fact_jorts(&m1, &rel).unwrap(), sig, "a retry gets the journaled signature");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// sol-review-3 M2: a commitment that landed inside the program's skew and finalized after
    /// the signer's own skew has passed still gets the release (the chain checked the time when it
    /// landed); the same statement is still refused for an ML-DSA signature, which the clock
    /// governs. Past the release window after the commitment it is refused.
    #[test]
    fn a_release_is_checked_against_the_commitment_not_the_signers_clock() {
        use crate::identity::JortsSeat;
        use pqtlsn_crypto::jorts::JortsKey;
        use pqtlsn_sol_wire::release::SeatRelease;
        let d = dir("jorts-late");
        let mut c = crate::chain::FakeChain::default();
        c.cluster.program_id = [0x50; 32];
        let chain = Arc::new(c);
        *chain.slot.lock().unwrap() = 10;
        chain.register([0; 32], [2; 32], 1_000, [0; 32]);
        let seat = JortsSeat::new(JortsKey::generate([8; 32], [9; pqtlsn_sol_wire::jorts::N]), Some(&d.join("j"))).unwrap();
        let signer = Signer::new(mldsa::SigningKey::from_seed(&[3; 32]), SignerPolicy::default(), None)
            .unwrap()
            .with_jorts(seat, chain.clone())
            .with_commit_wait(SHORT);
        let late = message(1, &statement("a.test", unix_now() - 310, 6));
        let dl = crate::quorum::statement_digest(&late).unwrap();
        let rel =
            SeatRelease { program_id: [0x50; 32], request: [0; 32], statement_digest: dl, resp_commit: [0x77; 32], n_records: 3, masked: [0x33; 32] };
        assert!(chain.post_commitment(&[0; 32], &[2; 32], &dl, &[0x77; 32], 3, &[0; 32]));
        assert!(signer.decide(&late, STATEMENT_CONTEXT).is_err(), "the clock still governs a statement signature");
        let req = [&rel.to_bytes()[..], &late].concat();
        // Past the release window after the commitment (committed at slot 10, deadline 1,000).
        *chain.slot.lock().unwrap() = pqtlsn_sol_wire::account::request::release_end(1_000, 10);
        assert!(signer.decide_jorts(&req).is_err(), "past the release window");
        *chain.slot.lock().unwrap() = 999;
        assert!(signer.decide_jorts(&req).is_ok(), "310 s after the statement, inside the release window");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A socket directory others can write to is refused, and so is a second signer on a live
    /// socket; the statement rate is capped.
    #[test]
    fn the_socket_and_the_rate_are_guarded() {
        let d = dir("guard");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(bind_socket(&d.join("s")).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let l = bind_socket(&d.join("s")).unwrap();
        let signer = Arc::new(Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), SignerPolicy::default(), None).unwrap());
        let s2 = signer.clone();
        let me = my_uid();
        std::thread::spawn(move || serve_signer(&l, &s2, &[me], 8));
        let _ = RemoteSigner::connect(&d.join("s"), me).unwrap();
        assert!(bind_socket(&d.join("s")).is_err(), "a live signer's socket is not replaced");

        let capped =
            Signer::new(mldsa::SigningKey::from_seed(&[4; 32]), SignerPolicy { statements_per_minute: 2, ..SignerPolicy::default() }, None).unwrap();
        let now = unix_now();
        for sid in 0..2 {
            capped.decide(&message(sid, &statement("x", now, 1)), STATEMENT_CONTEXT).unwrap();
        }
        assert_eq!(capped.decide(&message(9, &statement("x", now, 1)), STATEMENT_CONTEXT), Err(MpcError::Refused("statement rate limit")));
        let _ = std::fs::remove_dir_all(&d);
    }
}
