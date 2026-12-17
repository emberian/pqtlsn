//! `pqtlsn/statement`, version 2: what the notary seats sign about a session. Fixed width,
//! integers little-endian. ML-DSA-87 signs it under the context [`MLDSA_CONTEXT`].
//!
//! | offset | bytes | field |
//! |---|---|---|
//! | 0 | 16 | [`TAG`] `"pqtlsn/statement"` |
//! | 16 | 1 | [`VERSION`], 2 |
//! | 17 | 1 | [`Kind`]: 1 shared handshake, relayed release; 2 shared handshake, deferred release; 3 partitioned resumption; 4 shared handshake, sealed release |
//! | 18 | 32 | `sid`: the session id |
//! | 50 | 32 | `context`: 32 bytes the session signs and never interprets (`Config::context`) |
//! | 82 | 8 | `time_unix`, the proposed time each signing seat checked against its clock |
//! | 90 | 2 | TLS `NamedGroup` |
//! | 92 | 2 | TLS `CipherSuite` |
//! | 94 | 32 | `server_id` ([`crate::digest::server_id`]) |
//! | 126 | 32 | `template`: the request as every seat checked it ([`crate::digest::template_digest`]) |
//! | 158 | 32 | `req_commit`: [`crate::records::commitment`] of the request records |
//! | 190 | 32 | `sats_commit` ([`crate::digest::sats_commitment`]) |
//! | 222 | 32 | `cats_commit` ([`crate::digest::cats_commitment`]) |
//! | 254 | 32 | `seat_keys` ([`crate::digest::seat_keys`]) |
//! | 286 | 32 | `share_root` ([`crate::digest::share_root`]) |
//! | 318 | | the kind's part |
//!
//! | kind | part | length |
//! |---|---|---|
//! | 1 [`Kind::SharedRelayed`] | engine, binding, split, seats, threshold (1 each), `transcript_id` (32), `resp_commit` (32) | 387 |
//! | 2 [`Kind::SharedDeferred`] | the same five bytes, `transcript_id`, `pad_commit` (32) | 387 |
//! | 3 [`Kind::Resumed`] | `position` ([`NotaryPosition`], 1), `resp_commit` (32) | 351 |
//! | 4 [`Kind::SharedSealed`] | the same five bytes, `transcript_id`, `masked_commit` (32) | 387 |
//!
//! No field is zero by convention: a relayed statement has no pad commitment, a deferred one no
//! response commitment, a sealed one no pad commitment, a resumed one no transcript, no engine
//! byte (the kind is the engine), no seats (one), no split (joint) and no binding (the prover's
//! connection, by its position).
//!
//! The engine byte is 1 for the authenticated engine and 2 for garble-then-prove
//! (`pqtlsn_mpc::session::Engine::id`); the binding byte 0 when the prover held the server
//! connection and `k` when seat `k` held it; the split byte the request split
//! (`pqtlsn_mpc::keyupdate::RequestSplit::id`, [`crate::table::Split`]).
//!
//! Under deferred release the seats hold `SATS_0 ⊕ pad` and `pad_commit` is
//! `Keccak-256("pqtlsn/pad" ‖ pad ‖ salt)` ([`crate::digest::pad_commitment`]), computed in the
//! MPC: the application that fixes the response opens the pad against it, so a seat never holds
//! `SATS_0` before the response is fixed.
//!
//! Under sealed release the seat holds `SATS_0 ⊕ pad` as under deferred release, and the prover
//! never posts the pad (it seals it to a recipient): `masked_commit` is
//! `Keccak-256("pqtlsn/masked" ‖ SATS_0 ⊕ pad)` ([`crate::digest::masked_commitment`]), computed in
//! the MPC, so the application can take the seat's release without the pad.
//!
//! `sats_commit` and `cats_commit` commit to the two first application traffic secrets,
//! `server_application_traffic_secret_0` and `client_application_traffic_secret_0`, each computed
//! inside the computation that derived the secret, so no party chooses either. Neither TLS 1.3 AEAD
//! commits to its key; these do, for every record of their direction: a client `KeyUpdate`'s next
//! secret `CATS_1 = HKDF-Expand-Label(CATS_0, "traffic upd", "", Hl)` is a public function of
//! `CATS_0`, so one commitment binds the request records on both sides of a key-update split. The
//! prover receives `CATS_0`, like `SATS_0`, only after the response is committed
//! (`pqtlsn_mpc::quorum`), so it can open its request records to a relying party and cannot seal
//! records of its own while the server is answering.

use crate::Keccak;

/// The statement's first 16 bytes.
pub const TAG: [u8; 16] = *b"pqtlsn/statement";
/// The version byte.
pub const VERSION: u8 = 2;
/// The ML-DSA-87 context string the seats sign the statement under.
pub const MLDSA_CONTEXT: &[u8] = b"pqtlsn/statement/v2";

/// How far `time_unix` may be from a seat's clock, in seconds, for the seat to sign the statement.
pub const STATEMENT_TIME_SKEW: u64 = 120;
/// Bytes before the kind's part.
pub const HEAD_LEN: usize = 318;
/// Length of a kind 1, 2 or 4 statement.
pub const SHARED_LEN: usize = HEAD_LEN + 5 + 32 + 32;
/// Length of a kind 3 statement.
pub const RESUMED_LEN: usize = HEAD_LEN + 1 + 32;
/// The longest statement.
pub const MAX_LEN: usize = SHARED_LEN;
/// The most seats a statement names: every seat computes with the prover, and at most five
/// parties compute (`pqtlsn_mpc::session::MAX_SEATS`).
pub const MAX_SEATS: u8 = 4;
/// The engine byte of the authenticated engine: nobody on the prover's side can read the
/// response before it is committed.
pub const ENGINE_AUTHENTICATED: u8 = 1;
/// The engine byte of the two-party garble-then-prove engine. A prover can read the response key
/// before committing, but a seat signs only after the commitment is final and the proof of
/// everything it decoded verifies, so records fabricated after a peek get no signature. What it
/// does not stop is a prover that peeks and walks away (a reroll).
pub const ENGINE_ASYMMETRIC: u8 = 2;

/// The kind byte (offset 17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A shared handshake whose seats released after a certificate naming the response they saw.
    SharedRelayed = 1,
    /// A shared handshake whose seats release after an application fixed the response.
    SharedDeferred = 2,
    /// A partitioned resumption: the notary's own handshake, the prover's resumed one.
    Resumed = 3,
    /// A shared handshake whose seat releases after an application fixed the response, checked
    /// against a commitment to its masked secret: the prover's pad is never posted.
    SharedSealed = 4,
}

impl Kind {
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::SharedRelayed),
            2 => Some(Self::SharedDeferred),
            3 => Some(Self::Resumed),
            4 => Some(Self::SharedSealed),
            _ => None,
        }
    }

    /// The statement's length for this kind.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::SharedRelayed | Self::SharedDeferred | Self::SharedSealed => SHARED_LEN,
            Self::Resumed => RESUMED_LEN,
        }
    }
}

/// What the notary attests about where it stood, which is what the privacy of a resumed session
/// rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NotaryPosition {
    /// The notary carried no byte of the notarized connection, and its own ticket connection left
    /// through the prover. Then, and only if it also saw no copy of that connection's bytes by
    /// other means, the session's ClientHello (the client random) is hidden from it; a notary that
    /// recorded the wire reads the session.
    OffPath = 1,
}

impl NotaryPosition {
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::OffPath),
            _ => None,
        }
    }
}

/// The fields every kind has, in the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Core {
    pub sid: [u8; 32],
    pub context: [u8; 32],
    pub time_unix: u64,
    pub group: u16,
    pub suite: u16,
    pub server_id: [u8; 32],
    pub template: [u8; 32],
    pub req_commit: [u8; 32],
    pub sats_commit: [u8; 32],
    pub cats_commit: [u8; 32],
    pub seat_keys: [u8; 32],
    pub share_root: [u8; 32],
}

/// When the seats of a shared handshake release, with the commitment that kind names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// The response records' commitment the seats saw relayed to them.
    Relayed { resp_commit: [u8; 32] },
    /// The commitment to the prover's pad on the released secret.
    Deferred { pad_commit: [u8; 32] },
    /// The commitment to the seat's masked secret (`SATS_0 ⊕ pad`): the pad is never posted.
    Sealed { masked_commit: [u8; 32] },
}

/// A shared-handshake statement (kinds 1 and 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shared {
    pub core: Core,
    /// [`ENGINE_AUTHENTICATED`] or [`ENGINE_ASYMMETRIC`].
    pub engine: u8,
    /// 0: the prover held the server connection; `k`: seat `k` held it.
    pub binding: u8,
    pub split: u8,
    pub seats: u8,
    pub threshold: u8,
    pub transcript_id: [u8; 32],
    pub release: Release,
}

/// A partitioned-resumption statement (kind 3): one seat, a joint request, the prover's
/// connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resumed {
    pub core: Core,
    pub position: NotaryPosition,
    pub resp_commit: [u8; 32],
}

/// A statement of any kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Statement {
    Shared(Shared),
    Resumed(Resumed),
}

/// Why an encoding is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementError {
    /// Not the length of the kind it names (or too short to name one).
    Length,
    Tag,
    Version,
    Kind,
    Engine,
    Position,
    /// A split byte no session has.
    Split,
    /// `0 < t <= N <= MAX_SEATS` and `2t > N` fail, a binding names a seat that is not there, or a
    /// deferred or sealed statement has more than one seat.
    Quorum,
}

/// The encoded bytes of a statement: [`Encoded::as_bytes`] is the kind's length.
#[derive(Clone, Copy)]
pub struct Encoded {
    buf: [u8; MAX_LEN],
    len: usize,
}

impl Encoded {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl core::ops::Deref for Encoded {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut o = [0u8; N];
    o.copy_from_slice(&b[at..at + N]);
    o
}

/// The split bytes a session can have (`pqtlsn_mpc::keyupdate::RequestSplit::id`).
const fn known_split(b: u8) -> bool {
    matches!(b, 0 | 1 | 2 | 5 | 6)
}

/// The kind a message's statement names, from its first 18 bytes, if the tag and version are
/// this crate's: how a reader finds the length of the statement at the head of a signed message.
#[must_use]
pub fn kind_of(b: &[u8]) -> Option<Kind> {
    if b.len() < 18 || b[..16] != TAG || b[16] != VERSION {
        return None;
    }
    Kind::from_byte(b[17])
}

/// The statement at the head of `message` (a statement followed by anything), as bytes, if its
/// head names a kind: what the seats sign of a signed message.
#[must_use]
pub fn head_of(message: &[u8]) -> Option<&[u8]> {
    message.get(..kind_of(message)?.encoded_len())
}

impl Statement {
    #[must_use]
    pub const fn core(&self) -> &Core {
        match self {
            Self::Shared(s) => &s.core,
            Self::Resumed(r) => &r.core,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Shared(Shared { release: Release::Relayed { .. }, .. }) => Kind::SharedRelayed,
            Self::Shared(Shared { release: Release::Deferred { .. }, .. }) => Kind::SharedDeferred,
            Self::Shared(Shared { release: Release::Sealed { .. }, .. }) => Kind::SharedSealed,
            Self::Resumed(_) => Kind::Resumed,
        }
    }

    /// The response commitment the statement names: kinds 1 and 3.
    #[must_use]
    pub const fn resp_commit(&self) -> Option<[u8; 32]> {
        match self {
            Self::Shared(Shared { release: Release::Relayed { resp_commit }, .. }) | Self::Resumed(Resumed { resp_commit, .. }) => Some(*resp_commit),
            Self::Shared(_) => None,
        }
    }

    /// The pad commitment the statement names: kind 2.
    #[must_use]
    pub const fn pad_commit(&self) -> Option<[u8; 32]> {
        match self {
            Self::Shared(Shared { release: Release::Deferred { pad_commit }, .. }) => Some(*pad_commit),
            _ => None,
        }
    }

    /// The masked-secret commitment the statement names: kind 4.
    #[must_use]
    pub const fn masked_commit(&self) -> Option<[u8; 32]> {
        match self {
            Self::Shared(Shared { release: Release::Sealed { masked_commit }, .. }) => Some(*masked_commit),
            _ => None,
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> Encoded {
        let mut b = [0u8; MAX_LEN];
        let kind = self.kind();
        let c = self.core();
        b[0..16].copy_from_slice(&TAG);
        b[16] = VERSION;
        b[17] = kind as u8;
        b[18..50].copy_from_slice(&c.sid);
        b[50..82].copy_from_slice(&c.context);
        b[82..90].copy_from_slice(&c.time_unix.to_le_bytes());
        b[90..92].copy_from_slice(&c.group.to_le_bytes());
        b[92..94].copy_from_slice(&c.suite.to_le_bytes());
        b[94..126].copy_from_slice(&c.server_id);
        b[126..158].copy_from_slice(&c.template);
        b[158..190].copy_from_slice(&c.req_commit);
        b[190..222].copy_from_slice(&c.sats_commit);
        b[222..254].copy_from_slice(&c.cats_commit);
        b[254..286].copy_from_slice(&c.seat_keys);
        b[286..318].copy_from_slice(&c.share_root);
        const P: usize = HEAD_LEN;
        match self {
            Self::Shared(s) => {
                b[P] = s.engine;
                b[P + 1] = s.binding;
                b[P + 2] = s.split;
                b[P + 3] = s.seats;
                b[P + 4] = s.threshold;
                b[P + 5..P + 37].copy_from_slice(&s.transcript_id);
                let (Release::Relayed { resp_commit: x } | Release::Deferred { pad_commit: x } | Release::Sealed { masked_commit: x }) = s.release;
                b[P + 37..P + 69].copy_from_slice(&x);
            }
            Self::Resumed(r) => {
                b[P] = r.position as u8;
                b[P + 1..P + 33].copy_from_slice(&r.resp_commit);
            }
        }
        Encoded { buf: b, len: kind.encoded_len() }
    }

    /// The inverse of [`Statement::to_bytes`]: exactly the kind's length, the tag and version, a
    /// known kind, engine, split and position, and a quorum shape that could have run
    /// (`0 < t <= N <= MAX_SEATS`, `2t > N`, a binding naming one of the `N` seats, one seat under
    /// deferred and sealed release).
    pub fn from_bytes(b: &[u8]) -> Result<Self, StatementError> {
        if b.len() < 18 {
            return Err(StatementError::Length);
        }
        if b[..16] != TAG {
            return Err(StatementError::Tag);
        }
        if b[16] != VERSION {
            return Err(StatementError::Version);
        }
        let kind = Kind::from_byte(b[17]).ok_or(StatementError::Kind)?;
        if b.len() != kind.encoded_len() {
            return Err(StatementError::Length);
        }
        let core = Core {
            sid: arr(b, 18),
            context: arr(b, 50),
            time_unix: u64::from_le_bytes(arr(b, 82)),
            group: u16::from_le_bytes(arr(b, 90)),
            suite: u16::from_le_bytes(arr(b, 92)),
            server_id: arr(b, 94),
            template: arr(b, 126),
            req_commit: arr(b, 158),
            sats_commit: arr(b, 190),
            cats_commit: arr(b, 222),
            seat_keys: arr(b, 254),
            share_root: arr(b, 286),
        };
        const P: usize = HEAD_LEN;
        if kind == Kind::Resumed {
            let position = NotaryPosition::from_byte(b[P]).ok_or(StatementError::Position)?;
            return Ok(Self::Resumed(Resumed { core, position, resp_commit: arr(b, P + 1) }));
        }
        let (engine, binding, split, seats, threshold) = (b[P], b[P + 1], b[P + 2], b[P + 3], b[P + 4]);
        if !matches!(engine, ENGINE_AUTHENTICATED | ENGINE_ASYMMETRIC) {
            return Err(StatementError::Engine);
        }
        if !known_split(split) {
            return Err(StatementError::Split);
        }
        let (n, t) = (u32::from(seats), u32::from(threshold));
        if t == 0 || t > n || 2 * t <= n || seats > MAX_SEATS || binding > seats {
            return Err(StatementError::Quorum);
        }
        let x = arr(b, P + 37);
        let release = if kind == Kind::SharedRelayed {
            Release::Relayed { resp_commit: x }
        } else {
            if seats != 1 {
                return Err(StatementError::Quorum);
            }
            if kind == Kind::SharedSealed {
                Release::Sealed { masked_commit: x }
            } else {
                Release::Deferred { pad_commit: x }
            }
        };
        Ok(Self::Shared(Shared { core, engine, binding, split, seats, threshold, transcript_id: arr(b, P + 5), release }))
    }

    /// `Keccak-256` of the encoded statement: what an application that stores or signs over a
    /// statement names it by.
    #[must_use]
    pub fn digest<H: Keccak>(&self, h: &H) -> [u8; 32] {
        h.hash(&self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_hash::H;

    fn core() -> Core {
        Core {
            sid: [3; 32],
            context: [4; 32],
            time_unix: 1_765_000_000,
            group: 0x11ec,
            suite: 0x1303,
            server_id: [5; 32],
            template: [8; 32],
            req_commit: [9; 32],
            sats_commit: [7; 32],
            cats_commit: [16; 32],
            seat_keys: [14; 32],
            share_root: [10; 32],
        }
    }

    pub(crate) fn deferred() -> Shared {
        Shared {
            core: core(),
            engine: ENGINE_AUTHENTICATED,
            binding: 0,
            split: 0,
            seats: 1,
            threshold: 1,
            transcript_id: [6; 32],
            release: Release::Deferred { pad_commit: [13; 32] },
        }
    }

    fn samples() -> [Statement; 4] {
        let relayed = Shared { seats: 3, threshold: 2, binding: 2, split: 1, release: Release::Relayed { resp_commit: [11; 32] }, ..deferred() };
        [
            Statement::Shared(relayed),
            Statement::Shared(deferred()),
            Statement::Resumed(Resumed { core: core(), position: NotaryPosition::OffPath, resp_commit: [12; 32] }),
            Statement::Shared(Shared { release: Release::Sealed { masked_commit: [15; 32] }, ..deferred() }),
        ]
    }

    #[test]
    fn lengths_and_offsets() {
        assert_eq!((SHARED_LEN, RESUMED_LEN), (387, 351));
        let [a, b, c, d] = samples();
        assert_eq!((a.to_bytes().len(), b.to_bytes().len(), c.to_bytes().len(), d.to_bytes().len()), (387, 387, 351, 387));
        let sealed = d.to_bytes();
        assert_eq!(&sealed[..18], b"pqtlsn/statement\x02\x04");
        assert_eq!(&sealed[355..387], &[15; 32]);
        let e = b.to_bytes();
        assert_eq!(&e[..18], b"pqtlsn/statement\x02\x02");
        assert_eq!(&e[50..82], &[4; 32]);
        assert_eq!(&e[190..222], &[7; 32]);
        assert_eq!(&e[222..254], &[16; 32]);
        assert_eq!(&e[355..387], &[13; 32]);
        assert_eq!(&c.to_bytes()[319..351], &[12; 32]);
        assert_eq!(kind_of(&e), Some(Kind::SharedDeferred));
        let mut message = e.to_vec();
        message.extend_from_slice(b"tail");
        assert_eq!(head_of(&message), Some(&e[..]));
    }

    #[test]
    fn round_trip_and_every_byte_moves_the_digest() {
        for s in samples() {
            let b = s.to_bytes();
            assert_eq!(Statement::from_bytes(&b), Ok(s));
            let d = s.digest(&H);
            for i in 0..b.len() {
                let mut c = [0u8; MAX_LEN];
                c[..b.len()].copy_from_slice(&b);
                c[i] ^= 0x01;
                if let Ok(t) = Statement::from_bytes(&c[..b.len()]) {
                    assert_ne!(t.digest(&H), d, "byte {i}");
                    assert_ne!(t, s, "byte {i}");
                }
            }
            assert_eq!(Statement::from_bytes(&b[1..]), Err(StatementError::Tag));
            assert_eq!(Statement::from_bytes(&b[..b.len() - 1]), Err(StatementError::Length));
        }
    }

    #[test]
    fn refusals() {
        let shared = |f: &dyn Fn(&mut Shared)| {
            let mut t = deferred();
            f(&mut t);
            Statement::from_bytes(&Statement::Shared(t).to_bytes())
        };
        let relayed = |f: &dyn Fn(&mut Shared)| {
            shared(&|t| {
                t.release = Release::Relayed { resp_commit: [1; 32] };
                f(t);
            })
        };
        assert!(shared(&|_| {}).is_ok());
        assert_eq!(shared(&|t| t.engine = 5), Err(StatementError::Engine), "resumption is a kind, not an engine");
        assert_eq!(shared(&|t| t.engine = 0), Err(StatementError::Engine));
        for split in [3, 4, 7] {
            assert_eq!(shared(&|t| t.split = split), Err(StatementError::Split));
        }
        assert_eq!(shared(&|t| t.binding = 2), Err(StatementError::Quorum), "seat 2 of 1");
        assert_eq!(
            shared(&|t| {
                t.seats = 3;
                t.threshold = 2;
            }),
            Err(StatementError::Quorum),
            "deferred is one seat"
        );
        assert_eq!(
            shared(&|t| {
                t.release = Release::Sealed { masked_commit: [1; 32] };
                t.seats = 3;
                t.threshold = 2;
            }),
            Err(StatementError::Quorum),
            "sealed is one seat"
        );
        assert!(relayed(&|t| {
            t.seats = 3;
            t.threshold = 2;
        })
        .is_ok());
        assert!(relayed(&|t| {
            t.seats = 4;
            t.threshold = 3;
        })
        .is_ok());
        for (n, th) in [(3, 1), (3, 4), (5, 3), (0, 0), (1, 0)] {
            assert_eq!(
                relayed(&|t| {
                    t.seats = n;
                    t.threshold = th;
                }),
                Err(StatementError::Quorum),
                "{n} {th}"
            );
        }
        let [_, d, r, _] = samples();
        let mut b = d.to_bytes().to_vec();
        b[16] = 1;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Version), "version 1 had no client secret commitment");
        b[16] = 2;
        b[17] = 5;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Kind));
        b[17] = 3;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Length), "a shared part read as resumed");
        let mut b = r.to_bytes().to_vec();
        b[HEAD_LEN] = 0;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Position));
        b[HEAD_LEN] = 1;
        b[17] = 1;
        assert_eq!(Statement::from_bytes(&b), Err(StatementError::Length), "a resumed part read as shared");
    }

    #[test]
    fn accessors() {
        let [a, b, c, d] = samples();
        assert_eq!((a.kind(), a.resp_commit(), a.pad_commit(), a.masked_commit()), (Kind::SharedRelayed, Some([11; 32]), None, None));
        assert_eq!((b.kind(), b.resp_commit(), b.pad_commit(), b.masked_commit()), (Kind::SharedDeferred, None, Some([13; 32]), None));
        assert_eq!((c.kind(), c.resp_commit(), c.pad_commit(), c.masked_commit()), (Kind::Resumed, Some([12; 32]), None, None));
        assert_eq!((d.kind(), d.resp_commit(), d.pad_commit(), d.masked_commit()), (Kind::SharedSealed, None, None, Some([15; 32])));
        assert_eq!(c.core().context, [4; 32]);
    }
}
