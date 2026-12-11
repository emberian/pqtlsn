//! Errors of the MPC engine.

/// Which verification caught a deviating peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Check {
    /// The consistency check of an OT extension.
    OtConsistency,
    /// A hash commitment did not open to the committed value.
    Commitment,
    /// An information-theoretic MAC on an opened or garbled value.
    Mac,
    /// The correctness check of authenticated AND triples.
    Triple,
    /// A garbled-circuit wire label presented as proof of a masked value.
    Label,
    /// The two-party batch check that every AND gate's masked output is consistent with the
    /// masks (KRRW18 Fig. 3, steps 6-8): a wrong garbled row, input label or masked value.
    Garbling,
    /// Parties disagree about a broadcast message.
    Broadcast,
    /// Parties disagree about the public inputs or the circuit.
    PublicInput,
    /// An ML-DSA-87 signature.
    Signature,
    /// The authenticated channel handshake or a sealed frame.
    Channel,
    /// A released Shamir share does not match its commitment.
    ShareCommitment,
    /// The hellos the prover relayed are not a TLS 1.3 exchange of the joint key share.
    Transcript,
    /// The prover's zero-knowledge proof of the asymmetric engine's garbled stages.
    Proof,
}

/// Why a protocol step failed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MpcError {
    /// A check failed: some peer deviated from the protocol. The session is dead.
    Cheat { check: Check, peer: Option<usize> },
    /// Another party aborted (or its transport closed).
    PeerAborted,
    /// A message with an impossible length or encoding.
    Malformed(&'static str),
    /// The API was driven out of order.
    Protocol(&'static str),
    /// The ephemeral key share was already used for its one decapsulation.
    KeyShareConsumed,
    /// A notary seat refused: wrong statement, second commitment, or no quorum.
    Refused(&'static str),
    /// Too few or too many wrong shares to reconstruct.
    Reconstruction(&'static str),
    /// The TLS connection or its bytes failed.
    Tls(String),
    /// An operating-system I/O failure: what was being done, the error's kind and its words.
    Io { what: &'static str, kind: std::io::ErrorKind, error: String },
    /// The notary's signer process refused, in its own words.
    Signer(String),
}

impl MpcError {
    /// The [`MpcError::Io`] of `e` while doing `what`.
    pub fn io(what: &'static str) -> impl Fn(std::io::Error) -> Self {
        move |e| Self::Io { what, kind: e.kind(), error: e.to_string() }
    }
}

impl core::fmt::Display for MpcError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Cheat { check, peer: Some(p) } => write!(f, "{check:?} check failed against party {p}"),
            Self::Cheat { check, peer: None } => write!(f, "{check:?} check failed"),
            Self::PeerAborted => f.write_str("a peer aborted"),
            Self::Malformed(m) => write!(f, "malformed message: {m}"),
            Self::Protocol(m) => write!(f, "protocol misuse: {m}"),
            Self::KeyShareConsumed => f.write_str("the ephemeral key share was already consumed"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Reconstruction(m) => write!(f, "reconstruction failed: {m}"),
            Self::Tls(m) => write!(f, "TLS: {m}"),
            Self::Io { what, error, .. } => write!(f, "{what}: {error}"),
            Self::Signer(m) => write!(f, "the signer refused: {m}"),
        }
    }
}

impl std::error::Error for MpcError {}

pub type Result<T> = core::result::Result<T, MpcError>;

pub(crate) fn cheat<T>(check: Check, peer: usize) -> Result<T> {
    Err(MpcError::Cheat { check, peer: Some(peer) })
}
