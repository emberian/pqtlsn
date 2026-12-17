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
    /// A seat's application refused this session until a point of its own clock (`until`: a chain
    /// slot for sol-pqtlsn), from which the same request is served again
    /// ([`crate::release::Refusal`]): the verdict and its reason, as the seat sent them.
    RefusedUntil { verdict: crate::release::Verdict, until: u64 },
    /// Too few or too many wrong shares to reconstruct.
    Reconstruction(&'static str),
    /// The TLS connection or its bytes failed.
    Tls(String),
    /// An operating-system I/O failure: what was being done, the error's kind and its words.
    Io { what: &'static str, kind: std::io::ErrorKind, error: String },
    /// The notary's signer process refused, in its own words.
    Signer(String),
    /// A Solana RPC refused a transaction, or reported it failed: what was being sent, and the
    /// RPC's own words for why.
    Rpc { what: &'static str, refusal: Box<RpcRefusal> },
    /// The server closed the connection before the first request was written, `waited` after the
    /// client `Finished`: its wait for a first request is shorter than the session's request
    /// stage. Nothing was committed; another session may serve the request.
    ClosedBeforeRequest { waited: std::time::Duration },
}

/// A Solana RPC's refusal of a transaction, as the RPC gave it: a JSON-RPC error answering a send
/// (a failed preflight carries the simulated transaction's error and program logs in its `data`),
/// a simulation that reports an error, or a signature status that reports the landed transaction
/// failed. `pqtlsn_sol_seat::soltx::refusal` reads one from the RPC's JSON.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RpcRefusal {
    /// The endpoint that said it.
    pub host: String,
    /// The JSON-RPC method that was answered (`sendTransaction`, `simulateTransaction`,
    /// `getSignatureStatuses`).
    pub method: String,
    /// The JSON-RPC error code (-32002 for a failed preflight); `None` when the call itself
    /// succeeded and its result reports the transaction's error.
    pub code: Option<i64>,
    /// The JSON-RPC error message; empty when there was no JSON-RPC error.
    pub message: String,
    /// The transaction's error as the RPC's JSON gave it (`{"InstructionError":[0,{"Custom":3}]}`,
    /// `"BlockhashNotFound"`), when the transaction was simulated or executed.
    pub err: Option<String>,
    /// The instruction that failed (`InstructionError`'s index).
    pub instruction: Option<u8>,
    /// The failing program's own error number (`InstructionError`'s `Custom`).
    pub custom: Option<u32>,
    /// The program logs of the simulation or execution, in order.
    pub logs: Vec<String>,
}

impl RpcRefusal {
    /// The line that explains the refusal: the last line a program logged (`Program log: …`), or
    /// the last event (`Program data: …`, base64 parts) whose every part is printable text, as
    /// the program's attestation refusals are; the parts joined by `: `.
    #[must_use]
    pub fn said(&self) -> Option<String> {
        self.logs
            .iter()
            .rev()
            .find_map(|l| l.strip_prefix("Program log: ").map(str::to_string).or_else(|| l.strip_prefix("Program data: ").and_then(data_text)))
    }
}

/// The parts of a `Program data:` log line (base64, space-separated) as text joined by `: `, when
/// every part is printable UTF-8.
fn data_text(parts: &str) -> Option<String> {
    parts
        .split_whitespace()
        .map(|b| pqtlsn_crypto::base64_decode(b.as_bytes()).and_then(|d| String::from_utf8(d).ok()).filter(|t| t.chars().all(|c| !c.is_control())))
        .collect::<Option<Vec<_>>>()
        .map(|v| v.join(": "))
}

/// `host method: JSON-RPC <code> <message>; instruction <i> failed with the program's error <n>
/// (<err>); its log: <line>`, each part only when the RPC gave it.
impl core::fmt::Display for RpcRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {}:", self.host, self.method)?;
        let mut sep = " ";
        if let Some(code) = self.code {
            write!(f, " JSON-RPC {code} {}", self.message)?;
            sep = "; ";
        }
        match (self.instruction, self.custom, &self.err) {
            (Some(i), Some(n), Some(err)) => write!(f, "{sep}instruction {i} failed with the program's error {n} ({err})")?,
            (Some(i), None, Some(err)) => write!(f, "{sep}instruction {i} failed ({err})")?,
            (_, _, Some(err)) => write!(f, "{sep}transaction error {err}")?,
            (_, _, None) if self.code.is_none() => write!(f, "{sep}refused")?,
            _ => {}
        }
        if let Some(line) = self.said() {
            write!(f, "; its log: {line}")?;
        }
        Ok(())
    }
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
            Self::RefusedUntil { verdict, until } => write!(f, "refused until {until}: {}", verdict.why),
            Self::Reconstruction(m) => write!(f, "reconstruction failed: {m}"),
            Self::Tls(m) => write!(f, "TLS: {m}"),
            Self::Io { what, error, .. } => write!(f, "{what}: {error}"),
            Self::Signer(m) => write!(f, "the signer refused: {m}"),
            Self::Rpc { what, refusal } => write!(f, "{what}: {refusal}"),
            Self::ClosedBeforeRequest { waited } => write!(
                f,
                "the server closed the connection {:.1} s after the handshake, before the request was written: its wait for a first request is shorter than this session's request stage; nothing was committed",
                waited.as_secs_f64()
            ),
        }
    }
}

impl std::error::Error for MpcError {}

pub type Result<T> = core::result::Result<T, MpcError>;

pub(crate) fn cheat<T>(check: Check, peer: usize) -> Result<T> {
    Err(MpcError::Cheat { check, peer: Some(peer) })
}

impl From<pqtlsn_wire::receipt::ReceiptError> for MpcError {
    fn from(e: pqtlsn_wire::receipt::ReceiptError) -> Self {
        use pqtlsn_wire::receipt::ReceiptError;
        Self::Malformed(match e {
            ReceiptError::Magic => "receipt magic",
            ReceiptError::StatementKind => "receipt statement kind",
            ReceiptError::Truncated => "receipt truncated",
            ReceiptError::Trailing => "bytes after the receipt",
        })
    }
}
