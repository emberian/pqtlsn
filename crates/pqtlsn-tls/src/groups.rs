//! TLS 1.3 post-quantum named groups and client key-share generation.

use p384::elliptic_curve::sec1::ToEncodedPoint;
use pqtlsn_crypto::mlkem::{DecapsKey, ML_KEM_1024, ML_KEM_768};
use pqtlsn_crypto::rng::Prg;
use pqtlsn_crypto::x25519::{x25519, x25519_base};
use zeroize::Zeroize;

use crate::error::{crypto, handshake, Error, Result};

pub const MLKEM768: u16 = 0x0201;
pub const MLKEM1024: u16 = 0x0202;
pub const X25519MLKEM768: u16 = 0x11ec;
pub const SECP384R1MLKEM1024: u16 = 0x11ed;

pub const MLKEM768_EK_BYTES: usize = 1184;
pub const MLKEM768_CT_BYTES: usize = 1088;
pub const MLKEM1024_EK_BYTES: usize = 1568;
pub const MLKEM1024_CT_BYTES: usize = 1568;
pub const X25519_POINT_BYTES: usize = 32;
pub const P384_UNCOMPRESSED_POINT_BYTES: usize = 97;

/// TLS 1.3 named groups supported by this crate. Bare classical groups are intentionally absent:
/// offering or accepting one is a downgrade, even when the server would negotiate it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NamedGroup {
    MlKem768,
    MlKem1024,
    X25519MlKem768,
    SecP384r1MlKem1024,
}

impl NamedGroup {
    pub fn code(self) -> u16 {
        match self {
            Self::MlKem768 => MLKEM768,
            Self::MlKem1024 => MLKEM1024,
            Self::X25519MlKem768 => X25519MLKEM768,
            Self::SecP384r1MlKem1024 => SECP384R1MLKEM1024,
        }
    }

    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            MLKEM768 => Some(Self::MlKem768),
            MLKEM1024 => Some(Self::MlKem1024),
            X25519MLKEM768 => Some(Self::X25519MlKem768),
            SECP384R1MLKEM1024 => Some(Self::SecP384r1MlKem1024),
            _ => None,
        }
    }

    pub fn iana_name(self) -> &'static str {
        match self {
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        }
    }

    pub fn client_key_share_len(self) -> usize {
        match self {
            Self::MlKem768 => MLKEM768_EK_BYTES,
            Self::MlKem1024 => MLKEM1024_EK_BYTES,
            Self::X25519MlKem768 => MLKEM768_EK_BYTES + X25519_POINT_BYTES,
            Self::SecP384r1MlKem1024 => MLKEM1024_EK_BYTES + P384_UNCOMPRESSED_POINT_BYTES,
        }
    }

    pub fn server_key_share_len(self) -> usize {
        match self {
            Self::MlKem768 => MLKEM768_CT_BYTES,
            Self::MlKem1024 => MLKEM1024_CT_BYTES,
            Self::X25519MlKem768 => MLKEM768_CT_BYTES + X25519_POINT_BYTES,
            Self::SecP384r1MlKem1024 => MLKEM1024_CT_BYTES + P384_UNCOMPRESSED_POINT_BYTES,
        }
    }

    /// The `pqtlsn-crypto` name of this group, if the MPC client implements it.
    #[must_use]
    pub fn to_mpc(self) -> Option<pqtlsn_crypto::tls13::NamedGroup> {
        pqtlsn_crypto::tls13::NamedGroup::from_id(self.code())
    }

    /// The group of a `pqtlsn-crypto` name.
    #[must_use]
    pub fn from_mpc(g: pqtlsn_crypto::tls13::NamedGroup) -> Self {
        Self::from_u16(g.id()).expect("every MPC group is a TLS group")
    }

    /// Whether the group has no elliptic-curve leg.
    pub fn is_pure_post_quantum(self) -> bool {
        matches!(self, Self::MlKem768 | Self::MlKem1024)
    }
}

/// Object-safe key-exchange seam used by the TLS state machine. `pqtlsn-mpc` implements this for
/// distributed client key shares; the software implementation below is used for probing and for a
/// local baseline client.
pub trait TlsClientKeyExchange {
    fn named_group(&self) -> NamedGroup;
    /// Bytes placed in the client's `key_share` entry for `named_group`.
    fn client_key_exchange(&self) -> &[u8];
    /// Complete the exchange from the server's `key_share` bytes, yielding the exact TLS 1.3
    /// shared-secret input (`K_mlkem` for pure ML-KEM; `K_mlkem || ss_x25519` for RFC 10024).
    fn complete(self: Box<Self>, server_key_exchange: &[u8]) -> Result<Vec<u8>>;
}

struct X25519Secret([u8; 32]);

impl Drop for X25519Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

enum SoftwareKexState {
    MlKem768(DecapsKey),
    MlKem1024(DecapsKey),
    X25519MlKem768 {
        kem: DecapsKey,
        x25519: X25519Secret,
    },
    SecP384r1MlKem1024 {
        kem: DecapsKey,
        p384: p384::ecdh::EphemeralSecret,
    },
}

/// Local single-party key exchange. It is deliberately separated from the state machine so a real
/// MPC key exchange can replace it without changing wire, certificate, or record handling.
pub struct SoftwareKeyExchange {
    group: NamedGroup,
    public: Vec<u8>,
    state: SoftwareKexState,
}

impl SoftwareKeyExchange {
    pub fn generate(group: NamedGroup) -> Result<Self> {
        match group {
            NamedGroup::MlKem768 => {
                let dk = DecapsKey::generate(&ML_KEM_768, &mut Prg::from_os());
                let public = dk.encapsulation_key().to_vec();
                if public.len() != MLKEM768_EK_BYTES {
                    return crypto("ML-KEM-768 encapsulation key has unexpected length");
                }
                Ok(Self {
                    group,
                    public,
                    state: SoftwareKexState::MlKem768(dk),
                })
            }
            NamedGroup::MlKem1024 => {
                let dk = DecapsKey::generate(&ML_KEM_1024, &mut Prg::from_os());
                let public = dk.encapsulation_key().to_vec();
                if public.len() != MLKEM1024_EK_BYTES {
                    return crypto("ML-KEM-1024 encapsulation key has unexpected length");
                }
                Ok(Self {
                    group,
                    public,
                    state: SoftwareKexState::MlKem1024(dk),
                })
            }
            NamedGroup::X25519MlKem768 => {
                let dk = DecapsKey::generate(&ML_KEM_768, &mut Prg::from_os());
                let scalar = X25519Secret(Prg::from_os().seed());
                let xpub = x25519_base(&scalar.0);
                let mut public = dk.encapsulation_key().to_vec();
                public.extend_from_slice(&xpub);
                if public.len() != NamedGroup::X25519MlKem768.client_key_share_len() {
                    return crypto("hybrid X25519MLKEM768 client share has unexpected length");
                }
                Ok(Self {
                    group,
                    public,
                    state: SoftwareKexState::X25519MlKem768 {
                        kem: dk,
                        x25519: scalar,
                    },
                })
            }
            NamedGroup::SecP384r1MlKem1024 => {
                let dk = DecapsKey::generate(&ML_KEM_1024, &mut Prg::from_os());
                let p384 = p384::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
                let p384_public = p384.public_key().to_encoded_point(false);
                let p384_bytes = p384_public.as_bytes();
                if p384_bytes.len() != P384_UNCOMPRESSED_POINT_BYTES {
                    return crypto("P-384 public key is not an uncompressed 97-byte SEC1 point");
                }
                let mut public = dk.encapsulation_key().to_vec();
                public.extend_from_slice(p384_bytes);
                Ok(Self {
                    group,
                    public,
                    state: SoftwareKexState::SecP384r1MlKem1024 { kem: dk, p384 },
                })
            }
        }
    }
}

impl TlsClientKeyExchange for SoftwareKeyExchange {
    fn named_group(&self) -> NamedGroup {
        self.group
    }

    fn client_key_exchange(&self) -> &[u8] {
        &self.public
    }

    fn complete(self: Box<Self>, server_key_exchange: &[u8]) -> Result<Vec<u8>> {
        if server_key_exchange.len() != self.group.server_key_share_len() {
            return handshake(format!(
                "{} server key_share is {} bytes, expected {}",
                self.group.iana_name(),
                server_key_exchange.len(),
                self.group.server_key_share_len()
            ));
        }
        match self.state {
            SoftwareKexState::MlKem768(dk) => dk
                .decapsulate(server_key_exchange)
                .map(|ss| ss.to_vec())
                .map_err(|_| Error::Handshake("ML-KEM-768 ciphertext length mismatch".into())),
            SoftwareKexState::MlKem1024(dk) => dk
                .decapsulate(server_key_exchange)
                .map(|ss| ss.to_vec())
                .map_err(|_| Error::Handshake("ML-KEM-1024 ciphertext length mismatch".into())),
            SoftwareKexState::X25519MlKem768 {
                kem,
                x25519: mut scalar,
            } => {
                let (ct, peer_x) = server_key_exchange.split_at(MLKEM768_CT_BYTES);
                let mlkem_ss = kem.decapsulate(ct).map_err(|_| {
                    Error::Handshake("ML-KEM-768 hybrid ciphertext length mismatch".into())
                })?;
                let peer_x: [u8; 32] = peer_x.try_into().expect("length checked");
                let x_ss = x25519(&scalar.0, &peer_x);
                scalar.0.zeroize();
                if x_ss.iter().all(|b| *b == 0) {
                    return handshake(
                        "X25519 hybrid leg produced the all-zero contributory secret",
                    );
                }
                // RFC 10024: ss = ML-KEM shared secret || X25519 shared secret.
                let mut out = Vec::with_capacity(64);
                out.extend_from_slice(&mlkem_ss);
                out.extend_from_slice(&x_ss);
                Ok(out)
            }
            SoftwareKexState::SecP384r1MlKem1024 { kem, p384 } => {
                let (ct, peer_p) = server_key_exchange.split_at(MLKEM1024_CT_BYTES);
                let mlkem_ss = kem.decapsulate(ct).map_err(|_| {
                    Error::Handshake("ML-KEM-1024 hybrid ciphertext length mismatch".into())
                })?;
                let peer = p384::PublicKey::from_sec1_bytes(peer_p).map_err(|_| {
                    Error::Handshake(
                        "server's P-384 hybrid public key is not a valid SEC1 point".into(),
                    )
                })?;
                let p_ss = p384.diffie_hellman(&peer);
                let p_bytes = p_ss.raw_secret_bytes();
                if p_bytes.iter().all(|b| *b == 0) {
                    return handshake("P-384 hybrid leg produced the all-zero contributory secret");
                }
                let mut out = Vec::with_capacity(32 + p_bytes.len());
                out.extend_from_slice(&mlkem_ss);
                out.extend_from_slice(p_bytes);
                Ok(out)
            }
        }
    }
}
