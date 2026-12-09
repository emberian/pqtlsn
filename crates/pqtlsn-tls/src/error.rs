use core::fmt;

/// Errors produced by the TLS wire, handshake, certificate and HTTP layers.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Wire(String),
    Handshake(String),
    Crypto(String),
    Certificate(String),
    Policy(String),
    Http(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Wire(e) => write!(f, "TLS wire error: {e}"),
            Self::Handshake(e) => write!(f, "TLS handshake error: {e}"),
            Self::Crypto(e) => write!(f, "cryptographic error: {e}"),
            Self::Certificate(e) => write!(f, "certificate error: {e}"),
            Self::Policy(e) => write!(f, "certificate policy error: {e}"),
            Self::Http(e) => write!(f, "HTTP error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

pub(crate) fn wire<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Wire(why.into()))
}

pub(crate) fn handshake<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Handshake(why.into()))
}

pub(crate) fn certificate<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Certificate(why.into()))
}

pub(crate) fn http<T>(why: impl Into<String>) -> Result<T> {
    Err(Error::Http(why.into()))
}

