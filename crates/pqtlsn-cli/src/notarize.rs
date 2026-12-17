//! The prover's session client: the request ([`Request`]: URL, headers, redaction, a POST body, its
//! template), the group and suite ([`choose_group`]), the notary seats and how they are reached
//! ([`Notary`]), one notarized session ([`notarize`]), the receipt it yields and its JSON rendering
//! ([`render`]). An application that orders the release itself hands its rule in [`Deferred`].

use crate::links::{connect_seat, DirectArgs, DirectEndpoints, PreparedSeat};
use clap::ValueEnum;
use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
use pqtlsn_mpc::clear::ClearEngine;
use pqtlsn_mpc::notarize::{notarize as mpc_notarize, Notarized, Request as MpcRequest, Timing};
use pqtlsn_mpc::receipt::{Disclose, Receipt, ReceiptExt, Verified};
use pqtlsn_mpc::release::{DeferredProver, DeferredSeat};
use pqtlsn_mpc::remote::SeatKey;
use pqtlsn_mpc::session::{Config, Engine, Mode, ResponseCheck, Session};
use pqtlsn_tls::flight::FlightPolicy;
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

/// Seconds since the Unix epoch by this machine's clock.
#[must_use]
pub fn now_unix() -> u64 {
    pqtlsn_mpc::quorum::unix_now()
}

/// The key-exchange group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum GroupChoice {
    /// Try pure MLKEM1024 first, then X25519MLKEM768, then pure MLKEM768: the first the server
    /// completes a probe handshake in.
    #[default]
    Auto,
    /// Pure MLKEM1024 (0x0202).
    Pure,
    /// RFC 10024 X25519MLKEM768 (0x11EC).
    Hybrid,
    /// Pure MLKEM768 (0x0201).
    Mlkem768,
}

/// The cipher suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum SuiteChoice {
    /// The first suite the server completes a probe handshake with, in the order below
    /// (ChaCha20 costs the fewest gates per request byte).
    #[default]
    Auto,
    /// TLS_CHACHA20_POLY1305_SHA256 (0x1303).
    Chacha20,
    /// TLS_AES_128_GCM_SHA256 (0x1301).
    Aes128,
    /// TLS_AES_256_GCM_SHA384 (0x1302).
    Aes256,
}

/// Every suite, in the order `auto` tries them.
pub const SUITES: [CipherSuite; 3] = [CipherSuite::ChaCha20Poly1305Sha256, CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384];

impl SuiteChoice {
    #[must_use]
    pub fn candidates(self) -> &'static [CipherSuite] {
        match self {
            Self::Auto => &SUITES,
            Self::Chacha20 => &SUITES[0..1],
            Self::Aes128 => &SUITES[1..2],
            Self::Aes256 => &SUITES[2..3],
        }
    }
}

/// The evaluation core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum EngineChoice {
    /// Authenticated garbling: actively secure, peek resistant (the prover cannot read the
    /// response before the notary signs).
    #[default]
    Authenticated,
    /// Garble-then-prove: an order of magnitude less traffic; no forged receipt, but a cheating
    /// prover can read the response before committing to it (it then gets no receipt).
    Asymmetric,
    /// Ticket to Hide (Little, Roche, Varia, ePrint 2026/540) on garble-then-prove: the notary
    /// fetches a resumption ticket over its own full handshake and holds the PSK and the key
    /// exchange; the notarized connection resumes it (psk_dhe_ke). Needs a notary in another
    /// process and a server that resumes from the prover's address; not peek resistant; two
    /// parties.
    Resumption,
}

impl EngineChoice {
    #[must_use]
    pub const fn engine(self) -> Engine {
        match self {
            Self::Authenticated => Engine::Authenticated,
            Self::Asymmetric => Engine::Asymmetric,
            Self::Resumption => Engine::Resumption,
        }
    }
}

/// An `https://` URL, and the addresses to dial for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
    /// The addresses to dial for `host`, checked once (`public::resolve_public`); empty: resolve
    /// `host` at each connection.
    pub pin: Vec<std::net::SocketAddr>,
}

impl HttpsUrl {
    /// The request's Host value: the name (an IPv6 literal in brackets, RFC 3986 3.2.2), and the
    /// port when it is not 443 (RFC 9110 7.2). The template a seat checks and the statement binds
    /// then names the port the requester meant; nothing binds the port the prover dials
    /// (docs/DESIGN.md, "What a server's answer proves").
    pub fn host_header(&self) -> String {
        let name = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 443 {
            name
        } else {
            format!("{name}:{}", self.port)
        }
    }
}

/// An `https://` URL: the host (a name, an IPv4 literal, or an IPv6 literal in brackets, kept
/// without them in the form `std::net::Ipv6Addr` prints, so one address has one spelling in the
/// Host header, the server name and the template), the port (443 if none) and the path (`/` if
/// none). No userinfo, fragment or IPv6 zone.
pub fn parse_https_url(url: &str) -> Result<HttpsUrl, String> {
    let rest = url.strip_prefix("https://").ok_or("only https:// URLs are supported")?;
    if rest.contains('#') || rest.contains('@') {
        return Err("fragments and userinfo are not accepted in HTTPS URLs".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("invalid URL authority".into());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6.split_once(']').ok_or("an IPv6 literal's bracket is not closed")?;
        let addr = addr.parse::<std::net::Ipv6Addr>().map_err(|_| "not an IPv6 address in the brackets (a zone is not accepted)")?;
        let port = match after {
            "" => 443,
            _ => parse_port(after.strip_prefix(':').ok_or("invalid URL authority")?)?,
        };
        (addr.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        return Err("an IPv6 literal goes in brackets: https://[2001:db8::1]/".into());
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), parse_port(p)?)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("empty URL host".into());
    }
    Ok(HttpsUrl { host, port, path: path.to_string(), pin: Vec::new() })
}

/// A port as written after the host: 1 to 65535 in canonical decimal (no sign, no leading zero),
/// the escrow page's rule (`parseUrl` in sol/apps/lib/escrow.js), so `:08443` is refused on both
/// sides rather than read as 8443 here alone.
pub fn parse_port(p: &str) -> Result<u16, String> {
    let canonical = p.as_bytes().first().is_some_and(|b| (b'1'..=b'9').contains(b)) && p.bytes().all(|b| b.is_ascii_digit());
    canonical
        .then(|| p.parse::<u16>().ok())
        .flatten()
        .ok_or_else(|| format!("invalid HTTPS port {p:?}: a decimal 1 to 65535 with no sign or leading zero"))
}

/// One `--header` argument: `Name: value`, or `@FILE`, a file holding that one line (curl's
/// convention; a header name cannot begin with `@`). The file keeps a credential off the command
/// line, where other users of the machine can read it. A clap value parser, so only command-line
/// arguments read files: headers that arrive any other way (the bridge's jobs) are taken as given.
pub fn header_arg(arg: &str) -> Result<String, String> {
    let Some(path) = arg.strip_prefix('@') else { return Ok(arg.to_string()) };
    let text = std::fs::read_to_string(path).map_err(|e| format!("--header @{path}: {e}"))?;
    let line = text.strip_suffix('\n').map_or(text.as_str(), |l| l.strip_suffix('\r').unwrap_or(l));
    if line.contains(['\r', '\n']) {
        return Err(format!("--header @{path}: the file holds more than one line (one `Name: value` header per file)"));
    }
    if !line.contains(':') {
        return Err(format!("--header @{path}: the file's line is not `Name: value`"));
    }
    Ok(line.to_string())
}

/// The URLs of a request list as given: each argument a URL, or `@FILE`, a file of them, one a
/// line (blank lines and lines starting with `#` skipped). 1 to `MAX_REQUESTS` in all.
pub fn url_list(args: &[String]) -> Result<Vec<String>, String> {
    let mut urls = Vec::new();
    for a in args {
        match a.strip_prefix('@') {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|e| format!("@{path}: {e}"))?;
                urls.extend(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string));
            }
            None => urls.push(a.clone()),
        }
    }
    if urls.is_empty() || urls.len() > pqtlsn_tls::request::MAX_REQUESTS {
        return Err(format!("{} URLs: a session sends 1 to {}", urls.len(), pqtlsn_tls::request::MAX_REQUESTS));
    }
    Ok(urls)
}

pub fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, String> {
    raw.iter()
        .map(|h| {
            let (name, value) = h.split_once(':').ok_or_else(|| format!("header {h:?} is not `Name: value`"))?;
            Ok((name.trim().to_string(), value.trim().to_string()))
        })
        .collect()
}

/// What is asked of the server: a GET of the URL, or a POST of `data`, with extra headers, the
/// values of `redact_headers` and with `redact_body` the body kept from the seats.
#[derive(Clone, Debug)]
pub struct Request {
    pub url: HttpsUrl,
    /// `Name: value` lines.
    pub headers: Vec<String>,
    /// Header names whose values are private (holes in the template).
    pub redact_headers: Vec<String>,
    pub data: Option<Vec<u8>>,
    pub redact_body: bool,
}

impl Request {
    /// A GET of `url` with nothing private.
    pub fn get(url: &str) -> Result<Self, String> {
        Ok(Self { url: parse_https_url(url)?, headers: Vec::new(), redact_headers: Vec::new(), data: None, redact_body: false })
    }

    /// The request's bytes and its private ranges: the values of the redacted headers and, with
    /// `redact_body`, the body.
    pub fn bytes(&self) -> Result<(Vec<u8>, Vec<Range<usize>>), String> {
        let headers = parse_headers(&self.headers)?;
        let url = &self.url;
        let request = match &self.data {
            None => pqtlsn_tls::http::build_get_request(&url.host_header(), &url.path, &headers),
            Some(body) => pqtlsn_tls::http::build_post_request(&url.host_header(), &url.path, &headers, body),
        }
        .map_err(|e| e.to_string())?;
        let mut private = header_value_ranges(&request, &self.redact_headers);
        if private.len() != self.redact_headers.len() {
            return Err("every --redact-header must name a header given with --header".into());
        }
        match &self.data {
            Some(body) if self.redact_body && !body.is_empty() => private.push(request.len() - body.len()..request.len()),
            _ if self.redact_body => return Err("--redact-body needs a nonempty --data".into()),
            _ => {}
        }
        Ok((request, private))
    }

    /// The encoded template (`pqtlsn_tls::request::encode_template`: the request with its private
    /// bytes as holes, checked against the grammar the seats check) and the request's length. Its
    /// digest is what the statement signs.
    pub fn template(&self) -> Result<(Vec<u8>, usize), String> {
        let (request, private) = self.bytes()?;
        let t = pqtlsn_tls::request::redact(&request, &private);
        pqtlsn_tls::request::check_request(&t, &private, &self.url.host)
            .map_err(|e| format!("the request is outside the grammar the seats check: {e:?}"))?;
        Ok((pqtlsn_tls::request::encode_template(&t, &private), request.len()))
    }

    /// The requests of one session, in order: their encoded list of templates
    /// (`pqtlsn_tls::request::encode_templates`, checked against the grammar the seats check, the
    /// last request alone saying `Connection: close`), each request's template digest, and the
    /// list's digest, which the statement signs and a request account names. All go to one server.
    pub fn templates(list: &[Self]) -> Result<(Vec<u8>, Vec<[u8; 32]>, [u8; 32]), String> {
        let requests = mpc_requests(list)?;
        let redacted: Vec<MpcRequest> = requests.iter().map(MpcRequest::redacted).collect();
        pqtlsn_tls::request::check_requests(&redacted, &list[0].url.host)
            .map_err(|e| format!("the requests are outside the grammar the seats check: {e:?}"))?;
        let digests: Vec<[u8; 32]> = requests.iter().map(MpcRequest::digest).collect();
        let digest = pqtlsn_tls::request::requests_digest(&digests);
        Ok((pqtlsn_tls::request::encode_templates(&requests), digests, digest))
    }

    /// The requests whose encoded list of templates is `encoded` ([`Self::templates`]), each sent
    /// to `url`'s server as [`Self::of_template`] reads it: what a stranger sends for a list it did
    /// not write.
    pub fn of_templates(url: &HttpsUrl, encoded: &[u8]) -> Result<Vec<Self>, String> {
        let list = pqtlsn_tls::request::decode_templates(encoded).map_err(|e| e.to_string())?;
        let n = list.len();
        // An earlier request of a list is this client's request without its last header line,
        // `Connection: close` ([`keep_alive`]): read back with it.
        let requests = list
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let text = if i + 1 == n { r.text.clone() } else { with_close(&r.text).ok_or("a template without an end of headers")? };
                Self::of_template(url, &pqtlsn_tls::request::encode_template(&text, &r.private))
            })
            .collect::<Result<Vec<_>, _>>()?;
        // The list as this client sends it: the same bytes, `Connection: close` on the last only.
        match Self::templates(&requests) {
            Ok((again, _, _)) if again == encoded => Ok(requests),
            Ok(_) => Err(format!("the template list is not one this client sends to {} in the same bytes", url.host_header())),
            Err(e) => Err(e),
        }
    }

    /// The request whose encoded template is `encoded`, sent to `url`'s server: what a stranger
    /// sends for a request it did not write (a pool prover reads a template from the chain). The
    /// template must have no private bytes, its `Host` must be `url`'s, and the request built back
    /// from its method, path, headers and body must be the template exactly: a template this
    /// client's builder would not produce is refused, never sent in another form.
    pub fn of_template(url: &HttpsUrl, encoded: &[u8]) -> Result<Self, String> {
        let (text, private) = pqtlsn_tls::request::decode_template(encoded).map_err(|e| e.to_string())?;
        if !private.is_empty() {
            return Err("the template has private bytes: only the requester who holds them can send it".into());
        }
        let end = text.windows(4).position(|w| w == b"\r\n\r\n").ok_or("the template has no end of headers")?;
        let head = std::str::from_utf8(&text[..end]).map_err(|_| "the template's head is not text")?;
        let mut lines = head.split("\r\n");
        let line = lines.next().unwrap_or_default();
        let (method, path) = match line.strip_suffix(" HTTP/1.1").and_then(|l| l.split_once(' ')) {
            Some((m @ ("GET" | "POST"), p)) => (m, p),
            _ => return Err(format!("the template's request line {line:?} is not a GET or POST of HTTP/1.1")),
        };
        // The builder's own lines (`pqtlsn_tls::http`): `Host`, `User-Agent`, `Accept` and, last,
        // `Connection` around the caller's headers, which come after the first three in a GET and
        // before `Host` in a POST (a caller's header is never `Host`). The rebuild below checks
        // the rest.
        let rest: Vec<&str> = lines.collect();
        let headers: Vec<String> = match method {
            "GET" => rest.iter().skip(3).take(rest.len().saturating_sub(4)).map(|h| (*h).to_string()).collect(),
            _ => rest.iter().take_while(|h| !h.to_ascii_lowercase().starts_with("host:")).map(|h| (*h).to_string()).collect(),
        };
        if headers.iter().any(|h| !h.contains(':')) {
            return Err("the template's headers are not in the form this client sends".into());
        }
        let r = Self {
            url: HttpsUrl { path: path.to_string(), ..url.clone() },
            headers,
            redact_headers: Vec::new(),
            data: (method == "POST").then(|| text[end + 4..].to_vec()),
            redact_body: false,
        };
        match r.template() {
            Ok((again, _)) if again == encoded => Ok(r),
            _ => Err(format!("the template is not a request this client sends to {} in the same bytes", url.host_header())),
        }
    }
}

/// The requests of one session as the driver sends them: each one's bytes and private ranges, in
/// order. Refused unless there are 1 to `MAX_REQUESTS` and all go to one server (host, port and
/// pinned addresses).
pub fn mpc_requests(list: &[Request]) -> Result<Vec<MpcRequest>, String> {
    let first = list.first().ok_or("no request")?;
    if list.len() > pqtlsn_tls::request::MAX_REQUESTS {
        return Err(format!("{} requests: a session sends at most {}", list.len(), pqtlsn_tls::request::MAX_REQUESTS));
    }
    if list.iter().any(|r| (&r.url.host, r.url.port, &r.url.pin) != (&first.url.host, first.url.port, &first.url.pin)) {
        return Err(format!("the requests of one session go to one server, {}", first.url.host_header()));
    }
    // `Connection: close` on the last request only: the builder writes it on every request it
    // makes, so the earlier ones are built without it.
    let n = list.len();
    list.iter()
        .enumerate()
        .map(|(i, r)| {
            let (bytes, private) = r.bytes()?;
            Ok(if i + 1 == n { MpcRequest::new(&bytes, &private) } else { keep_alive(&bytes, &private)? })
        })
        .collect()
}

/// `bytes` (a request this client built, ending its head with `Connection: close`) without that
/// header line, its private ranges moved with the bytes after it: an earlier request of a list.
fn keep_alive(bytes: &[u8], private: &[Range<usize>]) -> Result<MpcRequest, String> {
    const LINE: &[u8] = b"Connection: close\r\n";
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").ok_or("a request without an end of headers")? + 2;
    let at = bytes[..end].windows(LINE.len()).rposition(|w| w == LINE).ok_or("a request without `Connection: close`")?;
    let text = [&bytes[..at], &bytes[at + LINE.len()..]].concat();
    let moved =
        private.iter().map(|r| if r.start >= at + LINE.len() { r.start - LINE.len()..r.end - LINE.len() } else { r.clone() }).collect::<Vec<_>>();
    Ok(MpcRequest::new(&text, &moved))
}

/// `text` with `Connection: close` as its last header line: [`keep_alive`] undone (a template with
/// no private bytes).
fn with_close(text: &[u8]) -> Option<Vec<u8>> {
    let end = text.windows(4).position(|w| w == b"\r\n\r\n")? + 2;
    Some([&text[..end], b"Connection: close\r\n", &text[end..]].concat())
}

/// One plain TLS client (the clear engine) through the notarization driver: `GET /` in `group`
/// under `suite`.
/// The certificate chain is checked under `roots` (none: the Mozilla roots), as the session's.
pub fn clear_get(url: &HttpsUrl, group: NamedGroup, suite: CipherSuite, roots: &[Vec<u8>]) -> Result<Notarized, String> {
    let request = pqtlsn_tls::http::build_get_request(&url.host_header(), "/", &[]).map_err(|e| e.to_string())?;
    clear_send(url, &[MpcRequest::new(&request, &[])], group, suite, roots)
}

/// [`clear_get`] sending `requests`, the ones a session for them sends ([`mpc_requests`]), one a
/// `Timing::request_gap` on one connection as the session's driver sends them: what the server
/// answers, read as a session reads it (until it closes or falls silent after the last request),
/// so `response_close_notify` says whether its answer ends with `close_notify`.
pub fn clear_send(url: &HttpsUrl, requests: &[MpcRequest], group: NamedGroup, suite: CipherSuite, roots: &[Vec<u8>]) -> Result<Notarized, String> {
    let host = &url.host;
    let mut policy = FlightPolicy::web(host, now_unix());
    if !roots.is_empty() {
        policy.roots = pqtlsn_tls::webpki::Roots::Custom(roots.to_vec());
    }
    let mut engine = ClearEngine::new(group, suite, policy);
    let mut stream = connect(url)?;
    mpc_notarize(&mut engine, &mut stream, host, requests, Timing::default()).map_err(|e| e.to_string())
}

/// A connection to the URL's server: at its pinned addresses if it has them, else by name.
pub fn connect(url: &HttpsUrl) -> Result<std::net::TcpStream, String> {
    let (host, port) = (&url.host, url.port);
    let stream = if url.pin.is_empty() { std::net::TcpStream::connect((host.as_str(), port)) } else { std::net::TcpStream::connect(&url.pin[..]) }
        .map_err(|e| format!("{host}:{port}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// A plain handshake with `host:port` in every group and suite (no notary): which ones the server
/// completes, its certificate key, its status line.
#[must_use]
pub fn probe(host: &str, port: u16) -> Vec<serde_json::Value> {
    let url = HttpsUrl { host: host.to_string(), port, path: "/".into(), pin: Vec::new() };
    let mut rows = Vec::new();
    for (group, suite) in
        [NamedGroup::MlKem1024, NamedGroup::X25519MlKem768, NamedGroup::MlKem768].into_iter().flat_map(|g| SUITES.into_iter().map(move |s| (g, s)))
    {
        let start = std::time::Instant::now();
        let mut row = serde_json::json!({ "group": group.name(), "group_code": format!("{:#06x}", group.id()), "cipher_suite": suite.name() });
        match clear_get(&url, group, suite, &[]) {
            Ok(n) => {
                row["supported"] = true.into();
                row["certificate_chain_len"] = n.flight.certificate_chain.len().into();
                row["server_key_spki_sha256"] =
                    n.flight.certificate_chain.first().and_then(|c| pqtlsn_tls::webpki::leaf_spki_sha256(c)).map(hex::encode).into();
                row["status_line"] = String::from_utf8_lossy(n.response_plaintext.split(|b| *b == b'\r').next().unwrap_or_default()).into();
            }
            Err(e) => {
                row["supported"] = false.into();
                row["error"] = e.into();
            }
        }
        row["elapsed_ms"] = (start.elapsed().as_millis() as u64).into();
        rows.push(row);
    }
    rows
}

/// The group and suite to run the MPC handshake in: where either is `auto`, the server is asked
/// with a plain client first (the prover's own connection, no secrets involved), its chain checked
/// under the session's `roots`.
pub fn choose_group(url: &HttpsUrl, choice: GroupChoice, suite: SuiteChoice, roots: &[Vec<u8>]) -> Result<(NamedGroup, CipherSuite), String> {
    let groups: &[NamedGroup] = match choice {
        GroupChoice::Auto => &[NamedGroup::MlKem1024, NamedGroup::X25519MlKem768, NamedGroup::MlKem768],
        GroupChoice::Pure => &[NamedGroup::MlKem1024],
        GroupChoice::Hybrid => &[NamedGroup::X25519MlKem768],
        GroupChoice::Mlkem768 => &[NamedGroup::MlKem768],
    };
    let suites = suite.candidates();
    if let ([g], [s]) = (groups, suites) {
        return Ok((*g, *s));
    }
    let mut errors = Vec::new();
    for group in groups {
        for suite in suites {
            match clear_get(url, *group, *suite, roots) {
                Ok(_) => return Ok((*group, *suite)),
                Err(e) => errors.push(format!("{} {}: {e}", group.name(), suite.name())),
            }
        }
    }
    Err(format!("no post-quantum group and suite completed a probe handshake ({})", errors.join("; ")))
}

/// Byte ranges of the values of the named headers in `request`.
pub fn header_value_ranges(request: &[u8], names: &[String]) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    for line in request.split(|b| *b == b'\n') {
        let len = line.len() + 1;
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            let name = String::from_utf8_lossy(&line[..colon]);
            if names.iter().any(|n| n.eq_ignore_ascii_case(name.trim())) {
                let mut start = at + colon + 1;
                while request.get(start) == Some(&b' ') {
                    start += 1;
                }
                let end = at + line.len() - usize::from(line.ends_with(b"\r"));
                out.push(start..end.max(start));
            }
        }
        at += len;
    }
    out
}

/// The JSON rendering of a verified receipt.
pub fn render(v: &Verified) -> serde_json::Value {
    let st = &v.statement;
    let mut out = serde_json::json!({
        "valid": true,
        "server_name": st.server_name,
        "time_unix": st.time_unix,
        "group": format!("{} ({:#06x})", st.group.name(), st.group.id()),
        "cipher_suite": format!("{} ({:#06x})", st.suite.name(), st.suite.id()),
        "statement_kind": match st.kind() {
            pqtlsn_wire::statement::Kind::SharedRelayed => "shared handshake, relayed release",
            pqtlsn_wire::statement::Kind::SharedDeferred => "shared handshake, deferred release",
            pqtlsn_wire::statement::Kind::SharedSealed => "shared handshake, sealed release",
            pqtlsn_wire::statement::Kind::Resumed => "partitioned resumption",
        },
        "engine": format!("{:?}", v.engine()),
        "peek_resistant": v.peek_resistant(),
        "request_received_by_server": match v.request_binding() {
            pqtlsn_mpc::receipt::RequestBinding::Prover => "a prefix of the request records (the prover held the connection)".to_string(),
            pqtlsn_mpc::receipt::RequestBinding::Seat(k) => format!("exactly the request records, on the word of seat {k}, which held the connection"),
        },
        "request_split": match v.attested {
            pqtlsn_mpc::receipt::Attested::Shared { request_split: pqtlsn_mpc::keyupdate::RequestSplit::KeyUpdate { .. }, .. } => {
                "at a client KeyUpdate; the seats sealed the rest"
            }
            pqtlsn_mpc::receipt::Attested::Shared { request_split: pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { .. }, .. } => {
                "at a client KeyUpdate; the prover sealed a private body alone, attested only by its length"
            }
            _ => "none: every request record made by the computation",
        },
        "seats": v.seats,
        "threshold": v.threshold,
        "signers": v.signers,
        "seat_key_sha3_256": v.seat_key_digests.iter().map(hex::encode).collect::<Vec<_>>(),
        "server_key": hex::encode(st.server_key),
        "request_commitment": hex::encode(st.req_commit),
        "response_commitment": hex::encode(v.response_commitment),
        "signed_response_commitment": st.resp_commit().map(hex::encode),
        "response_bound": v.response_bound,
        "sats_commitment": hex::encode(st.sats_commitment),
        "response_records": v.response_record_digests.iter().map(|(seq, d)| serde_json::json!({"seq": seq, "sha3_256": hex::encode(d)})).collect::<Vec<_>>(),
    });
    match &st.part {
        pqtlsn_mpc::quorum::Part::Shared { hello_hash, handshake_hash, server_handshake_traffic_secret, release } => {
            out["hello_hash"] = hex::encode(hello_hash).into();
            out["handshake_hash"] = hex::encode(handshake_hash).into();
            out["server_handshake_traffic_secret"] = hex::encode(server_handshake_traffic_secret).into();
            if let pqtlsn_wire::statement::Release::Deferred { pad_commit } = release {
                out["pad_commitment"] = hex::encode(pad_commit).into();
            }
        }
        pqtlsn_mpc::quorum::Part::Resumed { position: pqtlsn_wire::statement::NotaryPosition::OffPath, .. } => {
            out["notary_position"] = "off-path: the notary carried no byte of the notarized connection; the session is private from it only if it also saw no copy of that connection's bytes".into();
        }
    }
    out["requests"] =
        v.requests.iter().map(|r| serde_json::json!({ "method": r.method, "target": r.target, "as_checked": r.render() })).collect::<Vec<_>>().into();
    out["template_digest"] = hex::encode(st.request_template).into();
    if let Some(p) = &v.response_plaintext {
        out["close_notify"] = v.close_notify.into();
        out["http"] = v.http.as_ref().map(|each| each.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>()).into();
        out["response_bytes"] = p.len().into();
        out["response_head"] = String::from_utf8_lossy(&p[..p.len().min(200)]).into();
    }
    out
}

/// Where the notary seats run and how this prover reaches them.
pub enum Notary<'a> {
    /// In this process: a demonstration, nobody else holds a share.
    InProcess,
    /// A seat daemon at `host:port` (`pqtlsn notary serve`).
    Tcp(&'a str),
    /// A browser tab seat that dials this prover over WebTransport (and wss beside it).
    Direct(&'a DirectArgs),
    /// A browser tab seat that dials endpoints this prover keeps open across sessions (a pool
    /// prover's, whose registration it publishes): links are taken for this session until the
    /// given wait has passed.
    Listening(&'a DirectEndpoints, Duration),
    /// A browser tab seat that reaches this prover through a relay this prover dials.
    Relay(&'a pqtlsn_transport::relay::RelayDial),
    /// A browser tab seat that dials this prover's own endpoint, opened on its router by
    /// `direct`'s port mapping, or reaches it through the relay `relay` names, which this prover
    /// dials at the same time; the tab's fragment names both, the prover's endpoint tried first
    /// (`pqtlsn_transport::registration::prover_then_relay`). A router that maps nothing leaves the
    /// relay alone. `relay` keeps its pairing (`RelayDial::pairing`).
    Fallback { direct: &'a DirectArgs, relay: &'a pqtlsn_transport::relay::RelayDial },
    /// A quorum of seat daemons listed in a roster (`Options::mode` is ignored: the roster's).
    Quorum(&'a pqtlsn_mpc::mesh::Roster),
    /// A session prepared with a seat before the request existed: bound to the request here, run
    /// from its handshake.
    Prepared(&'a PreparedSeat),
}

/// How the session runs.
pub struct Options {
    /// One seat, or a quorum run in this process (a roster gives its own).
    pub mode: Mode,
    pub group: GroupChoice,
    pub suite: SuiteChoice,
    pub engine: Engine,
    /// Which released secrets the receipt carries: the server's, so anyone can read the response;
    /// the client's, so anyone can read the request, its hidden bytes included.
    pub disclose: Disclose,
    /// The seat holds the TCP connection to the server (`pqtlsn_mpc::relay`).
    pub notary_holds_connection: bool,
    /// Split the request before its private body, which this prover seals alone
    /// (`RequestSplit::ProverTail`).
    pub prover_tail: bool,
    /// Roots (DER) this prover verifies the server against instead of the Mozilla set.
    pub roots: Vec<Vec<u8>>,
    /// The seed of this prover's long-term ML-DSA-87 key; `None`: a fresh key for the session.
    pub prover_seed: Option<[u8; 32]>,
    /// The SHA3-256 of the one ML-DSA-87 key this prover runs with at the far end of its link;
    /// `None`: whoever answers.
    pub pin: Option<[u8; 32]>,
    /// Phase report on stderr as the session runs.
    pub report: bool,
    /// An application's deferred release; `None`: the seats release to this prover.
    pub deferred: Option<Deferred>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::TwoParty,
            group: GroupChoice::Auto,
            suite: SuiteChoice::Auto,
            engine: Engine::Authenticated,
            disclose: Disclose::NONE,
            notary_holds_connection: false,
            prover_tail: false,
            roots: Vec::new(),
            prover_seed: None,
            pin: None,
            report: false,
            deferred: None,
        }
    }
}

/// An application that orders the release itself (`pqtlsn_mpc::release`): what it read before the
/// session, and its rule for the prover's side (and, with the notary in this process, the seat's).
pub struct Deferred {
    /// `Config::context`: the 32 bytes the session signs for the application.
    pub context: [u8; 32],
    /// The prover's side of the release.
    pub prover: Arc<dyn DeferredProver>,
    /// The response check the application demands.
    pub response_check: ResponseCheck,
    /// The application's settings of the session's configuration from what it read (a chain
    /// request's release order, count of requests and response limits), made after the deferred
    /// release [`session_config`] starts from and before the configuration is checked.
    pub configure: Option<Box<dyn Fn(&mut Config) + Send + Sync>>,
    /// The application's own refusal of the session's configuration, asked before anything is
    /// dialed (its message is the refusal's).
    pub policy: Option<Box<dyn Fn(&Config) -> Result<(), String> + Send + Sync>>,
    /// The seat's key as the application knows it (it then replaces `Options::pin`).
    pub seat_key: Option<SeatKey>,
    /// How long this prover waits for any one message of the seat (the seat's own longest wait
    /// for the application, plus its phase and idle allowances).
    pub seat_idle: Duration,
    /// With the notary in this process: the seat's rule.
    pub in_process_seat: Option<Arc<dyn DeferredSeat>>,
}

/// A notarized session.
pub struct Outcome {
    pub receipt: Receipt,
    pub verified: Verified,
    pub group: NamedGroup,
    pub suite: CipherSuite,
    pub engine: Engine,
    /// Wall time, preprocessing included.
    pub elapsed: Duration,
    /// The session's phase report.
    pub report: String,
}

/// How long a prover waits for a seat's message when no application sets it: five minutes, and
/// the seat's phase and idle allowances.
#[must_use]
pub fn default_seat_idle() -> Duration {
    let d = pqtlsn_mpc::daemon::Deadlines::default();
    Duration::from_secs(300) + d.phase + d.idle
}

/// This prover's ML-DSA-87 identity: its long-term key, or a fresh one for this session.
#[must_use]
pub fn prover_identity(seed: Option<[u8; 32]>) -> pqtlsn_crypto::mldsa::SigningKey {
    seed.map_or_else(
        || pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os()),
        |seed| pqtlsn_crypto::mldsa::SigningKey::from_seed(&seed),
    )
}

/// Write a receipt's bytes to `path`, whole or not at all; returns their length.
pub fn write_receipt(path: &std::path::Path, receipt: &Receipt) -> Result<usize, String> {
    let bytes = receipt.to_bytes();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, path)).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(bytes.len())
}

/// The session with the seat whose link, opened on `endpoints` before `until`, proves `seat_key`,
/// preprocessed, and that link's admission permit. A link whose far end is not the seat is that
/// link's failure: the prover waits on for its seat until `until` (review V4).
#[allow(clippy::too_many_arguments)]
fn from_tab(
    endpoints: &DirectEndpoints,
    until: std::time::Instant,
    wait: Duration,
    cfg: Config,
    policy: FlightPolicy,
    seed: Option<[u8; 32]>,
    deferred: Option<Arc<dyn DeferredProver>>,
    seat_key: SeatKey,
    idle: Duration,
) -> Result<(Session, pqtlsn_transport::admission::Permit), String> {
    let (mut s, permit) = pqtlsn_mpc::remote::connect_prover_first(
        cfg,
        policy,
        |step| endpoints.accept(step),
        until,
        || prover_identity(seed),
        deferred,
        seat_key,
        |e| eprintln!("a link was not the seat's, or failed before it proved it was ({e}); waiting on"),
    )
    .map_err(|e| format!("no seat in {} s: {e}", wait.as_secs()))?;
    eprintln!("the seat proved its link key");
    s.parties[0].party.net.set_idle(Some(idle));
    s.preprocess().map_err(|e| e.to_string())?;
    Ok((s, permit))
}

/// The session through the relay `dial` names, with the seat whose link proves `seat_key`,
/// preprocessed: the prover dials the relay for its seat until `dial.wait` ends, again after a link
/// whose far end is not the seat.
#[allow(clippy::too_many_arguments)]
fn through_relay(
    dial: &pqtlsn_transport::relay::RelayDial,
    cfg: Config,
    policy: FlightPolicy,
    seed: Option<[u8; 32]>,
    deferred: Option<Arc<dyn DeferredProver>>,
    seat_key: SeatKey,
    idle: Duration,
) -> Result<Session, String> {
    // An operator's relay admits the keys it listed: this prover's long-term key, which its
    // hello to the seat then proves too. A relay whose check is an application's takes the
    // application's proof (`dial.vouch`).
    if seed.is_none() && dial.vouch.is_none() {
        return Err("a relay admits the prover keys its operator listed: give this prover's (--prover-key)".into());
    }
    let at = dial.at.clone();
    let links = pqtlsn_transport::relay::RelayLinks::new(
        dial,
        seed.map(|s| pqtlsn_crypto::mldsa::SigningKey::from_seed(&s)),
        Box::new(move || connect_seat(&at).map_err(std::io::Error::other)),
    )
    .map_err(|e| format!("relay {}: {e}", dial.at))?;
    eprintln!("relay fragment #{} (a secret for the seat); waiting for the seat through {}", links.fragment, dial.at);
    links.wait_first().map_err(|e| format!("relay {}: {e}", dial.at))?;
    // As over a direct link: one whose far end is not the seat is that link's failure, and
    // the prover dials the relay again for its seat until the wait ends.
    let (mut s, ()) = pqtlsn_mpc::remote::connect_prover_first(
        cfg,
        policy,
        |step| links.next(step, |e| eprintln!("relay {}: {e}; dialing again", dial.at)),
        links.until,
        || prover_identity(seed),
        deferred,
        seat_key,
        |e| {
            links.refused();
            eprintln!("a link through the relay was not the seat's, or failed before it proved it was ({e}); waiting on");
        },
    )
    .map_err(|e| format!("no seat through the relay in {} s: {e}", dial.wait.as_secs()))?;
    eprintln!("the seat proved its link key");
    s.parties[0].party.net.set_idle(Some(idle));
    s.preprocess().map_err(|e| e.to_string())?;
    Ok(s)
}

/// What a link of [`mapped_or_relayed`] holds while its hello runs and, if it wins, while the
/// session lives: its admission permit, or its turn at the relay (dropping it, when the link
/// failed its hello, sends the relay dialer for the next).
enum Kept {
    Direct(#[allow(dead_code)] pqtlsn_transport::admission::Permit),
    Relay(#[allow(dead_code)] std::sync::mpsc::Sender<()>),
}

/// [`Notary::Fallback`]: the endpoints `direct` binds, mapped on the router, and the relay of
/// `dial`, both waited on at once; the session with the first link that proves `seat_key`, and
/// what must live as long as it (the endpoints, and the winning link's permit or relay turn).
/// `Ok(None)` when the router maps nothing: the caller goes through the relay alone.
#[allow(clippy::too_many_arguments)]
fn mapped_or_relayed(
    direct: &DirectArgs,
    dial: &pqtlsn_transport::relay::RelayDial,
    cfg: Config,
    policy: &FlightPolicy,
    seed: Option<[u8; 32]>,
    deferred: Option<&Arc<dyn DeferredProver>>,
    seat_key: SeatKey,
    idle: Duration,
) -> Result<Option<(Session, Box<dyn std::any::Any>)>, String> {
    use pqtlsn_transport::admission::{Admission, Bounds};
    use pqtlsn_transport::relay::{read_link, Pairing, RelayDial, RelayLinks};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Instant;
    if seed.is_none() && dial.vouch.is_none() {
        return Err("a relay admits the prover keys its operator listed: give this prover's (--prover-key)".into());
    }
    let kept = dial.pairing.clone().ok_or("a prover endpoint beside a relay keeps the relay pairing (RelayDial::pairing)")?;
    let eps = match crate::links::bind_endpoints(direct, &Admission::new(Bounds::default()), pqtlsn_transport::pipe::Buffers::PROVER) {
        Ok((eps, _)) => eps,
        Err(e) => {
            eprintln!("no way for the tab to dial this prover ({e}); through the relay {} alone", dial.at);
            return Ok(None);
        }
    };
    for l in &eps.leases {
        eprintln!("the router forwards {} to this host ({}, renewed while this runs, removed at exit)", l.external(), l.method());
    }
    let relay_link = read_link(&dial.registration).map_err(|e| format!("relay {}: {e}", dial.at))?;
    let pairing = Pairing::kept(&kept).map_err(|e| format!("{}: {e}", kept.display()))?;
    let fragment = pqtlsn_transport::registration::prover_then_relay(&eps.link()?, &pairing.fragment(&relay_link));
    if let Some(p) = &dial.fragment_out {
        crate::links::write_private(p, format!("{fragment}\n").as_bytes())?;
    }
    eprintln!("fragment #{fragment} (a secret for the seat): the tab dials this prover at {}, else through the relay {}", eps.wt.addr(), dial.at);
    // The relay side on a thread of its own (its dial waits at the relay for the tab): each link it
    // gets is handed over with a turn; when that turn is dropped (the link was not the seat's) it
    // dials again, until the wait ends or the session started.
    let (tx, rx) = mpsc::channel::<(Box<dyn pqtlsn_mpc::net::Link>, Kept)>();
    let stop = Arc::new(AtomicBool::new(false));
    // The relay connection dialed last: closed once the session started elsewhere, so no half of
    // this pairing stays waiting at the relay for the next session's tab.
    let current: Arc<std::sync::Mutex<Option<std::net::TcpStream>>> = Arc::default();
    let until = Instant::now() + dial.wait;
    {
        let (stop, at, current) = (stop.clone(), dial.at.clone(), current.clone());
        let thread_dial = RelayDial { fragment_out: None, ..dial.clone() };
        let key = seed.map(|s| pqtlsn_crypto::mldsa::SigningKey::from_seed(&s));
        std::thread::Builder::new()
            .name("pqtlsn-relay-dial".into())
            .spawn(move || {
                let stopped = stop.clone();
                let connect = move || {
                    if stopped.load(Ordering::Acquire) {
                        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "the session started"));
                    }
                    let s = connect_seat(&at).map_err(std::io::Error::other)?;
                    *current.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = s.try_clone().ok();
                    Ok(s)
                };
                let links = match RelayLinks::new(&thread_dial, key, Box::new(connect)) {
                    Ok(l) => l,
                    Err(e) => return eprintln!("relay {}: {e}", thread_dial.at),
                };
                let step = Duration::from_millis(200);
                while !stop.load(Ordering::Acquire) && Instant::now() < links.until {
                    let Some((link, ())) = links.next(step, |e| eprintln!("relay {}: {e}; dialing again", thread_dial.at)) else { continue };
                    let (turn, turn_ended) = mpsc::channel::<()>();
                    if tx.send((link, Kept::Relay(turn))).is_err() {
                        return;
                    }
                    while !stop.load(Ordering::Acquire) {
                        if !matches!(turn_ended.recv_timeout(step), Err(mpsc::RecvTimeoutError::Timeout)) {
                            break;
                        }
                    }
                    links.refused();
                }
            })
            .map_err(|e| e.to_string())?;
    }
    let won = pqtlsn_mpc::remote::connect_prover_first(
        cfg,
        policy.clone(),
        |step| {
            if let Some((a, how)) = eps.accept_any(step / 2) {
                eprintln!("a link opened from {} over {how}", a.peer);
                if a.permit.claimed(Instant::now()).is_ok() {
                    return Some((Box::new(a.link) as Box<dyn pqtlsn_mpc::net::Link>, Kept::Direct(a.permit)));
                }
            }
            rx.recv_timeout(step / 2).ok()
        },
        until,
        || prover_identity(seed),
        deferred.cloned(),
        seat_key,
        |e| eprintln!("a link was not the seat's, or failed before it proved it was ({e}); waiting on"),
    );
    stop.store(true, Ordering::Release);
    if !matches!(won, Ok((_, Kept::Relay(_)))) {
        if let Some(c) = current.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }
    let (mut s, kept) = won.map_err(|e| format!("no seat at this prover's endpoint or through the relay in {} s: {e}", dial.wait.as_secs()))?;
    eprintln!("the seat proved its link key ({})", if matches!(kept, Kept::Relay(_)) { "through the relay" } else { "at this prover's endpoint" });
    s.parties[0].party.net.set_idle(Some(idle));
    s.preprocess().map_err(|e| e.to_string())?;
    Ok(Some((s, Box::new((eps, kept)))))
}

/// The configuration a session of `requests` (to one server) runs under `o` in `group`, `suite` and
/// `mode`: the requests' count and longest record, the request split, who holds the connection,
/// the engine, and an application's deferred release with its settings applied; checked, and
/// refused by the application's policy before anything is dialed.
pub fn session_config(requests: &[Request], group: NamedGroup, suite: CipherSuite, mode: Mode, o: &Options) -> Result<Config, String> {
    let list = mpc_requests(requests)?;
    if o.prover_tail && list.len() > 1 {
        return Err("a prover-held tail is for a session of one request".into());
    }
    let mut cfg = Config::new(group, suite, mode);
    cfg.max_request_len = list.iter().map(|r| r.text.len()).max().unwrap_or(0);
    cfg.requests = u8::try_from(list.len()).map_err(|_| "too many requests")?;
    if o.prover_tail {
        cfg.request_split = pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server: true };
        // The computation encrypts the head; the body (the last private range) is this prover's.
        let tail = list[0].private.last().map_or(list[0].text.len(), |r| r.start);
        cfg.max_request_len = (tail + 1).max(16);
    }
    if o.notary_holds_connection {
        if mode != Mode::TwoParty {
            return Err("the notary holds the connection in the two-party mode only".into());
        }
        cfg.wire_seat = Some(1);
    }
    cfg.engine = o.engine;
    if let Some(d) = &o.deferred {
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        cfg.context = d.context;
        cfg.response_check = d.response_check;
        if let Some(configure) = &d.configure {
            configure(&mut cfg);
        }
    }
    cfg.check()?;
    if let Some(policy) = o.deferred.as_ref().and_then(|d| d.policy.as_ref()) {
        policy(&cfg)?;
    }
    Ok(cfg)
}

/// The seat key a session under `o` runs with at the far end of its link: the one its application
/// knows the seat by, or the one its operator pinned, or ([`SeatKey::AsPresented`]) whoever answers.
fn seat_key(o: &Options) -> Result<SeatKey, String> {
    match (o.deferred.as_ref().and_then(|d| d.seat_key), o.pin) {
        (Some(_), Some(_)) => Err("the application names the seat's key: a pin is not taken beside it".into()),
        (Some(k), None) => Ok(k),
        (None, Some(pin)) => Ok(SeatKey::Sha3(pin)),
        (None, None) => Ok(SeatKey::AsPresented),
    }
}

/// This prover's policy for the server `host`, at its clock now, under `o`'s roots.
fn server_policy(host: &str, o: &Options) -> FlightPolicy {
    let mut policy = FlightPolicy::web(host.to_string(), now_unix());
    if !o.roots.is_empty() {
        policy.roots = pqtlsn_tls::webpki::Roots::Custom(o.roots.clone());
    }
    policy
}

/// Whether a session prepared under `had` ([`crate::links::prepare_with_seat`]) can be bound to a
/// request whose session needs `want`: the same in everything its preparation made (group, suite,
/// engine, count of requests, split, release order, who holds the connection), its preprocessing
/// covering the request's longest record, and the relay ceiling of the request's limits within the
/// one its hello booked. The context, the response check and the response limits are what the bind
/// gives it.
#[must_use]
pub fn prepared_fits(had: &Config, want: &Config) -> bool {
    if want.max_request_len > had.max_request_len || want.max_response_len > had.max_response_len {
        return false;
    }
    let mut w = *want;
    (w.bind, w.context, w.response_check, w.max_response_records, w.max_response_bytes) =
        (had.bind, had.context, had.response_check, had.max_response_records, had.max_response_bytes);
    (w.max_request_len, w.max_response_len) = (had.max_request_len, had.max_response_len);
    pqtlsn_mpc::remote::encode_config(had) == pqtlsn_mpc::remote::encode_config(&w)
}

/// Bind the session `p` holds to the request `requests` asks under `o`, as [`notarize`] does with
/// [`Notary::Prepared`] before its handshake; `notarize` then runs the bound session. A session
/// that does not fit the request ([`prepared_fits`]) is left unbound; one whose bind the seat
/// refused is over at both ends and is dropped from `p`. A caller with another way to its seat
/// runs a cold session after either.
pub fn bind_prepared(p: &PreparedSeat, requests: &[Request], o: &Options) -> Result<(), String> {
    let cfg = session_config(requests, p.group, p.suite, o.mode, o)?;
    let list = mpc_requests(requests)?;
    let idle = o.deferred.as_ref().map_or_else(default_seat_idle, |d| d.seat_idle);
    bind_held(p, &cfg, &list, server_policy(&requests[0].url.host, o), o.deferred.as_ref().map(|d| d.prover.clone()), seat_key(o)?, idle)
}

/// [`bind_prepared`] on the request's configuration `cfg` and list `list`; a session already bound
/// to that context and list is left as it is.
fn bind_held(
    p: &PreparedSeat,
    cfg: &Config,
    list: &[MpcRequest],
    policy: FlightPolicy,
    deferred: Option<Arc<dyn DeferredProver>>,
    seat_key: SeatKey,
    idle: Duration,
) -> Result<(), String> {
    let mut held = p.session.lock().map_err(|_| "the prepared session's lock is poisoned")?;
    let s = held.as_mut().ok_or("the prepared session was already used")?;
    // Bound already (by `bind_prepared`): to this context, and the session itself encrypts no
    // other list than the one its binding named.
    if s.bound() {
        return if s.config().context == cfg.context { Ok(()) } else { Err("the prepared session is bound to another request".into()) };
    }
    let template = pqtlsn_tls::request::list_digest(list);
    // It is this request's session in everything but what the bind gives it.
    if !prepared_fits(s.config(), cfg) {
        return Err("the prepared session was made under another configuration than this request needs".into());
    }
    let binding = pqtlsn_mpc::session::Binding {
        context: cfg.context,
        template,
        release: cfg.release,
        response_check: cfg.response_check,
        max_response_records: cfg.max_response_records,
        max_response_bytes: cfg.max_response_bytes,
        server_name: policy.server_name.clone(),
    };
    if let Err(e) = pqtlsn_mpc::remote::bind_prover(s, &binding, policy, deferred, seat_key) {
        // Refused by the seat (or before anything was sent, by this prover's own checks): the
        // session is over either way.
        held.take();
        return Err(e.to_string());
    }
    s.parties[0].party.net.set_idle(Some(idle));
    Ok(())
}

/// Notarize `requests` (1 to `MAX_REQUESTS`, to one server, sent in order on one connection)
/// with the seats `notary` names, under `o`: the receipt, verified.
pub fn notarize(requests: &[Request], notary: Notary<'_>, o: &Options) -> Result<Outcome, String> {
    // The resumption engine's privacy against the notary rests on where the notary stands (off the
    // notarized connection's path, `NotaryPosition::OffPath`), which means nothing for a notary in
    // this process: it holds the connection's every byte.
    if o.engine == Engine::Resumption && matches!(notary, Notary::InProcess) {
        return Err("the resumption engine needs a notary in another process (`pqtlsn notarize --notary`): its privacy rests on the notary standing off the notarized connection, which one in this process does not".into());
    }
    let list = mpc_requests(requests)?;
    let url = &requests[0].url;
    let (group, suite) = match &notary {
        // A prepared session made its key share for one group already.
        Notary::Prepared(p) => (p.group, p.suite),
        _ => choose_group(url, o.group, o.suite, &o.roots)?,
    };
    let mode = match &notary {
        Notary::Quorum(r) => {
            if r.seats.len() == 1 {
                return Err("a roster of one seat: run it as --notary".into());
            }
            Mode::Quorum { seats: r.seats.len(), threshold: r.threshold }
        }
        _ => o.mode,
    };
    let cfg = session_config(requests, group, suite, mode, o)?;
    // And the way this session reaches its seat (`pqtlsn_wire::table::carried`): a seat in a
    // browser tab dials this prover or reaches it through a relay, and such a link carries a
    // session's one seat, which does not hold the server connection; a daemon is reached over TCP
    // or runs in this process.
    {
        use pqtlsn_wire::table::Transport;
        let transport = match &notary {
            Notary::InProcess => Transport::InProcess,
            Notary::Tcp(_) | Notary::Quorum(_) | Notary::Prepared(_) => Transport::Tcp,
            Notary::Direct(_) | Notary::Listening(..) => Transport::WebTransport,
            Notary::Relay(_) | Notary::Fallback { .. } => Transport::Relay,
        };
        pqtlsn_wire::table::carried(&cfg.axes(), transport).map_err(|rule| rule.why().to_string())?;
    }
    // Whom this prover runs with, when the notary is another process: the key its application
    // knows the seat by, or the one it pinned, or whoever answers.
    let remote = matches!(
        notary,
        Notary::Tcp(_) | Notary::Direct(_) | Notary::Listening(..) | Notary::Relay(_) | Notary::Fallback { .. } | Notary::Prepared(_)
    );
    let seat_key = seat_key(o)?;
    if remote && seat_key == SeatKey::AsPresented {
        eprintln!(
            "note: no --pin given; this session runs with whoever answers{}, who then holds the notary's share of it",
            if matches!(notary, Notary::Relay(_) | Notary::Fallback { .. }) {
                " with the fragment's ticket, the relay included"
            } else {
                " at the notary's address"
            }
        );
    }
    let idle = o.deferred.as_ref().map_or_else(default_seat_idle, |d| d.seat_idle);
    let started = std::time::Instant::now();
    let policy = server_policy(&url.host, o);
    let mut in_process_relay = None;
    let mut _direct_endpoint = None;
    let deferred = o.deferred.as_ref().map(|d| d.prover.clone());
    let mut session = match notary {
        Notary::InProcess => {
            let mut s = Session::unprepared(cfg, policy).map_err(|e| e.to_string())?;
            if let Some(d) = &o.deferred {
                let seat = d.in_process_seat.clone().ok_or("a deferred session with the notary in this process needs the application's seat rule")?;
                s.parties[0].set_deferred_prover(d.prover.clone());
                s.set_identity(1, Arc::new(pqtlsn_crypto::mldsa::SigningKey::generate(&mut pqtlsn_crypto::rng::Prg::from_os())));
                s.parties[1].set_deferred_seat(seat);
            }
            s.prepare().map_err(|e| e.to_string())?;
            // The in-process notary's relay, on loopback, to its own connection to the server.
            if cfg.wire_seat == Some(1) {
                let front = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                let at = front.local_addr().map_err(|e| e.to_string())?;
                let server = url.pin.first().map_or_else(|| format!("{}:{}", url.host, url.port), ToString::to_string);
                let (log, _relay) = pqtlsn_mpc::relay::spawn(front, server).map_err(|e| e.to_string())?;
                s.parties[1].wire_log = Some(log);
                in_process_relay = Some(at);
            }
            s
        }
        Notary::Tcp(addr) => {
            let link = connect_seat(addr)?;
            let mut s = pqtlsn_mpc::remote::connect_prover_with(cfg, policy, link, prover_identity(o.prover_seed), deferred.clone(), seat_key)
                .map_err(|e| e.to_string())?;
            s.parties[0].party.net.set_idle(Some(idle));
            s.prepare().map_err(|e| e.to_string())?;
            s
        }
        Notary::Direct(direct) => {
            let endpoints = crate::links::bind_direct(direct)?;
            let (s, permit) = from_tab(&endpoints, endpoints.until, direct.wait, cfg, policy, o.prover_seed, deferred.clone(), seat_key, idle)?;
            // The endpoints' drivers carry the link: they live as long as the session.
            _direct_endpoint = Some(Box::new((endpoints, permit)) as Box<dyn std::any::Any>);
            s
        }
        Notary::Listening(endpoints, wait) => {
            let (s, permit) =
                from_tab(endpoints, std::time::Instant::now() + wait, wait, cfg, policy, o.prover_seed, deferred.clone(), seat_key, idle)?;
            _direct_endpoint = Some(Box::new(permit) as Box<dyn std::any::Any>);
            s
        }
        Notary::Relay(dial) => through_relay(dial, cfg, policy, o.prover_seed, deferred.clone(), seat_key, idle)?,
        Notary::Fallback { direct, relay } => match mapped_or_relayed(direct, relay, cfg, &policy, o.prover_seed, deferred.as_ref(), seat_key, idle)?
        {
            Some((s, keep)) => {
                _direct_endpoint = Some(keep);
                s
            }
            None => through_relay(relay, cfg, policy, o.prover_seed, deferred.clone(), seat_key, idle)?,
        },
        Notary::Quorum(roster) => {
            let mut s = pqtlsn_mpc::mesh::connect_quorum_as(cfg, policy, roster, prover_identity(o.prover_seed)).map_err(|e| e.to_string())?;
            s.prepare().map_err(|e| e.to_string())?;
            s
        }
        Notary::Prepared(p) => {
            bind_held(p, &cfg, &list, policy, deferred.clone(), seat_key, idle)?;
            p.session.lock().ok().and_then(|mut s| s.take()).ok_or("the prepared session was already used")?
        }
    };
    let n = if o.engine == Engine::Resumption {
        // The notary's ticket connection, relayed from this address, then the resumed one.
        let mut ticket = connect(url)?;
        let mut open = || connect(url).map_err(std::io::Error::other);
        pqtlsn_mpc::notarize_resumed(&mut session, &mut ticket, &mut open, &url.host, &list, Timing::default())
    } else {
        // The server connection opens once the key share exists: a server drops a connection
        // that stays silent through the MPC's key generation. Through the notary's relay if it
        // holds the connection.
        let relay = session.server_address().or(in_process_relay);
        let mut open = || match relay {
            Some(at) => std::net::TcpStream::connect(at).and_then(|s| s.set_read_timeout(Some(Duration::from_secs(30))).map(|()| s)),
            None => connect(url).map_err(std::io::Error::other),
        };
        pqtlsn_mpc::notarize::notarize_connecting(&mut session, &mut open, &url.host, &list, Timing::default())
    }
    .map_err(|e| format!("{e}\n{}", session.report()))?;
    let report = session.report();
    if o.report {
        eprintln!("{report}");
    }
    let receipt = Receipt::new(&n, session.seat_keys(), o.disclose);
    let verified = receipt.verify().map_err(|e| format!("the receipt just produced does not verify: {e}"))?;
    Ok(Outcome { receipt, verified, group, suite, engine: o.engine, elapsed: started.elapsed(), report })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_test_support as common;

    /// A session prepared for no request (a zero context, no check, `BindAt::Message`) fits a
    /// request whose session differs only in what the bind gives it and asks no more than its
    /// hello booked; another count of requests, group, suite, engine or release order, a longer
    /// record or a larger response ceiling does not fit.
    #[test]
    fn a_prepared_session_fits_only_a_request_its_preparation_covers() {
        use pqtlsn_mpc::session::{response_ceiling, BindAt};
        let mut had = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        (had.release, had.bind, had.max_request_len, had.max_response_len) =
            (pqtlsn_wire::table::Release::Deferred, BindAt::Message, 1024, response_ceiling(256, 66_000));
        let mut want = had;
        (want.bind, want.context, want.response_check, want.max_request_len) = (BindAt::Hello, [7; 32], ResponseCheck::TagsAndClose, 120);
        (want.max_response_records, want.max_response_bytes, want.max_response_len) = (5, 5 * 1024, response_ceiling(5, 5 * 1024));
        assert!(prepared_fits(&had, &want));
        let with = |f: &dyn Fn(&mut Config)| {
            let mut w = want;
            f(&mut w);
            prepared_fits(&had, &w)
        };
        assert!(with(&|w| w.max_request_len = 1024), "a record as long as it covers");
        assert!(!with(&|w| w.max_request_len = 1025), "a longer record");
        assert!(!with(&|w| w.requests = 2), "another count of requests");
        assert!(!with(&|w| w.group = NamedGroup::MlKem1024), "another group: its key share is made");
        assert!(!with(&|w| w.suite = CipherSuite::Aes128GcmSha256), "another suite");
        assert!(!with(&|w| w.engine = Engine::Asymmetric), "another engine");
        assert!(!with(&|w| w.release = pqtlsn_wire::table::Release::Relayed), "another release order");
        assert!(!with(&|w| w.max_response_len = had.max_response_len + 1), "a response ceiling beyond its hello's");
        assert!(!with(&|w| w.wire_seat = Some(1)), "the seat holding the connection");
    }

    /// A URL's port reaches the request (Host `name:port`, RFC 9110 7.2) and so its template; the
    /// default one does not. The seat's grammar accepts both under the bare name. The same bytes as
    /// the escrow page's getTemplate (sol/apps/test/encode.test.mjs).
    #[test]
    fn a_non_default_port_is_in_the_host_header_and_the_seat_accepts_it() {
        for (url, host) in [
            ("https://api.example:8443/v1/x", "api.example:8443"),
            ("https://api.example/v1/x", "api.example"),
            ("https://api.example:443/v1/x", "api.example"),
        ] {
            let (req, private) = Request::get(url).unwrap().bytes().unwrap();
            assert_eq!(
                String::from_utf8(req.clone()).unwrap(),
                format!("GET /v1/x HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"),
                "{url}"
            );
            assert!(pqtlsn_tls::request::check_request(&req, &private, "api.example").is_ok(), "{url}");
        }
    }

    /// An IPv6 literal URL: bracketed in the URL and in the Host header, bare (in the one spelling
    /// `Ipv6Addr` prints) as the host the seat names and the connection dials; refused unbracketed,
    /// with a zone, or with a bad port. The seat's grammar accepts the request under that name.
    #[test]
    fn an_ipv6_literal_url_is_bracketed_in_the_host_header() {
        for (url, host, port, header) in [
            ("https://[2001:db8::1]/v1/x", "2001:db8::1", 443, "[2001:db8::1]"),
            ("https://[2001:DB8:0:0::1]:8443/v1/x", "2001:db8::1", 8443, "[2001:db8::1]:8443"),
            ("https://[::1]:443/v1/x", "::1", 443, "[::1]"),
        ] {
            let u = parse_https_url(url).unwrap();
            assert_eq!((u.host.as_str(), u.port, u.path.as_str(), u.host_header()), (host, port, "/v1/x", header.to_string()), "{url}");
            let (req, private) = Request::get(url).unwrap().bytes().unwrap();
            assert!(String::from_utf8(req.clone()).unwrap().starts_with(&format!("GET /v1/x HTTP/1.1\r\nHost: {header}\r\n")), "{url}");
            assert!(pqtlsn_tls::request::check_request(&req, &private, host).is_ok(), "{url}");
        }
        assert_eq!(parse_https_url("https://[::1]").unwrap().path, "/");
        for bad in [
            "https://2001:db8::1/",
            "https://[2001:db8::1/",
            "https://[2001:db8::1]x/",
            "https://[fe80::1%25eth0]/",
            "https://[not:an:ip]/",
            "https://[::1]:0/",
            "https://[::1]:65536/",
            "https://[]/",
        ] {
            assert!(parse_https_url(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_https_url("https://127.0.0.1:8443/").unwrap().host_header(), "127.0.0.1:8443");
    }

    /// The group probe checks the server's chain under the session's roots: a server under a
    /// private root passes with that root and is refused under the Mozilla roots.
    #[test]
    fn the_probe_handshake_verifies_under_the_session_roots() {
        let (pki, _) = common::server::pki_named("localhost");
        let root = pki.root_der.clone();
        let port = common::server::serve_forever(pki, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        let url = HttpsUrl { pin: vec![([127, 0, 0, 1], port).into()], ..parse_https_url(&format!("https://localhost:{port}/")).unwrap() };
        let (g, s) = (NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        assert!(clear_get(&url, g, s, &[]).is_err(), "a private root is not a Mozilla root");
        assert!(clear_get(&url, g, s, std::slice::from_ref(&root)).is_ok());
        assert_eq!(choose_group(&url, GroupChoice::Auto, SuiteChoice::Auto, &[root]).unwrap(), (g, s));
    }

    /// Audit N18: a server that speaks only MLKEM768 is reached by `auto`, after the two groups
    /// before it fail their probes, and `--group mlkem768` names it without a probe.
    #[test]
    fn auto_reaches_a_server_that_speaks_only_mlkem768() {
        let (pki, _) = common::server::pki_named("localhost");
        let root = pki.root_der.clone();
        let port = common::server::serve_forever(pki, NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        let url = HttpsUrl { pin: vec![([127, 0, 0, 1], port).into()], ..parse_https_url(&format!("https://localhost:{port}/")).unwrap() };
        let want = (NamedGroup::MlKem768, CipherSuite::ChaCha20Poly1305Sha256);
        assert_eq!(choose_group(&url, GroupChoice::Auto, SuiteChoice::Auto, std::slice::from_ref(&root)), Ok(want));
        assert!(choose_group(&url, GroupChoice::Pure, SuiteChoice::Auto, std::slice::from_ref(&root)).is_err(), "the server refuses MLKEM1024");
        assert_eq!(choose_group(&url, GroupChoice::Mlkem768, SuiteChoice::Chacha20, &[]), Ok(want));
    }

    /// Review K2: a URL with checked addresses is dialled at them, never by its name, so a name
    /// whose answers change after the check cannot redirect the connection.
    #[test]
    fn a_pinned_url_is_dialled_at_its_pin_and_never_resolved() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let named = parse_https_url(&format!("https://unresolvable.invalid:{}/", at.port())).unwrap();
        assert!(connect(&named).is_err(), "the name resolves nowhere");
        let pinned = HttpsUrl { pin: vec![at], ..named };
        let s = connect(&pinned).unwrap();
        assert_eq!(s.peer_addr().unwrap(), at);
        l.accept().unwrap();
    }

    /// The template is the request with its private values as holes, and its digest is what the
    /// seats' grammar check returns for it.
    #[test]
    fn the_template_holds_no_private_byte_and_its_digest_is_the_seats() {
        let r = Request {
            headers: vec!["Authorization: Bearer x".into()],
            redact_headers: vec!["Authorization".into()],
            ..Request::get("https://api.example.com/v1/price?symbol=DREGG").unwrap()
        };
        let (encoded, _) = r.template().unwrap();
        let (_, _, digest) = pqtlsn_tls::request::check_templates(&encoded, "api.example.com").unwrap();
        assert_eq!(digest, pqtlsn_tls::request::template_digest(&encoded));
        let (text, private) = pqtlsn_tls::request::decode_template(&encoded).unwrap();
        assert_eq!(private.len(), 1);
        assert!(text[private[0].clone()].iter().all(|&b| b == 0), "the redacted value is not in the template");
        let unnamed = Request { redact_headers: vec!["Cookie".into()], ..r };
        assert!(unnamed.bytes().is_err(), "a redacted header that is not sent");
    }

    /// A stranger sends exactly the template it read: a GET and a POST with headers come back as
    /// requests whose template is the one read; a template with a hole, for another host, or in a
    /// form this client never builds is refused.
    /// A list of requests: only the last says `Connection: close`, the seats' grammar takes the
    /// list, its digest is the list digest of its requests' templates, and a stranger reading the
    /// encoded list back sends the same bytes. A list to two servers, of none or of 33 is refused.
    #[test]
    fn a_list_of_requests_closes_on_its_last_and_reads_back_in_its_own_bytes() {
        let url = parse_https_url("https://api.example.com/").unwrap();
        let get = |path: &str| Request::get(&format!("https://api.example.com{path}")).unwrap();
        let list = [get("/a"), get("/b?x=1"), get("/c")];
        let sent = mpc_requests(&list).unwrap();
        let closes: Vec<bool> = sent.iter().map(|r| r.text.windows(17).any(|w| w == b"Connection: close")).collect();
        assert_eq!(closes, [false, false, true]);
        let (encoded, digests, digest) = Request::templates(&list).unwrap();
        let (_, _, checked) = pqtlsn_tls::request::check_templates(&encoded, "api.example.com").unwrap();
        assert_eq!((checked, digest), (pqtlsn_tls::request::requests_digest(&digests), pqtlsn_tls::request::list_digest(&sent)));
        let back = Request::of_templates(&url, &encoded).unwrap();
        assert_eq!(back.iter().map(|r| r.url.path.as_str()).collect::<Vec<_>>(), ["/a", "/b?x=1", "/c"]);
        assert_eq!(Request::templates(&back).unwrap().0, encoded);
        // One request is today's template.
        assert_eq!(Request::templates(&list[..1]).unwrap().0, list[0].template().unwrap().0);
        assert!(mpc_requests(&[get("/a"), Request::get("https://other.example.com/b").unwrap()]).is_err(), "two servers");
        assert!(mpc_requests(&[]).is_err());
        assert!(mpc_requests(&vec![get("/a"); 33]).is_err());
        assert!(url_list(&[]).is_err() && url_list(&vec!["https://a.example/".to_string(); 32]).is_ok());
    }

    #[test]
    fn a_template_read_from_the_chain_is_sent_in_its_own_bytes_or_refused() {
        let url = parse_https_url("https://api.example.com:8443/v1/price?symbol=DREGG").unwrap();
        let get = Request {
            headers: vec!["Accept-Language: en".into(), "X-Key: 1".into()],
            ..Request::get("https://api.example.com:8443/v1/price?symbol=DREGG").unwrap()
        };
        let post = Request { data: Some(vec![b'{'; 12_000]), url: HttpsUrl { path: "/v1/q".into(), ..url.clone() }, ..get.clone() };
        for r in [get.clone(), post, Request::get("https://api.example.com:8443/").unwrap()] {
            let (encoded, _) = r.template().unwrap();
            let back = Request::of_template(&url, &encoded).unwrap();
            assert_eq!(back.template().unwrap().0, encoded);
            assert_eq!((back.url.path, back.data), (r.url.path, r.data));
        }
        let held = Request { redact_headers: vec!["X-Key".into()], ..get };
        assert!(Request::of_template(&url, &held.template().unwrap().0).unwrap_err().contains("private"));
        let (encoded, _) = Request::get("https://other.example.com/").unwrap().template().unwrap();
        assert!(Request::of_template(&url, &encoded).is_err(), "another host");
        let bare = b"GET / HTTP/1.1\r\nHost: api.example.com:8443\r\nConnection: close\r\n\r\n";
        let encoded = pqtlsn_tls::request::encode_template(bare, &[]);
        assert!(Request::of_template(&url, &encoded).unwrap_err().contains("same bytes"), "not this client's form");
    }

    /// `--header @FILE` is the file's one line, its line ending dropped; the value it carries is
    /// sent and, redacted, is a hole in the template like a header typed on the command line.
    #[test]
    fn a_header_from_a_file_is_its_one_line_and_redacts_like_a_typed_one() {
        let dir = std::env::temp_dir().join(format!("pqtlsn-header-arg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (one, two, bare) = (dir.join("one"), dir.join("two"), dir.join("bare"));
        std::fs::write(&one, "Authorization: Bearer s3cr3t-from-file\r\n").unwrap();
        std::fs::write(&two, "Authorization: Bearer a\nCookie: b\n").unwrap();
        std::fs::write(&bare, "s3cr3t-from-file\n").unwrap();
        let h = header_arg(&format!("@{}", one.display())).unwrap();
        assert_eq!(h, "Authorization: Bearer s3cr3t-from-file");
        assert_eq!(header_arg("X-Plain: @not-a-file").unwrap(), "X-Plain: @not-a-file", "only a leading @ names a file");
        assert!(header_arg(&format!("@{}", two.display())).is_err(), "two headers in one file");
        assert!(header_arg(&format!("@{}", bare.display())).is_err(), "a bare value, not a header line");
        assert!(header_arg(&format!("@{}", dir.join("absent").display())).is_err());
        let r =
            Request { headers: vec![h], redact_headers: vec!["Authorization".into()], ..Request::get("https://api.example.com/v1/models").unwrap() };
        let (bytes, private) = r.bytes().unwrap();
        assert_eq!(&bytes[private[0].clone()], b"Bearer s3cr3t-from-file");
        let (text, _) = pqtlsn_tls::request::decode_template(&r.template().unwrap().0).unwrap();
        assert!(!text.windows(6).any(|w| w == b"s3cr3t"), "the file's secret is not in the template");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The resumption engine with the notary in this process is refused before anything is dialed.
    #[test]
    fn resumption_in_process_is_refused() {
        let o = Options { engine: Engine::Resumption, group: GroupChoice::Pure, suite: SuiteChoice::Chacha20, ..Options::default() };
        let e = notarize(&[Request::get("https://unresolvable.invalid/").unwrap()], Notary::InProcess, &o).err().unwrap();
        assert!(e.contains("another process"), "{e}");
    }
}
