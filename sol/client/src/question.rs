//! A question as people write it and read it back: a JSON pointer and a value type become a query
//! (`pqtlsn_sol_extract::Query`), and a query or an encoded request template becomes the words a
//! party reads before it signs (`/result/unixtime as number`, `GET https://host/path`).

use crate::profile::Res;
use pqtlsn_sol_extract::{Query, Seg, TYPE_BOOL, TYPE_NUMBER, TYPE_RAW, TYPE_STRING};

/// The kind of value a query extracts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ValueType {
    #[default]
    Number,
    String,
    Bool,
    /// The value's bytes as they stand in the body, whatever their JSON kind.
    Raw,
}

impl ValueType {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Number => TYPE_NUMBER,
            Self::String => TYPE_STRING,
            Self::Bool => TYPE_BOOL,
            Self::Raw => TYPE_RAW,
        }
    }
}

/// What a query asks of a JSON response: options shared by every command that writes one.
#[derive(clap::Args, Clone, Debug)]
pub struct QueryArgs {
    /// The value's JSON pointer, starting with `/` (`/result/unixtime`; `/` alone is the whole
    /// body, which must then be a scalar). A segment of digits selects an array element.
    #[arg(long)]
    pub pointer: String,
    /// The JSON kind the value must have. Default: where the command probes the server before it
    /// creates the request (`ask`, `request create`), the kind the probe's answer holds at the
    /// pointer (said; number where it holds none); elsewhere number.
    #[arg(long = "type", value_enum)]
    pub value_type: Option<ValueType>,
    /// The response's media type must start with this.
    #[arg(long, default_value = "application/json")]
    pub content_type: String,
    /// The most response body bytes the query reads.
    #[arg(long, default_value_t = 1 << 16)]
    pub max_body: u32,
    /// Take a response with no `Date` header (by default the server's `Date` is required, and it is
    /// what every reader checks the reading's age by).
    #[arg(long)]
    pub no_require_date: bool,
}

impl QueryArgs {
    pub fn query(&self) -> Res<Query> {
        pointer_query(&self.pointer, self.kind().code(), &self.content_type, self.max_body, !self.no_require_date)
    }

    /// The kind `--type` names, number if none.
    #[must_use]
    pub fn kind(&self) -> ValueType {
        self.value_type.unwrap_or_default()
    }
}

/// The query of a JSON pointer. A pointer must start with `/`: `result/unixtime` is refused (and
/// the `/result/unixtime` it most likely means is named), never read as something else.
pub fn pointer_query(pointer: &str, ty: u8, content_type: &str, max_body: u32, require_date: bool) -> Res<Query> {
    let Some(rest) = pointer.strip_prefix('/') else {
        return Err(format!("--pointer {pointer}: a JSON pointer starts with / (/{pointer}?)"));
    };
    let parts: Vec<&str> = if rest.is_empty() { Vec::new() } else { rest.split('/').collect() };
    if parts.iter().any(|p| p.is_empty()) {
        return Err(format!("--pointer {pointer}: an empty segment (two / in a row, or one at the end)"));
    }
    // RFC 6901's escapes: `~1` is `/`, `~0` is `~`.
    let keys: Vec<String> = parts.iter().map(|p| p.replace("~1", "/").replace("~0", "~")).collect();
    let segs: Vec<Seg<'_>> = keys.iter().map(|p| p.parse::<u32>().map_or(Seg::Key(p.as_bytes()), Seg::Index)).collect();
    Query::json(content_type.as_bytes(), &segs, ty, max_body, require_date).map_err(|e| {
        format!(
            "--pointer {pointer} --content-type {content_type}: not a query the extractor takes ({e:?}): at most {} segments and {} bytes of keys, a media type of at most {} bytes",
            pqtlsn_sol_extract::MAX_SEGS,
            pqtlsn_sol_extract::MAX_PATH,
            pqtlsn_sol_extract::MAX_CTYPE
        )
    })
}

/// The query encoded in `bytes`, described (`crate::cli::show::describe_query`); an undecodable one
/// is shown as such.
#[must_use]
pub fn describe_query_bytes(bytes: &[u8]) -> String {
    Query::decode(bytes).map_or_else(|e| format!("(not a query this client reads: {e:?})"), |q| crate::cli::show::describe_query(&q))
}

/// The request line of an encoded template (`pqtlsn_tls::request::encode_template`: length u32 BE,
/// the request with its private bytes as holes, the private ranges): method and target.
#[must_use]
pub fn request_line(template: &[u8]) -> Option<(String, String)> {
    let n = u32::from_be_bytes(template.get(..4)?.try_into().ok()?) as usize;
    let text = template.get(4..4 + n)?;
    let line = text.split(|&b| b == b'\r').next()?;
    let mut w = line.split(|&b| b == b' ');
    let (method, target) = (w.next()?, w.next()?);
    Some((String::from_utf8_lossy(method).into_owned(), String::from_utf8_lossy(target).into_owned()))
}

/// A template's request as a reader names it: `GET https://<name><target>`.
#[must_use]
pub fn describe_template(name: &[u8], template: &[u8]) -> Option<String> {
    let (method, target) = request_line(template)?;
    Some(format!("{method} https://{}{target}", String::from_utf8_lossy(name)))
}

/// The URL of a GET template under server `name`; any other method is refused (a keeper that
/// rebuilds the request from its URL can rebuild only a GET).
pub fn get_url(name: &[u8], template: &[u8]) -> Res<String> {
    let (method, target) = request_line(template).ok_or("the template is not an encoded request")?;
    if method != "GET" {
        return Err(format!("the template is a {method}: a keeper rebuilds GET requests only"));
    }
    Ok(format!("https://{}{target}", String::from_utf8_lossy(name)))
}

/// What a party agrees to send the server: `--header` and `--data`, beside a URL.
#[derive(clap::Args, Clone, Debug, Default)]
pub struct RequestArgs {
    /// An extra request header, `Name: value`, or `@FILE` for a file holding that one line (a
    /// credential then stays off the command line); repeat for more.
    #[arg(long = "header", value_parser = pqtlsn_cli::notarize::header_arg)]
    pub headers: Vec<String>,
    /// POST this file's bytes as the body (without it the request is a GET).
    #[arg(long)]
    pub data: Option<std::path::PathBuf>,
    /// Connect to this address (`IP:PORT`) instead of resolving the URL's host; repeat for more,
    /// tried in order. The server's name is still the URL's: its SNI, its certificate's name and
    /// the `Host` header, which the seat checks and the request's template carries.
    #[arg(long = "connect-to", value_name = "IP:PORT")]
    pub connect_to: Vec<std::net::SocketAddr>,
}

impl RequestArgs {
    pub fn body(&self) -> Res<Option<Vec<u8>>> {
        self.data.as_ref().map(|p| std::fs::read(p).map_err(|e| format!("--data {}: {e}", p.display()))).transpose()
    }

    /// The requests to `urls` (each a URL, or `@FILE` of them one a line: 1 to 32 on one server),
    /// each with these headers and body, the values of the `redact` headers private.
    pub fn requests(&self, urls: &[String], redact: &[String]) -> Res<Vec<pqtlsn_cli::notarize::Request>> {
        let body = self.body()?;
        pqtlsn_cli::notarize::url_list(urls)?
            .iter()
            .map(|u| {
                let mut r = pqtlsn_cli::notarize::Request::get(u)?;
                r.headers.clone_from(&self.headers);
                r.redact_headers = redact.to_vec();
                r.data.clone_from(&body);
                r.url.pin.clone_from(&self.connect_to);
                Ok(r)
            })
            .collect()
    }

    /// The encoded template of a request to `url` with these headers and body.
    pub fn template(&self, url: &str) -> Res<Vec<u8>> {
        let mut r = pqtlsn_cli::notarize::Request::get(url)?;
        r.headers.clone_from(&self.headers);
        r.data = self.body()?;
        Ok(r.template()?.0)
    }
}

/// The host of an `https://` URL.
pub fn host_of(url: &str) -> Res<String> {
    Ok(pqtlsn_cli::notarize::parse_https_url(url)?.host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pointer_without_its_leading_slash_is_refused_and_the_fix_named() {
        let e = pointer_query("result/unixtime", TYPE_NUMBER, "application/json", 1 << 16, true).unwrap_err();
        assert!(e.contains("/result/unixtime?"), "{e}");
        assert!(pointer_query("/result//x", TYPE_NUMBER, "application/json", 1 << 16, true).is_err());
    }

    #[test]
    fn a_query_reads_back_as_written() {
        let q = pointer_query("/result/0/unixtime", TYPE_NUMBER, "application/json", 1 << 16, true).unwrap();
        assert_eq!(describe_query_bytes(&q.encode()), "/result/0/unixtime as number of application/json, Date required");
        let root = pointer_query("/", TYPE_STRING, "application/json", 4096, false).unwrap();
        assert_eq!(describe_query_bytes(&root.encode()), "/ as string of application/json");
        let slash = pointer_query("/a~1b", TYPE_STRING, "application/json", 4096, false).unwrap();
        assert_eq!(describe_query_bytes(&slash.encode()), "/a~1b as string of application/json");
    }

    #[test]
    fn a_templates_request_line_is_its_method_and_target() {
        let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
        let t = [&(text.len() as u32).to_be_bytes()[..], text, &[0; 4]].concat();
        assert_eq!(describe_template(b"api.example.com", &t).unwrap(), "GET https://api.example.com/v1/price?symbol=DREGG");
        assert_eq!(get_url(b"api.example.com", &t).unwrap(), "https://api.example.com/v1/price?symbol=DREGG");
        let post = b"POST /x HTTP/1.1\r\n\r\n";
        assert!(get_url(b"h", &[&(post.len() as u32).to_be_bytes()[..], post, &[0; 4]].concat()).is_err());
    }
}
