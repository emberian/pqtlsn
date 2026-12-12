//! What a command prints, and how it exits.
//!
//! Without `--json`: prose on stdout, one result per line, addresses never followed by punctuation;
//! progress (each landed transaction, each phase) on stderr. With `--json`: exactly one JSON object
//! on stdout, written when the command ends, nothing else there; on failure that object is
//! `{"error": "<why>"}` (with whatever fields the command had set before it failed). The exit status
//! is 0 on success, 1 on any failure (a keeper loop with one failed entry included), 2 on a usage
//! error (clap's).

use serde_json::{Map, Value};
use std::process::ExitCode;

/// The output of one command.
#[derive(Debug, Default)]
pub struct Out {
    json: bool,
    fields: Map<String, Value>,
    /// Set by an entry of a loop that failed while the loop went on.
    failed: bool,
    /// The exit status of a command that succeeded but reports a level (`status`: 1 a warning, 2
    /// failing).
    exit: Option<u8>,
    notes: Notes,
}

/// Where progress goes when not to stderr: a bridge job's log, which its page reads.
#[derive(Clone, Default)]
struct Notes(Option<Sink>);

/// Where a captured output's progress lines go.
pub type Sink = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

impl std::fmt::Debug for Notes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Notes(sink)" } else { "Notes(stderr)" })
    }
}

impl Out {
    #[must_use]
    pub fn new(json: bool) -> Self {
        Self { json, ..Self::default() }
    }

    /// An output whose progress goes to `sink` and which prints nothing (a job run in a server,
    /// which reports through its own channel).
    #[must_use]
    pub fn captured(sink: Sink) -> Self {
        Self { json: true, notes: Notes(Some(sink)), ..Self::default() }
    }

    #[must_use]
    pub const fn json(&self) -> bool {
        self.json
    }

    /// A line of the result (stdout, prose mode only).
    pub fn line(&self, s: impl AsRef<str>) {
        if !self.json {
            println!("{}", s.as_ref());
        }
    }

    /// Progress (stderr, both modes): what is happening, not the result.
    pub fn note(&self, s: impl AsRef<str>) {
        match &self.notes.0 {
            Some(sink) => sink(s.as_ref()),
            None => eprintln!("{}", s.as_ref()),
        }
    }

    /// A field of the JSON object (ignored in prose mode, where `line` says it).
    pub fn set(&mut self, key: &str, v: impl Into<Value>) {
        self.fields.insert(key.to_string(), v.into());
    }

    /// A field set so far.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&Value> {
        self.fields.get(key)
    }

    /// Append to the array field `key` (a keeper's per-entry rows, the transactions landed).
    pub fn push(&mut self, key: &str, v: impl Into<Value>) {
        match self.fields.entry(key.to_string()).or_insert_with(|| Value::Array(Vec::new())) {
            Value::Array(a) => a.push(v.into()),
            other => *other = Value::Array(vec![v.into()]),
        }
    }

    /// Exit `code` when the command succeeds (`status`'s verdict: 0, 1 or 2).
    pub fn exit_code(&mut self, code: u8) {
        self.exit = Some(code);
    }

    /// An entry of a loop failed; the command goes on but exits 1.
    pub fn entry_failed(&mut self) {
        self.failed = true;
    }

    /// Print the result and give the exit status.
    #[must_use]
    pub fn finish(mut self, r: Result<(), String>) -> ExitCode {
        let failed = self.failed || r.is_err();
        if let Err(e) = &r {
            if !self.json {
                eprintln!("error: {e}");
            }
            self.fields.insert("error".into(), Value::String(e.clone()));
        } else if self.failed {
            self.fields.insert("error".into(), Value::String("an entry failed (see its row)".into()));
            if !self.json {
                eprintln!("error: an entry failed (see above)");
            }
        }
        if self.json {
            println!("{}", Value::Object(self.fields));
        }
        if failed {
            ExitCode::from(1)
        } else {
            ExitCode::from(self.exit.unwrap_or(0))
        }
    }
}

/// An address as printed: base58, nothing around it.
#[must_use]
pub fn b58(a: &[u8; 32]) -> String {
    pqtlsn_sol_seat::chain::base58(a)
}

/// DREGG base units (6 decimals) as DREGG, without trailing zeros: `315` for 315,000,000.
#[must_use]
pub fn dregg(units: u64) -> String {
    let whole = units / 1_000_000;
    let frac = units % 1_000_000;
    let w = whole.to_string().as_bytes().rchunks(3).rev().map(|c| std::str::from_utf8(c).expect("digits")).collect::<Vec<_>>().join(",");
    if frac == 0 {
        w
    } else {
        format!("{w}.{}", format!("{frac:06}").trim_end_matches('0'))
    }
}

/// An amount of DREGG as a person writes it (`315`, `1.5`, `0.000001`, `1,000`) in base units; more
/// than 6 decimals, commas anywhere but between thousands (`1,5` is not 15), or a value past `u64`,
/// is refused (a clap value parser).
pub fn parse_dregg(s: &str) -> Result<u64, String> {
    let (grouped, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    let mut groups = grouped.split(',');
    let first = groups.next().unwrap_or("");
    let thousands = groups.all(|g| g.len() == 3 && digits(g)) && (!grouped.contains(',') || first.len() <= 3);
    if !digits(first) || !thousands || !(frac.is_empty() || digits(frac)) || frac.len() > 6 {
        return Err(format!("{s}: an amount of DREGG (digits, commas only between thousands, at most 6 decimals: 315, 1,000, 1.5)"));
    }
    let whole = grouped.replace(',', "");
    let w: u64 = whole.parse().map_err(|_| format!("{s}: too large"))?;
    let f: u64 = format!("{frac:0<6}").parse().map_err(|_| format!("{s}: an amount of DREGG"))?;
    w.checked_mul(1_000_000).and_then(|x| x.checked_add(f)).ok_or_else(|| format!("{s}: too large"))
}

/// A Unix time as `2026-12-11T07:23:34Z` (UTC): the notary's one formatter.
pub use pqtlsn_cli::iso_date;

#[cfg(test)]
mod tests {
    #[test]
    fn dregg_amounts_read_back() {
        for v in [0, 1, 315_000_000, 1_500_000, 1_000_000_000_000] {
            assert_eq!(super::parse_dregg(&super::dregg(v)), Ok(v));
        }
        assert!(super::parse_dregg("1.0000001").is_err());
        assert!(super::parse_dregg("-1").is_err());
        assert!(super::parse_dregg("1e3").is_err());
        // Audit #26: a comma is a thousands separator or a typo, never dropped.
        assert_eq!(super::parse_dregg("1,000,000.5"), Ok(1_000_000_500_000));
        for typo in ["1,5", "1,", ",1", "1,,000", "1000,000", "1,0000", "1.5,0", "."] {
            assert!(super::parse_dregg(typo).is_err(), "{typo}");
        }
    }

    #[test]
    fn dregg_amounts() {
        assert_eq!(super::dregg(315_000_000), "315");
        assert_eq!(super::dregg(1_000_000_000_000), "1,000,000");
        assert_eq!(super::dregg(1_500_000), "1.5");
        assert_eq!(super::dregg(1), "0.000001");
    }
}
