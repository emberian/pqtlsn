//! `pqtlsn-sol` as a user runs it, where no cluster is needed to tell: what it refuses before it
//! signs or reads anything.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// A profile whose one RPC endpoint is a closed port: any chain read fails with a connection
/// error, so a refusal that names something else came before the chain.
fn profile(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let zero = "11111111111111111111111111111111";
    let p = dir.join("profiles.toml");
    std::fs::write(
        &p,
        format!(
            "default = \"t\"\n[t]\ncluster = \"local\"\nrpc = [\"http://127.0.0.1:9\"]\ngenesis = \"{zero}\"\ncommitment = \"confirmed\"\n\
             mint = \"{zero}\"\nbuilder = \"{zero}\"\nprograms = {{ base = \"{zero}\" }}\n"
        ),
    )
    .unwrap();
    p
}

/// `pqtlsn-sol [--yes] request create …` with stdin not a terminal.
fn request_create(profiles: &PathBuf, yes: bool) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqtlsn-sol"));
    if yes {
        c.arg("--yes");
    }
    c.arg("--profiles").arg(profiles);
    c.args(["request", "create", "https://example.com/x", "--pointer", "/a", "--type", "number", "--seat", "11111111111111111111111111111111"]);
    c.stdin(Stdio::null()).output().unwrap()
}

/// Audit C2: `request create` publishes the response as `ask` does, so it asks first: with no
/// terminal and no `--yes` it refuses before it reads the chain; `--yes` agrees and it goes on.
#[test]
fn request_create_asks_before_it_publishes_a_response() {
    let p = profile("c2");
    let refused = request_create(&p, false);
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(err.contains("becomes public on-chain") && err.contains("pass --yes"), "{err}");
    let agreed = request_create(&p, true);
    let err = String::from_utf8_lossy(&agreed.stderr);
    assert!(err.contains("y (--yes)") && !err.contains("pass --yes"), "{err}");
}

/// Audit #29: `--rounds 0` asks for no work, and a keeper given it does none: the command line
/// refuses it before it loads the profile or reads the chain.
#[test]
fn zero_rounds_is_a_usage_error() {
    let p = profile("rounds");
    for keeper in [&["prover", "run"][..], &["lockfile", "watch"], &["feeds", "keep"], &["sentry", "keep"]] {
        let o = Command::new(env!("CARGO_BIN_EXE_pqtlsn-sol"))
            .arg("--profiles")
            .arg(&p)
            .args(keeper)
            .args(["--rounds", "0"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(2), "{keeper:?}: {err}");
        assert!(err.contains("--rounds"), "{keeper:?}: {err}");
    }
}

/// Each request of a pool request's template list is one request record at most
/// (`MAX_REQUEST_RECORD`, what `CreateRequest` reads from its template buffer): a longer one is
/// refused before the chain is read or anything is signed.
#[test]
fn a_pool_template_over_one_request_record_is_refused_before_the_chain() {
    let p = profile("big");
    let body = p.with_file_name("body.json");
    std::fs::write(&body, vec![b'x'; 17_000]).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_pqtlsn-sol"))
        .arg("--yes")
        .arg("--profiles")
        .arg(&p)
        .args([
            "request",
            "create",
            "https://example.com/x",
            "--pointer",
            "/a",
            "--type",
            "number",
            "--pool",
            "--seat",
            "11111111111111111111111111111111",
        ])
        .arg("--data")
        .arg(&body)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("request 1 is ") && err.contains("over the 16383 B of one request record"), "{err}");
}
