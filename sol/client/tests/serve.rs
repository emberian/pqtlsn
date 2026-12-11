//! `pqtlsn-sol serve`: commands one a line on standard input, each answered by what it prints and
//! then one status line, through one process whose connection to an endpoint outlives the command
//! that opened it (what `pqtlsn prove` runs a request's commands through).

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

/// An endpoint that answers every call `{"value": null}` on whatever connection it comes; returns
/// `(connections, calls)` once nothing more comes for a second.
fn null_endpoint() -> (String, std::thread::JoinHandle<(usize, usize)>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":null}}"#;
        let answer = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let (mut conns, mut calls) = (0, 0);
        l.set_nonblocking(true).unwrap();
        let mut idle = std::time::Instant::now();
        let mut open: Vec<(std::net::TcpStream, Vec<u8>)> = Vec::new();
        while idle.elapsed() < Duration::from_secs(1) {
            if let Ok((s, _)) = l.accept() {
                s.set_nonblocking(true).unwrap();
                open.push((s, Vec::new()));
                conns += 1;
                idle = std::time::Instant::now();
            }
            for (s, buf) in &mut open {
                let mut b = [0u8; 4096];
                if let Ok(n) = s.read(&mut b) {
                    buf.extend_from_slice(&b[..n]);
                }
                let text = String::from_utf8_lossy(buf).into_owned();
                let Some(h) = text.find("\r\n\r\n") else { continue };
                let len: usize =
                    text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap();
                if buf.len() >= h + 4 + len {
                    buf.drain(..h + 4 + len);
                    s.write_all(answer.as_bytes()).unwrap();
                    calls += 1;
                    idle = std::time::Instant::now();
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        (conns, calls)
    });
    (url, server)
}

#[test]
fn serve_runs_commands_one_a_line_on_one_connection() {
    let (url, server) = null_endpoint();
    let out = std::env::temp_dir().join(format!("pqtlsn-sol-serve-{}", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqtlsn-sol"))
        .args(["serve", "--rpc", &url, "--program", "11111111111111111111111111111111"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    // Until a command's status line: what it printed, and the status line.
    let mut ask = |line: &str| -> (Vec<String>, String) {
        writeln!(stdin, "{line}").unwrap();
        let mut printed = Vec::new();
        loop {
            let l = lines.next().expect("serve ended").unwrap();
            if l.starts_with("pqtlsn-sol serve: ") {
                return (printed, l);
            }
            printed.push(l);
        }
    };
    let req = "\"--request\",\"4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi\"";
    // Two commands that each read the request (and find none), on the one connection serve keeps.
    assert_eq!(ask(&format!("[\"show\",{req}]")).1, "pqtlsn-sol serve: error 1");
    assert_eq!(ask(&format!("[\"show\",{req}]")).1, "pqtlsn-sol serve: error 1");
    // A command that succeeds, with what it prints; options given to serve come before its own.
    let owner = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
    let (printed, status) = ask(&format!("[\"local-accounts\",\"--out\",\"{}\",\"--owner\",\"{owner}\"]", out.display()));
    assert_eq!(status, "pqtlsn-sol serve: ok");
    assert!(!printed.is_empty() && printed.iter().all(|l| l.starts_with("--account ")), "{printed:?}");
    // `[]` runs nothing: how a client learns serve is there.
    assert_eq!(ask("[]"), (Vec::new(), "pqtlsn-sol serve: ok".to_string()));
    // Lines serve refuses, after which it serves on.
    assert_eq!(ask("not json").1, "pqtlsn-sol serve: error 2");
    assert_eq!(ask("[\"serve\"]").1, "pqtlsn-sol serve: error 2");
    assert_eq!(ask(&format!("[\"show\",{req},\"--cluster\",\"devnet\"]")).1, "pqtlsn-sol serve: error 2");
    assert_eq!(ask(&format!("[\"show\",{req}]")).1, "pqtlsn-sol serve: error 1");
    drop(stdin);
    assert!(child.wait().unwrap().success(), "serve ends with its input");
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(err.contains("error: "), "each failure says why on standard error: {err}");
    let (conns, calls) = server.join().unwrap();
    assert_eq!((conns, calls), (1, 3), "three commands' reads on one connection");
    let _ = std::fs::remove_dir_all(&out);
}
