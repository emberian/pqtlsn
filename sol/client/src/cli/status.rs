//! `pqtlsn-sol status`: one look at a deployment (`crate::status`), or `--watch` for a look every
//! `--every-s` that runs the operator's `--on-change` command when the verdict changes.
//!
//! Exit status: 0 healthy, 1 a warning, 2 failing (a usage error is clap's 2 too, before any look).

use crate::ctx::{Ctx, Global};
use crate::out::Out;
use crate::profile::Res;
use crate::status::{self, Level, Opts, Report};
use std::io::Write;
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub struct Args {
    /// Look again every `--every-s` seconds until stopped, printing one line (one JSON object with
    /// `--json`) a look.
    #[arg(long)]
    pub watch: bool,
    /// Seconds between two looks of `--watch`.
    #[arg(long, default_value_t = 300, requires = "watch", value_parser = clap::value_parser!(u64).range(10..))]
    pub every_s: u64,
    /// With `--watch`: a command run by `sh -c` (`cmd /C` on Windows) when the verdict changes (and at the first look
    /// if it is not healthy), the look's JSON on its stdin and `PQTLSN_STATUS_VERDICT`,
    /// `PQTLSN_STATUS_PREVIOUS` and `PQTLSN_STATUS_SUMMARY` (one line a finding) in its
    /// environment. `sol/ops/notify.sh` sends it to an ntfy topic or a webhook you name.
    #[arg(long, requires = "watch", value_name = "COMMAND")]
    pub on_change: Option<String>,
    /// Do not dial the seats' endpoints.
    #[arg(long)]
    pub no_probe: bool,
    /// Do not read the seats' newest transactions (one `getSignaturesForAddress` and up to five
    /// `getTransaction` a seat).
    #[arg(long)]
    pub no_history: bool,
    /// Override `[status] stuck_slots`.
    #[arg(long)]
    pub stuck_slots: Option<u64>,
}

fn look(ctx: &Ctx, a: &Args) -> Report {
    let mut w = ctx.profile.status.clone().unwrap_or_default();
    if a.stuck_slots.is_some() {
        w.stuck_slots = a.stuck_slots;
    }
    status::gather(ctx, &w, &Opts { probe: !a.no_probe, history: !a.no_history, ..Opts::default() })
}

pub fn run(g: &Global, a: Args, out: &mut Out) -> Res<()> {
    let ctx = Ctx::load(g)?;
    if !a.watch {
        let r = look(&ctx, &a);
        for l in r.prose() {
            out.line(l);
        }
        if let serde_json::Value::Object(m) = r.json() {
            for (k, v) in m {
                out.set(&k, v);
            }
        }
        out.exit_code(r.verdict().exit());
        return Ok(());
    }
    let mut previous: Option<Level> = None;
    loop {
        let start = Instant::now();
        let r = look(&ctx, &a);
        let v = r.verdict();
        if out.json() {
            println!("{}", r.json());
        } else {
            let first = r.summary().into_iter().next().unwrap_or_default();
            println!("{}  {}  {}  {first}", crate::out::iso_date(u64::try_from(r.now.unix).unwrap_or(0)), r.profile, v.name().to_uppercase());
        }
        let changed = previous.map_or(v != Level::Ok, |p| p != v);
        if changed {
            if let Some(cmd) = &a.on_change {
                if let Err(e) = notify(cmd, &r, previous) {
                    out.note(format!("--on-change: {e}"));
                }
            }
        }
        previous = Some(v);
        if let Some(rest) = Duration::from_secs(a.every_s).checked_sub(start.elapsed()) {
            std::thread::sleep(rest);
        }
    }
}

/// How long `--on-change`'s command may run.
pub const ON_CHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Run `cmd` by the system's shell (`sh -c`; `cmd /C` on Windows) with the look's JSON on its
/// stdin; waited for up to [`ON_CHANGE_TIMEOUT`], then left (its exit is reported, never retried).
pub fn notify(cmd: &str, r: &Report, previous: Option<Level>) -> Res<()> {
    let (shell, flag) = if cfg!(windows) { ("cmd", "/C") } else { ("sh", "-c") };
    let mut child = std::process::Command::new(shell)
        .arg(flag)
        .arg(cmd)
        .env("PQTLSN_STATUS_VERDICT", r.verdict().name())
        .env("PQTLSN_STATUS_PREVIOUS", previous.map_or("none", Level::name))
        .env("PQTLSN_STATUS_SUMMARY", r.summary().join("\n"))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{shell} {flag} {cmd}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(r.json().to_string().as_bytes());
    }
    let start = Instant::now();
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(s) if s.success() => return Ok(()),
            Some(s) => return Err(format!("`{cmd}` exited {s}")),
            None if start.elapsed() > ON_CHANGE_TIMEOUT => {
                return Err(format!("`{cmd}` still running after {} s; left running", ON_CHANGE_TIMEOUT.as_secs()))
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}
