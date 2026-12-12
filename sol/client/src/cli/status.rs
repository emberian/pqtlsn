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

/// The system's shell running `cmd`. On Windows cmd.exe parses its own command line, not by the C
/// runtime's quoting rules the standard library would apply to an argument (a `"` would reach it
/// as `\"`): the command goes in raw, inside the one pair of quotes `/S` strips.
fn shell(cmd: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        let mut c = std::process::Command::new("cmd");
        c.args(["/D", "/S", "/C"]);
        std::os::windows::process::CommandExt::raw_arg(&mut c, format!("\"{cmd}\""));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// How long `--on-change`'s command may run.
pub const ON_CHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Run `cmd` by the system's shell (`sh -c`; `cmd /D /S /C` on Windows, the command handed to it
/// verbatim) with the look's JSON on its stdin; waited for up to [`ON_CHANGE_TIMEOUT`], then left
/// (its exit is reported, never retried).
pub fn notify(cmd: &str, r: &Report, previous: Option<Level>) -> Res<()> {
    let mut shell = shell(cmd);
    let mut child = shell
        .env("PQTLSN_STATUS_VERDICT", r.verdict().name())
        .env("PQTLSN_STATUS_PREVIOUS", previous.map_or("none", Level::name))
        .env("PQTLSN_STATUS_SUMMARY", r.summary().join("\n"))
        .stdin(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{:?} {cmd}: {e}", shell.get_program()))?;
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

#[cfg(test)]
mod tests {
    use super::notify;
    use crate::status::{Finding, Level, Now, Report};
    use serde_json::{json, Value};

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            profile: "t".into(),
            now: Now { slot: 7, unix: 1_796_973_814, slot_ms: 400 },
            seats: vec![],
            collateral: json!(null),
            wallets: vec![],
            requests: json!(null),
            daemons: vec![],
            findings,
        }
    }

    /// `--on-change` runs its command by the system's shell (cmd.exe on Windows) with the verdict in
    /// its environment and the look on its stdin, the command reaching the shell as written: quotes
    /// and all, into a path with spaces. A command that fails is reported.
    #[test]
    fn on_change_runs_the_command_as_written_with_the_verdict_and_the_look() {
        let d = std::env::temp_dir().join(format!("pqtlsn on change {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let out = d.join("the look.json");
        let cmd = if cfg!(windows) {
            format!("(echo %PQTLSN_STATUS_VERDICT% %PQTLSN_STATUS_PREVIOUS%& more) > \"{}\"", out.display())
        } else {
            format!("(echo \"$PQTLSN_STATUS_VERDICT $PQTLSN_STATUS_PREVIOUS\"; cat) > '{}'", out.display())
        };
        let r = report(vec![Finding { level: Level::Warn, code: "wallet_low", subject: "wallet w".into(), detail: "low".into() }]);
        notify(&cmd, &r, Some(Level::Ok)).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        let (first, rest) = text.split_once('\n').unwrap_or_else(|| panic!("{text:?}"));
        assert_eq!(first.trim(), "warning ok");
        let look: Value = serde_json::from_str(rest.trim()).unwrap_or_else(|e| panic!("{e}: {rest:?}"));
        assert_eq!((look["verdict"].as_str(), look["profile"].as_str()), (Some("warning"), Some("t")));
        let e = notify("exit 3", &r, None).unwrap_err();
        assert!(e.contains("exit 3") && e.contains("exited"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
