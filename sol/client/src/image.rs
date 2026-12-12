//! What one trust domain runs: the seat image's description (`/etc/pqtlsn-sol/image.toml`, in the
//! measured initrd beside the profiles file) and the session pool its identities share.
//!
//! ```toml
//! max_sessions = 4             # sessions at once, every identity of the image together
//! memory_budget_mb = 5376      # memory those sessions are admitted for, together
//! max_prepared = 1             # of those, sessions prepared ahead and not yet bound (default 0)
//!
//! [[deployment]]
//! profile = "devnet"           # a profile of profiles.toml with an attested seat entry `attested`
//! identities = 1               # seat identities of it at once (default 1)
//!
//! [[deployment]]
//! profile = "mainnet"
//! identities = 2
//! ```
//!
//! Each identity is one `pqtlsn-sol seat run attested` process (`--identity <profile>/<k>`), which
//! `pqtlsn-sol seat supervise` starts, and starts again with a fresh key when one ends
//! (`cli/seat/supervise.rs`). Identity `k` of a deployment listens on its seat entry's port plus `k`,
//! advertises the host's endpoint hint for that deployment with its port plus `k`, and keeps its
//! journals in `<journal_dir>/<profile>/` (so a successor releases what a predecessor of the same
//! deployment endorsed and could not release, and never another cluster's).
//!
//! Every identity's sessions are admitted twice: under its own daemon's `max_sessions` and
//! `memory_budget_mb`, and under the image's [`Pool`], which every identity of the TD shares.

use crate::profile::{Profile, Profiles, Res};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::{Path, PathBuf};

/// Where the image's description is, in the image.
pub const IMAGE_FILE: &str = "/etc/pqtlsn-sol/image.toml";
/// The seat entry each deployment's identities run.
pub const SEAT: &str = "attested";
/// Where the shared session pool's lock files are (in guest memory: the initrd's root).
pub const POOL_DIR: &str = "/run/pqtlsn-seat/pool";
/// The most identities of one deployment at once.
pub const MAX_IDENTITIES: u16 = 8;

/// How an identity's process ends, for its supervisor: its key serves no more (it signed its last
/// endorsement, or its expiry is `attested_seat::expiry_margin_slots` away) and every session it
/// admitted has ended (`attested_seat::Seat::end_with_the_key`). A successor with a fresh key takes
/// its place at once.
pub const EXIT_KEY_SPENT: i32 = 10;
/// The host's input names no identity of this deployment: the host does not run it this boot.
pub const EXIT_NOT_RUN: i32 = 11;

/// The image's description.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Image {
    /// Sessions at once, across every identity of the image.
    pub max_sessions: u32,
    /// The memory (MiB) the sessions of every identity together are admitted for: the VM's memory,
    /// less the kernel, the initrd and each identity's process.
    pub memory_budget_mb: u64,
    /// Of `max_sessions`, how many may be prepared sessions not yet bound to a request, across
    /// every identity (`pqtlsn_mpc::remote::Prepared`). Each holds its preprocessing's memory while
    /// it waits, so it is a running place given up; the pool admits one only while a running session
    /// of its size still fits beside it. Below `max_sessions`; default 0 (none).
    #[serde(default)]
    pub max_prepared: u32,
    #[serde(rename = "deployment")]
    pub deployments: Vec<Deployment>,
}

/// One deployment the image serves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    /// A profile of the image's profiles file, whose seat entry [`SEAT`] is an attested seat.
    pub profile: String,
    /// How many seat identities of it run at once, each with its own key, port and registration.
    #[serde(default = "one")]
    pub identities: u16,
}

const fn one() -> u16 {
    1
}

/// One identity of the image: identity `index` of deployment `profile`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    pub profile: String,
    pub index: u16,
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.profile, self.index)
    }
}

impl std::str::FromStr for Identity {
    type Err = String;
    fn from_str(s: &str) -> Res<Self> {
        let (profile, k) = s.rsplit_once('/').ok_or_else(|| format!("identity {s}: <profile>/<index>"))?;
        let index = k.parse().map_err(|_| format!("identity {s}: <profile>/<index>, the index a number"))?;
        Ok(Self { profile: profile.to_string(), index })
    }
}

impl Image {
    /// The file at `path`.
    pub fn load(path: &Path) -> Res<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Res<Self> {
        let i: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        i.check_shape()?;
        Ok(i)
    }

    /// What the file alone must say: some deployment, each once, each with 1 to
    /// [`MAX_IDENTITIES`] identities, and a pool that admits something.
    fn check_shape(&self) -> Res<()> {
        if self.deployments.is_empty() {
            return Err("deployment: an image serves at least one".into());
        }
        for (i, d) in self.deployments.iter().enumerate() {
            // It names a directory and is written into JSON log lines and the host's input.
            if d.profile.is_empty() || d.profile.len() > 32 || !d.profile.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
                return Err(format!("deployment {}: a profile name of 1 to 32 lowercase letters, digits or -", d.profile.escape_default()));
            }
            if self.deployments[..i].iter().any(|e| e.profile == d.profile) {
                return Err(format!("deployment {}: listed twice (one entry, with identities = n)", d.profile));
            }
            if !(1..=MAX_IDENTITIES).contains(&d.identities) {
                return Err(format!("deployment {}: identities is 1 to {MAX_IDENTITIES}", d.profile));
            }
        }
        if self.max_sessions == 0 || self.memory_budget_mb == 0 {
            return Err("max_sessions and memory_budget_mb: the image's pool admits at least one session".into());
        }
        if self.max_prepared > 0 && self.max_prepared >= self.max_sessions {
            return Err(format!(
                "max_prepared {} must be below max_sessions {}: prepared sessions never take every place",
                self.max_prepared, self.max_sessions
            ));
        }
        Ok(())
    }

    /// Every identity of the image, deployment by deployment.
    #[must_use]
    pub fn identities(&self) -> Vec<Identity> {
        self.deployments.iter().flat_map(|d| (0..d.identities).map(|index| Identity { profile: d.profile.clone(), index })).collect()
    }

    /// The deployment of `id`, if the image runs that identity.
    #[must_use]
    pub fn runs(&self, id: &Identity) -> bool {
        self.deployments.iter().any(|d| d.profile == id.profile && id.index < d.identities)
    }

    /// The names of the image's deployments (the keys of the host's input).
    #[must_use]
    pub fn profiles(&self) -> Vec<String> {
        self.deployments.iter().map(|d| d.profile.clone()).collect()
    }

    /// What the image needs of its profiles file: each deployment a profile with an attested seat
    /// entry whose own caps fit the pool, and no two identities on one port.
    pub fn check_against(&self, profiles: &Profiles) -> Res<()> {
        let mut ports: Vec<(u16, Identity)> = Vec::new();
        for id in self.identities() {
            let p = profiles.profiles.get(&id.profile).ok_or_else(|| format!("deployment {}: no such profile in the profiles file", id.profile))?;
            let s = p.seats.get(SEAT).ok_or_else(|| format!("deployment {}: no seat entry \"{SEAT}\"", id.profile))?;
            let serve = s.serve.as_ref().ok_or_else(|| format!("deployment {}: seats.{SEAT} has no serve table", id.profile))?;
            let listen = listen_of(&serve.listen, id.index).map_err(|e| format!("deployment {}: {e}", id.profile))?;
            let port = listen.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).expect("listen_of gives host:port");
            if let Some((_, other)) = ports.iter().find(|(q, _)| *q == port) {
                return Err(format!("identities {other} and {id} would both listen on port {port}: give the deployments' seats ports further apart"));
            }
            ports.push((port, id.clone()));
            if serve.max_sessions.unwrap_or(4) > self.max_sessions {
                return Err(format!(
                    "deployment {}: serve.max_sessions {} is above the image's {} (every identity's sessions are the image's too)",
                    id.profile,
                    serve.max_sessions.unwrap_or(4),
                    self.max_sessions
                ));
            }
            if serve.memory_budget_mb.unwrap_or(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB) > self.memory_budget_mb {
                return Err(format!(
                    "deployment {}: serve.memory_budget_mb {} is above the image's {}",
                    id.profile,
                    serve.memory_budget_mb.unwrap_or(pqtlsn_cli::daemon::DEFAULT_MEMORY_BUDGET_MB),
                    self.memory_budget_mb
                ));
            }
            let prepared = serve.limits.as_ref().and_then(|l| l.prepared.as_ref()).map(|p| p.max.unwrap_or(pqtlsn_cli::daemon::PREPARED_MAX));
            if let Some(max) = prepared.filter(|m| *m > self.max_prepared as usize) {
                return Err(format!(
                    "deployment {}: serve.limits.prepared.max {max} is above the image's max_prepared {} (every identity's prepared sessions are the image's too)",
                    id.profile, self.max_prepared
                ));
            }
        }
        Ok(())
    }
}

/// `host:port` of identity `k` of a seat whose daemon's configuration says `listen`: its port plus
/// `k`. The port must be written (not 0, which would let the system choose).
pub fn listen_of(listen: &str, k: u16) -> Res<String> {
    let (host, port) = listen.rsplit_once(':').ok_or_else(|| format!("serve.listen {listen}: host:port"))?;
    let port: u16 = port.parse().map_err(|_| format!("serve.listen {listen}: host:port"))?;
    if port == 0 {
        return Err(format!("serve.listen {listen}: a seat of an image listens on a port it names"));
    }
    let p = port.checked_add(k).ok_or_else(|| format!("serve.listen {listen}: identity {k}'s port is past 65535"))?;
    Ok(format!("{host}:{p}"))
}

/// The endpoint hint identity `k` advertises when the host gives `endpoint` for its deployment:
/// `host:port` with the port plus `k` (the host maps the VM's ports one to one), or nothing when the
/// host gives nothing.
pub fn endpoint_of(endpoint: &str, k: u16) -> Res<String> {
    if endpoint.is_empty() {
        return Ok(String::new());
    }
    let port = endpoint.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
    match (port, k) {
        (_, 0) => Ok(endpoint.to_string()),
        (Some(p), _) => {
            let host = &endpoint[..endpoint.len() - p.to_string().len() - 1];
            let p = p.checked_add(k).ok_or("endpoint: identity's port is past 65535")?;
            let e = format!("{host}:{p}");
            if e.len() > 64 {
                return Err("endpoint: host:port, at most 64 bytes".into());
            }
            Ok(e)
        }
        (None, _) => Err("endpoint: host:port (identity k of a deployment advertises its port plus k)".into()),
    }
}

/// Profile `p` (the profile of `id`'s deployment) as identity `id` runs it: its seat entry's
/// daemon listening on the port plus the identity's index, its journals in its deployment's
/// directory under the entry's `journal_dir`.
pub fn profile_of(p: &Profile, id: &Identity) -> Res<Profile> {
    let mut p = p.clone();
    let s = p.seats.get_mut(SEAT).ok_or_else(|| format!("deployment {}: no seat entry \"{SEAT}\"", id.profile))?;
    let serve = s.serve.as_mut().ok_or_else(|| format!("deployment {}: seats.{SEAT} has no serve table", id.profile))?;
    serve.listen = listen_of(&serve.listen, id.index)?;
    let a = s.attested.as_mut().ok_or_else(|| format!("deployment {}: seats.{SEAT} is not an attested seat", id.profile))?;
    a.journal_dir = a.journal_dir.join(&id.profile);
    Ok(p)
}

// --- The pool ------------------------------------------------------------------------------------

/// The memory one lock file of the pool stands for.
pub const POOL_UNIT: usize = 64 << 20;

/// The sessions and memory every identity of the image draws from: a directory of lock files in
/// guest memory, `session-<i>` for each session place and `mem-<j>` for each [`POOL_UNIT`] of the
/// budget. A session holds an exclusive `flock` on one session file and on as many memory files as
/// it is admitted for, for as long as it is admitted. The kernel drops a process's locks when it
/// ends however it ends, so an identity that crashes or is killed (the kernel's OOM killer, say)
/// gives back everything it held without anyone's help, and no identity's state can wedge
/// another's. `admit` serializes the taking (one blocking lock on `admit`), so two identities
/// taking at once never both fail where one would have fitted.
pub struct Pool {
    dir: PathBuf,
    sessions: usize,
    units: usize,
    /// `prepared-<k>` files: places for prepared sessions not yet bound ([`Image::max_prepared`]).
    prepared: usize,
}

/// What a session holds of the [`Pool`]; dropping it gives it back.
pub struct PoolHold {
    pool: std::sync::Arc<Pool>,
    /// Its session place; none once it waits ([`PoolHold::keep`]).
    session: Option<File>,
    /// Its memory units.
    units: Vec<File>,
    /// Its place among the prepared sessions until it is bound.
    prepared: Option<File>,
}

impl PoolHold {
    /// What a session that endorsed and now waits for its commitment still holds of the pool
    /// (`pqtlsn_mpc::daemon::Admitted::wait`): no session place, as it holds none under its own
    /// notary's cap either, and the units `bytes` of memory need. It never grows.
    pub fn keep(&mut self, bytes: usize) {
        self.session = None;
        self.units.truncate(bytes.div_ceil(POOL_UNIT));
    }

    /// The prepared session holding this place was bound to a request needing `bytes`
    /// (`pqtlsn_mpc::daemon::Admitted::bind`): its prepared place goes back, and its memory units
    /// become what `bytes` needs, the growth taken under the pool's lock or refused with nothing
    /// changed.
    pub fn bound(&mut self, bytes: usize) -> Result<(), &'static str> {
        let want = bytes.div_ceil(POOL_UNIT).max(1);
        if want > self.units.len() {
            let _admit = self.pool.lock()?;
            let more = self.pool.free_units(want - self.units.len());
            if more.len() < want - self.units.len() {
                return Err("the image's memory budget is spent (every identity's sessions together)");
            }
            self.units.extend(more);
        }
        self.units.truncate(want);
        self.prepared = None;
        Ok(())
    }
}

impl pqtlsn_mpc::daemon::PoolPlace for PoolHold {
    fn keep(&mut self, bytes: usize) {
        PoolHold::keep(self, bytes);
    }
    fn bound(&mut self, bytes: usize) -> Result<(), &'static str> {
        PoolHold::bound(self, bytes)
    }
}

impl Pool {
    fn shape(i: &Image) -> (usize, usize, usize) {
        let units = usize::try_from(i.memory_budget_mb).unwrap_or(usize::MAX).saturating_mul(1 << 20) / POOL_UNIT;
        (i.max_sessions as usize, units.max(1), i.max_prepared as usize)
    }

    /// Make the pool's files in `dir` (the supervisor, before it starts any identity).
    pub fn create(dir: &Path, image: &Image) -> Res<Self> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let (sessions, units, prepared) = Self::shape(image);
        let names = std::iter::once("admit".to_string())
            .chain((0..sessions).map(|i| format!("session-{i}")))
            .chain((0..units).map(|j| format!("mem-{j}")))
            .chain((0..prepared).map(|k| format!("prepared-{k}")));
        for n in names {
            let f = dir.join(n);
            File::create(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        Ok(Self { dir: dir.to_path_buf(), sessions, units, prepared })
    }

    /// The pool the supervisor made in `dir` for `image` (an identity).
    pub fn open(dir: &Path, image: &Image) -> Res<Self> {
        let (sessions, units, prepared) = Self::shape(image);
        let last_prepared = prepared.checked_sub(1).map(|k| dir.join(format!("prepared-{k}")));
        for f in [dir.join("admit"), dir.join(format!("session-{}", sessions - 1)), dir.join(format!("mem-{}", units - 1))]
            .into_iter()
            .chain(last_prepared)
        {
            if !f.is_file() {
                return Err(format!("{}: the image's session pool is not made (`seat supervise` makes it)", f.display()));
            }
        }
        Ok(Self { dir: dir.to_path_buf(), sessions, units, prepared })
    }

    /// The pool's lock, held while places are taken: two identities taking at once never both fail
    /// where one would have fitted.
    fn lock(&self) -> Result<File, &'static str> {
        let admit = File::open(self.dir.join("admit")).map_err(|_| "the image's session pool is unreadable")?;
        admit.lock().map_err(|_| "the image's session pool is unreadable")?;
        Ok(admit)
    }

    /// Up to `n` memory units nobody holds, taken (under [`Pool::lock`]).
    fn free_units(&self, n: usize) -> Vec<File> {
        (0..self.units).filter_map(|j| self.try_take(&format!("mem-{j}"))).take(n).collect()
    }

    /// `(sessions, MiB)` the pool holds in all.
    #[must_use]
    pub fn size(&self) -> (usize, usize) {
        (self.sessions, self.units * (POOL_UNIT >> 20))
    }

    fn try_take(&self, name: &str) -> Option<File> {
        let f = File::open(self.dir.join(name)).ok()?;
        f.try_lock().ok().map(|()| f)
    }

    /// A place for a session admitted for `bytes`, or why there is none. A prepared session
    /// (`prepared`) also takes a prepared place, and only while a running session of its size would
    /// still be admitted beside it: a session place and `bytes` of memory left free.
    pub fn take(self: &std::sync::Arc<Self>, bytes: usize, prepared: bool) -> Result<PoolHold, &'static str> {
        let want = bytes.div_ceil(POOL_UNIT).max(1);
        if want > self.units {
            return Err("the session needs more memory than the image's whole session pool");
        }
        let _admit = self.lock()?;
        let prepared = if prepared {
            Some(
                (0..self.prepared)
                    .find_map(|k| self.try_take(&format!("prepared-{k}")))
                    .ok_or("the image holds as many prepared sessions as it allows")?,
            )
        } else {
            None
        };
        let session = (0..self.sessions)
            .find_map(|i| self.try_take(&format!("session-{i}")))
            .ok_or("the image is at its session cap (every identity's sessions together)")?;
        let units = self.free_units(want);
        if units.len() < want {
            return Err("the image's memory budget is spent (every identity's sessions together)");
        }
        if prepared.is_some() {
            // What a running session of its size would take beside it, taken and given back
            // under the lock.
            let spare = (0..self.sessions).find_map(|i| self.try_take(&format!("session-{i}")));
            if spare.is_none() || self.free_units(want).len() < want {
                return Err("a prepared session would leave the image no place for a running one");
            }
        }
        Ok(PoolHold { pool: self.clone(), session: Some(session), units, prepared })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &str = r#"
max_sessions = 3
memory_budget_mb = 1024
[[deployment]]
profile = "devnet"
[[deployment]]
profile = "mainnet"
identities = 2
"#;

    #[test]
    fn an_image_lists_its_identities_and_refuses_what_it_cannot_run() {
        let i = Image::parse(TWO).unwrap();
        let ids: Vec<String> = i.identities().iter().map(ToString::to_string).collect();
        assert_eq!(ids, ["devnet/0", "mainnet/0", "mainnet/1"]);
        assert!(i.runs(&"mainnet/1".parse().unwrap()) && !i.runs(&"mainnet/2".parse().unwrap()) && !i.runs(&"local/0".parse().unwrap()));
        assert_eq!(i.profiles(), ["devnet", "mainnet"]);
        let refused = |t: &str| Image::parse(t).expect_err(t);
        assert!(refused(&TWO.replace("identities = 2", "identities = 0")).contains("identities is 1 to"));
        assert!(refused(&TWO.replace("identities = 2", "identities = 9")).contains("identities is 1 to"));
        assert!(refused(&TWO.replace("\"mainnet\"", "\"devnet\"")).contains("listed twice"));
        assert!(refused(&TWO.replace("max_sessions = 3", "max_sessions = 0")).contains("at least one session"));
        assert!(refused(&TWO.replace("identities = 2", "identites = 2")).contains("identites"), "a mistyped key");
        assert!(refused("max_sessions = 1\nmemory_budget_mb = 1\n").contains("deployment"));
    }

    #[test]
    fn identity_k_takes_the_kth_port_and_endpoint() {
        assert_eq!(listen_of("0.0.0.0:47910", 0).unwrap(), "0.0.0.0:47910");
        assert_eq!(listen_of("0.0.0.0:47910", 2).unwrap(), "0.0.0.0:47912");
        assert_eq!(listen_of("[::]:47910", 1).unwrap(), "[::]:47911");
        assert!(listen_of("0.0.0.0:0", 0).is_err() && listen_of("0.0.0.0", 0).is_err() && listen_of("0.0.0.0:65535", 1).is_err());
        assert_eq!(endpoint_of("seat.example.org:47910", 0).unwrap(), "seat.example.org:47910");
        assert_eq!(endpoint_of("seat.example.org:47910", 1).unwrap(), "seat.example.org:47911");
        assert_eq!(endpoint_of("[2001:db8::1]:47910", 3).unwrap(), "[2001:db8::1]:47913");
        assert_eq!(endpoint_of("", 5).unwrap(), "");
        assert_eq!(endpoint_of("seat.example.org", 0).unwrap(), "seat.example.org");
        assert!(endpoint_of("seat.example.org", 1).is_err(), "no port to offset");
        assert!(endpoint_of("h:65535", 1).is_err());
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqtlsn-pool-{tag}-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Whether this process is the one to run test `name`'s body: true in a copy of the test binary
    /// started to run that test alone, false here once that copy has passed. A place dropped is free
    /// at once only in a process that starts no child meanwhile: on Linux a child holds a copy of
    /// every open file of its parent, the pool's locks with them, until its exec, and the other tests
    /// of this binary start processes from their own threads.
    fn alone(name: &str) -> bool {
        const ALONE: &str = "PQTLSN_POOL_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads", "1", "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(o.status.success() && said.contains("1 passed"), "{name}, run alone:\n{said}");
        false
    }

    /// The pool is shared by holders that know nothing of each other (here two `Pool`s over the
    /// same files, as two identities' processes have): a place one holds the other cannot take, and
    /// what is dropped is free again.
    #[test]
    fn the_pool_caps_sessions_and_memory_across_holders() {
        if !alone("image::tests::the_pool_caps_sessions_and_memory_across_holders") {
            return;
        }
        let dir = scratch("caps");
        let image = Image::parse(TWO).unwrap();
        let a = std::sync::Arc::new(Pool::create(&dir, &image).unwrap());
        let b = std::sync::Arc::new(Pool::open(&dir, &image).unwrap());
        assert_eq!(a.size(), (3, 1024));
        let mb = |n: usize| n << 20;
        let x = a.take(mb(300), false).unwrap();
        let y = b.take(mb(600), false).unwrap();
        // 300 and 600 MiB are 5 and 10 of the 16 units of 64 MiB: 1 is left.
        assert_eq!(b.take(mb(65), false).err(), Some("the image's memory budget is spent (every identity's sessions together)"));
        let z = a.take(mb(64), false).unwrap();
        assert_eq!(b.take(1, false).err(), Some("the image is at its session cap (every identity's sessions together)"));
        drop(y);
        let y2 = b.take(mb(600), false).unwrap();
        assert!(a.take(mb(2000), false).err().unwrap().contains("whole session pool"));
        drop((x, y2, z));
        let all = (0..3).map(|_| a.take(mb(64), false).unwrap()).collect::<Vec<_>>();
        assert_eq!(all.len(), 3);
        drop(all);
        // A session that waits for its commitment gives back its session place and the memory it
        // no longer needs, and keeps the rest.
        let mut w = a.take(mb(600), false).unwrap();
        let _two = (0..2).map(|_| b.take(mb(64), false).unwrap()).collect::<Vec<_>>();
        assert!(b.take(1, false).is_err(), "three places held");
        w.keep(mb(100));
        // 100 MiB kept is 2 units: of 16, 2 + 2 are held, 12 are free, and a session place.
        let x = b.take(mb(64 * 12), false).unwrap();
        assert_eq!(b.take(1, false).err(), Some("the image is at its session cap (every identity's sessions together)"));
        drop(x);
        assert_eq!(b.take(mb(64 * 13), false).err(), Some("the image's memory budget is spent (every identity's sessions together)"));
        w.keep(mb(500));
        assert!(b.take(mb(64 * 12), false).is_ok(), "keeping never grows: still 2 units");
        w.keep(0);
        assert!(b.take(mb(64 * 14), false).is_ok(), "keeping nothing gives everything back");
        assert!(Pool::open(&scratch("none"), &image).err().unwrap().contains("not made"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Item 1 (warm pool) in a trust domain: a prepared session takes a prepared place, and only
    /// while a running session of its size still fits beside it (a session place and its memory),
    /// whichever identity asks; bound, its prepared place goes back and its memory becomes what the
    /// bound session needs, a growth the pool cannot take refused with nothing taken.
    #[test]
    fn the_pool_keeps_a_running_place_beside_every_prepared_one() {
        if !alone("image::tests::the_pool_keeps_a_running_place_beside_every_prepared_one") {
            return;
        }
        let dir = scratch("prepared");
        let image = Image::parse(&TWO.replace("memory_budget_mb = 1024", "memory_budget_mb = 1024\nmax_prepared = 1")).unwrap();
        let a = std::sync::Arc::new(Pool::create(&dir, &image).unwrap());
        let b = std::sync::Arc::new(Pool::open(&dir, &image).unwrap());
        let mb = |n: usize| n << 20;
        let full = "the image holds as many prepared sessions as it allows";
        let crowding = "a prepared session would leave the image no place for a running one";
        // Of 3 places and 16 units of 64 MiB: a prepared 300 MiB (5 units) leaves room for another.
        let p = a.take(mb(300), true).unwrap();
        assert_eq!(b.take(mb(64), true).err(), Some(full));
        let r = b.take(mb(300), false).unwrap();
        drop(p);
        // Beside the running 5 units, a prepared 7 would leave 4 for a running one of 7: refused;
        // a prepared 4 leaves 7 free and a place.
        assert_eq!(a.take(mb(400), true).err(), Some(crowding));
        let mut q = a.take(mb(200), true).unwrap();
        q.bound(mb(600)).unwrap();
        // Bound: its prepared place is free, but two places are held, so no prepared one fits.
        assert_eq!(b.take(mb(64), true).err(), Some(crowding));
        drop((q, r));
        // A bind whose growth the pool cannot take changes nothing.
        let mut q = a.take(mb(200), true).unwrap();
        let big = b.take(mb(64 * 11), false).unwrap();
        assert_eq!(q.bound(mb(64 * 6)).err(), Some("the image's memory budget is spent (every identity's sessions together)"));
        // The one unit left is free again: the refused bind gave back what it took to try.
        let last = b.take(mb(64), false).unwrap();
        drop((q, big, last));
        assert!(Image::parse(&TWO.replace("memory_budget_mb = 1024", "memory_budget_mb = 1024\nmax_prepared = 3"))
            .unwrap_err()
            .contains("below max_sessions"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An identity that dies holding places (here a process killed with SIGKILL, as the kernel's OOM
    /// killer does) gives them back with nobody's help: what keeps the identities from wedging one
    /// another.
    #[cfg(unix)]
    #[test]
    fn a_killed_holder_gives_its_places_back() {
        const CHILD: &str = "PQTLSN_POOL_TEST_CHILD";
        let image = Image::parse(TWO).unwrap();
        if let Some(dir) = std::env::var_os(CHILD) {
            let p = std::sync::Arc::new(Pool::open(Path::new(&dir), &image).unwrap());
            let _held: Vec<_> = (0..3).map(|_| p.take(64 << 20, false).unwrap()).collect();
            std::fs::write(Path::new(&dir).join("held"), b"").unwrap();
            std::thread::sleep(std::time::Duration::from_secs(120));
            return;
        }
        let dir = scratch("kill");
        let pool = std::sync::Arc::new(Pool::create(&dir, &image).unwrap());
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "image::tests::a_killed_holder_gives_its_places_back", "--test-threads", "1"])
            .env(CHILD, &dir)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        while !dir.join("held").exists() {
            assert!(start.elapsed() < std::time::Duration::from_secs(60), "the child took no places");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(pool.take(1, false).is_err(), "every session place is the child's");
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(pool.take(1, false).is_ok(), "the kernel gave the dead child's places back");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
