//! The dependency closure of one package of a `Cargo.lock`: what the lockfile attestation covers
//! for a program, instead of the whole lockfile. Computed from the lockfile's text and the
//! workspace members' `Cargo.toml` files; nothing is run on the repository.
//!
//! The lockfile records, for each package, the packages its `dependencies` name, with no kind.
//! For a registry package those are its normal and build dependencies (all targets, every
//! optional one some build in the workspace turned on); for a path package they also hold its
//! dev-dependencies, which its manifest tells apart. The closure walks from the root path package
//! over all edges but a path package's dev-only ones.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::lockfile::{Entry, CRATES_IO_SOURCES};

/// The closure of one package.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Closure {
    /// crates.io packages reached (checksum required), sorted by (crate, version) bytes, deduplicated: what is attested.
    pub entries: Vec<Entry>,
    /// Reached packages from anywhere else (git, other registries): (name, version, source).
    pub others: Vec<(String, String, String)>,
    /// Reached path packages (workspace members and path dependencies), the root included.
    pub paths: Vec<String>,
    /// Reached path packages whose Cargo.toml was not supplied: their dev-dependencies could not be removed.
    pub unread: Vec<String>,
    /// crates.io entries in the whole lockfile (for prose: "163 of 167").
    pub lockfile_entries: usize,
}

/// One `[[package]]` of a lockfile.
struct Pkg {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    deps: Vec<String>,
}

/// A `key = "value"` line's value (as `lockfile::parse` reads it).
fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

/// Read the strings of one line of a `dependencies` array into `deps`; true once the array closes.
fn array_line(rest: &str, deps: &mut Vec<String>) -> Result<bool, String> {
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            ' ' | '\t' | ',' => {}
            '#' => return Ok(false),
            ']' => {
                let tail = rest[i + 1..].trim();
                return if tail.is_empty() || tail.starts_with('#') { Ok(true) } else { Err(format!("text after a dependencies array: {tail}")) };
            }
            '"' => {
                let body = &rest[i + 1..];
                let end = body.find('"').ok_or(format!("an unterminated dependency string: {rest}"))?;
                let s = &body[..end];
                if s.contains('\\') {
                    return Err(format!("an escape in a dependency string: {s}"));
                }
                deps.push(s.to_string());
                for _ in 0..=s.chars().count() {
                    chars.next();
                }
            }
            _ => return Err(format!("not a dependency string: {rest}")),
        }
    }
    Ok(false)
}

/// The `[[package]]` tables of a lockfile, read line by line as `lockfile::parse` reads them, with
/// their `dependencies` arrays.
fn packages(text: &str) -> Result<Vec<Pkg>, String> {
    type Fields = ([Option<String>; 4], Vec<String>);
    let mut pkgs: Vec<Fields> = Vec::new();
    let mut in_pkg = false;
    let mut in_array = false;
    for line in text.lines().map(str::trim) {
        if in_array {
            if line.starts_with('[') {
                return Err(format!("a table header inside a dependencies array: {line}"));
            }
            let (_, deps) = pkgs.last_mut().expect("an array is only opened in a package");
            in_array = !array_line(line, deps)?;
            continue;
        }
        if line.starts_with('[') {
            in_pkg = line == "[[package]]";
            if in_pkg {
                pkgs.push(Default::default());
            }
            continue;
        }
        let Some((fields, deps)) = pkgs.last_mut().filter(|_| in_pkg) else { continue };
        if let Some(rest) = line.strip_prefix("dependencies").and_then(|r| r.trim_start().strip_prefix('=')) {
            let rest = rest.trim_start().strip_prefix('[').ok_or(format!("dependencies is not an array: {line}"))?;
            in_array = !array_line(rest, deps)?;
            continue;
        }
        for (k, key) in ["name", "version", "source", "checksum"].iter().enumerate() {
            if let Some(v) = value(line, key) {
                fields[k] = Some(v.to_string());
            }
        }
    }
    if in_array {
        return Err("an unterminated dependencies array".into());
    }
    pkgs.into_iter()
        .map(|([name, version, source, checksum], deps)| {
            let name = name.ok_or("a [[package]] with no name")?;
            let version = version.ok_or(format!("{name}: a [[package]] with no version"))?;
            Ok(Pkg { name, version, source, checksum, deps })
        })
        .collect()
}

fn is_crates_io(p: &Pkg) -> bool {
    p.source.as_deref().is_some_and(|s| CRATES_IO_SOURCES.contains(&s))
}

/// The one package a dependency string (`name`, `name version` or `name version (source)`) names.
fn resolve(pkgs: &[Pkg], by_name: &HashMap<&str, Vec<usize>>, dep: &str) -> Result<usize, String> {
    let (head, source) = match dep.find(" (") {
        Some(i) => (&dep[..i], Some(dep[i + 2..].strip_suffix(')').ok_or(format!("dependency {dep:?}: an unclosed source"))?)),
        None => (dep, None),
    };
    let mut words = head.split(' ');
    let name = words.next().filter(|n| !n.is_empty()).ok_or(format!("dependency {dep:?}: no name"))?;
    let version = words.next();
    if words.next().is_some() || version == Some("") {
        return Err(format!("dependency {dep:?}: not `name`, `name version` or `name version (source)`"));
    }
    let found: Vec<usize> = by_name
        .get(name)
        .into_iter()
        .flatten()
        .copied()
        .filter(|&i| version.is_none_or(|v| pkgs[i].version == v) && source.is_none_or(|s| pkgs[i].source.as_deref() == Some(s)))
        .collect();
    match found[..] {
        [i] => Ok(i),
        [] => Err(format!("dependency {dep:?} names no package of the lockfile")),
        _ => Err(format!("dependency {dep:?} names {} packages of the lockfile", found.len())),
    }
}

/// The package names a manifest's dependency table lists (a renamed `x = { package = "real" }` is `real`).
fn dep_names(table: Option<&toml::Value>, what: &str, out: &mut HashSet<String>) -> Result<(), String> {
    let Some(table) = table else { return Ok(()) };
    let table = table.as_table().ok_or(format!("{what} is not a table"))?;
    for (key, spec) in table {
        let real = spec.get("package").and_then(toml::Value::as_str).unwrap_or(key);
        out.insert(real.to_string());
    }
    Ok(())
}

/// The names `name`'s manifest lists as dev-dependencies and not as normal or build dependencies,
/// in any target table.
fn dev_only(name: &str, text: &str) -> Result<HashSet<String>, String> {
    let m: toml::Table = toml::from_str(text).map_err(|e| format!("{name}'s Cargo.toml: {e}"))?;
    let named = m.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str);
    if named != Some(name) {
        return Err(format!("the Cargo.toml supplied for {name} is {}'s", named.unwrap_or("no package")));
    }
    let mut tables = vec![&m];
    if let Some(targets) = m.get("target") {
        let targets = targets.as_table().ok_or(format!("{name}'s Cargo.toml: target is not a table"))?;
        for (cfg, t) in targets {
            tables.push(t.as_table().ok_or(format!("{name}'s Cargo.toml: target.{cfg} is not a table"))?);
        }
    }
    let (mut kept, mut dev) = (HashSet::new(), HashSet::new());
    for t in tables {
        for key in ["dependencies", "build-dependencies", "build_dependencies"] {
            dep_names(t.get(key), key, &mut kept).map_err(|e| format!("{name}'s Cargo.toml: {e}"))?;
        }
        for key in ["dev-dependencies", "dev_dependencies"] {
            dep_names(t.get(key), key, &mut dev).map_err(|e| format!("{name}'s Cargo.toml: {e}"))?;
        }
    }
    Ok(dev.difference(&kept).cloned().collect())
}

/// The closure of `root` (a path package of the lockfile, by name) over normal and build dependencies.
pub fn closure(lock_text: &str, root: &str, manifests: &HashMap<String, String>) -> Result<Closure, String> {
    let pkgs = packages(lock_text)?;
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, p) in pkgs.iter().enumerate() {
        by_name.entry(p.name.as_str()).or_default().push(i);
    }
    let roots: Vec<usize> = by_name.get(root).into_iter().flatten().copied().filter(|&i| pkgs[i].source.is_none()).collect();
    let start = match roots[..] {
        [i] => i,
        [] => return Err(format!("{root} is not a path package of the lockfile; its path packages: {}", path_packages(lock_text).join(", "))),
        _ => return Err(format!("{root} names {} path packages of the lockfile", roots.len())),
    };

    let mut seen = vec![false; pkgs.len()];
    let mut stack = vec![start];
    let mut out = Closure::default();
    while let Some(i) = stack.pop() {
        if std::mem::replace(&mut seen[i], true) {
            continue;
        }
        let p = &pkgs[i];
        let gone = match (&p.source, manifests.get(&p.name)) {
            (None, Some(text)) => dev_only(&p.name, text)?,
            (None, None) => {
                out.unread.push(p.name.clone());
                HashSet::new()
            }
            (Some(_), _) => HashSet::new(),
        };
        for d in &p.deps {
            let q = resolve(&pkgs, &by_name, d).map_err(|e| format!("{} {}: {e}", p.name, p.version))?;
            if !seen[q] && !gone.contains(&pkgs[q].name) {
                stack.push(q);
            }
        }
    }

    let mut lockfile_entries = HashSet::new();
    for (i, p) in pkgs.iter().enumerate() {
        if is_crates_io(p) {
            lockfile_entries.insert((p.name.as_str(), p.version.as_str()));
        }
        if !seen[i] {
            continue;
        }
        match &p.source {
            None => out.paths.push(p.name.clone()),
            Some(_) if is_crates_io(p) => {
                let checksum = p
                    .checksum
                    .as_deref()
                    .and_then(pqtlsn_crypto::parse_hex_array::<32>)
                    .ok_or(format!("{} {}: no crates.io checksum (Cargo.lock v1?)", p.name, p.version))?;
                if !pqtlsn_registry_sentry::valid_crate(p.name.as_bytes()) || !pqtlsn_registry_sentry::valid_version(p.version.as_bytes()) {
                    return Err(format!("{} {}: not a name and version the sentry reads", p.name, p.version));
                }
                out.entries.push(Entry { krate: p.name.clone(), version: p.version.clone(), checksum });
            }
            Some(s) => out.others.push((p.name.clone(), p.version.clone(), s.clone())),
        }
    }
    out.lockfile_entries = lockfile_entries.len();
    out.entries.sort_by(|a, b| (a.krate.as_bytes(), a.version.as_bytes()).cmp(&(b.krate.as_bytes(), b.version.as_bytes())));
    out.entries.dedup();
    if out.entries.len() > pqtlsn_lockfile_attestation::layout::MAX_ENTRIES {
        return Err(format!("{root} reaches {} crates.io entries, at most {}", out.entries.len(), pqtlsn_lockfile_attestation::layout::MAX_ENTRIES));
    }
    out.others.sort();
    out.paths.sort();
    out.unread.sort();
    Ok(out)
}

/// Every Cargo.toml under `dir` that has a [package] name, keyed by that name (skip `target`, `.git`, `node_modules` and hidden directories; do not follow symlinks out of `dir`).
///
/// A file that is not UTF-8 TOML is skipped: cargo could not have read it either, so it is no
/// manifest of the lockfile. Two manifests of one name are refused, naming both.
pub fn manifests_under(dir: &Path) -> Result<HashMap<String, String>, String> {
    let base = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut found: HashMap<String, (PathBuf, String)> = HashMap::new();
    let mut visited = HashSet::from([base.clone()]);
    let mut stack = vec![base.clone()];
    let shown = |p: &Path| p.strip_prefix(&base).unwrap_or(p).display().to_string();
    while let Some(d) = stack.pop() {
        let entries = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            let path = e.path();
            let ft = e.file_type().map_err(|e| format!("{}: {e}", path.display()))?;
            let real = if ft.is_symlink() {
                match path.canonicalize() {
                    Ok(t) if t.starts_with(&base) => t,
                    _ => continue,
                }
            } else {
                path.clone()
            };
            let file_name = e.file_name();
            let file_name = file_name.to_string_lossy();
            if real.is_dir() {
                if file_name.starts_with('.') || file_name == "target" || file_name == "node_modules" {
                    continue;
                }
                if visited.insert(real.clone()) {
                    stack.push(real);
                }
            } else if file_name == "Cargo.toml" && real.is_file() {
                let bytes = std::fs::read(&real).map_err(|e| format!("{}: {e}", path.display()))?;
                let Ok(text) = String::from_utf8(bytes) else { continue };
                let Ok(m) = toml::from_str::<toml::Table>(&text) else { continue };
                let Some(name) = m.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str) else { continue };
                if let Some((other, _)) = found.get(name) {
                    return Err(format!("two manifests of package {name}: {} and {}", shown(other), shown(&path)));
                }
                found.insert(name.to_string(), (path, text));
            }
        }
    }
    Ok(found.into_iter().map(|(name, (_, text))| (name, text)).collect())
}

/// The lockfile's path packages (no source): candidates for `root`, for an error message when the root is not named or not found.
pub fn path_packages(lock_text: &str) -> Vec<String> {
    let mut out: Vec<String> = packages(lock_text).unwrap_or_default().into_iter().filter(|p| p.source.is_none()).map(|p| p.name).collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    /// A `[[package]]` table as cargo writes it.
    fn pkg(name: &str, version: &str, source: Option<&str>, deps: &[&str]) -> String {
        let mut s = format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n");
        if let Some(src) = source {
            s += &format!("source = \"{src}\"\n");
            if src == CRATES_IO {
                s += &format!("checksum = \"{}\"\n", "ab".repeat(32));
            }
        }
        if !deps.is_empty() {
            s += "dependencies = [\n";
            for d in deps {
                s += &format!(" \"{d}\",\n");
            }
            s += "]\n";
        }
        s + "\n"
    }

    fn reg(name: &str, version: &str, deps: &[&str]) -> String {
        pkg(name, version, Some(CRATES_IO), deps)
    }

    fn lock(pkgs: &[String]) -> String {
        format!("# This file is automatically @generated by Cargo.\nversion = 4\n\n{}", pkgs.concat())
    }

    fn names(c: &Closure) -> Vec<String> {
        c.entries.iter().map(|e| format!("{} {}", e.krate, e.version)).collect()
    }

    fn manifests(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// `app` depends on serde (normal, renamed), rand (normal and dev), proptest (dev, renamed),
    /// tempfile (dev under a target table, workspace form), cc (build).
    fn dev_lock() -> String {
        lock(&[
            pkg("app", "0.1.0", None, &["cc", "proptest", "rand", "serde", "tempfile"]),
            reg("serde", "1.0.215", &[]),
            reg("rand", "0.8.5", &["rand_core"]),
            reg("rand_core", "0.6.4", &[]),
            reg("proptest", "1.5.0", &["bit-set", "rand"]),
            reg("bit-set", "0.5.3", &["bit-vec"]),
            reg("bit-vec", "0.6.3", &[]),
            reg("tempfile", "3.14.0", &["fastrand"]),
            reg("fastrand", "2.2.0", &[]),
            reg("cc", "1.2.1", &[]),
            reg("unrelated", "1.0.0", &[]),
        ])
    }

    const APP: &str = r#"
[package]
name = "app"
version = "0.1.0"

[dependencies]
s = { package = "serde", version = "1" }
rand = "0.8"

[build-dependencies]
cc = "1"

[dev-dependencies]
pt = { package = "proptest", version = "1" }
rand = "0.8"
serde = "1"

[target.'cfg(unix)'.dev-dependencies]
tempfile.workspace = true
"#;

    #[test]
    fn dev_only_dependencies_go_with_what_only_they_reach() {
        let c = closure(&dev_lock(), "app", &manifests(&[("app", APP)])).unwrap();
        assert_eq!(names(&c), ["cc 1.2.1", "rand 0.8.5", "rand_core 0.6.4", "serde 1.0.215"]);
        assert_eq!(c.paths, ["app"]);
        assert!(c.unread.is_empty() && c.others.is_empty());
        assert_eq!(c.lockfile_entries, 10);

        let all = closure(&dev_lock(), "app", &HashMap::new()).unwrap();
        assert_eq!(all.entries.len(), 9, "without the manifest every edge counts, `unrelated` still out");
        assert_eq!(all.unread, ["app"]);
    }

    #[test]
    fn two_versions_of_a_crate_resolve_by_version() {
        let l = lock(&[
            pkg("app", "0.1.0", None, &["quote", "syn 2.0.87"]),
            reg("quote", "1.0.37", &["syn 1.0.109"]),
            reg("syn", "1.0.109", &[]),
            reg("syn", "2.0.87", &[]),
            reg("syn", "0.15.44", &[]),
        ]);
        let c = closure(&l, "app", &HashMap::new()).unwrap();
        assert_eq!(names(&c), ["quote 1.0.37", "syn 1.0.109", "syn 2.0.87"]);

        let bare = l.replace("\"syn 1.0.109\"", "\"syn\"");
        assert!(closure(&bare, "app", &HashMap::new()).unwrap_err().contains("\"syn\" names 3 packages"));
        let gone = l.replace("\"syn 1.0.109\"", "\"syn 1.0.110\"");
        assert!(closure(&gone, "app", &HashMap::new()).unwrap_err().contains("names no package"));
    }

    #[test]
    fn a_source_tells_apart_one_version_from_two_places() {
        let git = "git+https://github.com/someone/syn?rev=abc#abcdef";
        let l =
            lock(&[pkg("app", "0.1.0", None, &[&format!("syn 2.0.87 ({git})")]), reg("syn", "2.0.87", &[]), pkg("syn", "2.0.87", Some(git), &[])]);
        let c = closure(&l, "app", &HashMap::new()).unwrap();
        assert!(c.entries.is_empty());
        assert_eq!(c.others, [("syn".to_string(), "2.0.87".to_string(), git.to_string())]);
    }

    #[test]
    fn a_git_package_counts_only_inside_the_closure() {
        let (inside, outside) = ("git+https://github.com/a/inside?rev=1#1111", "git+https://github.com/b/outside?rev=2#2222");
        let l = lock(&[
            pkg("app", "0.1.0", None, &["in-git"]),
            pkg("in-git", "0.3.0", Some(inside), &["serde"]),
            pkg("out-git", "0.4.0", Some(outside), &["anyhow"]),
            reg("serde", "1.0.215", &[]),
            reg("anyhow", "1.0.93", &[]),
        ]);
        let c = closure(&l, "app", &HashMap::new()).unwrap();
        assert_eq!(c.others, [("in-git".to_string(), "0.3.0".to_string(), inside.to_string())]);
        assert_eq!(names(&c), ["serde 1.0.215"], "a git package's edges count");
        assert_eq!(c.lockfile_entries, 2);
    }

    #[test]
    fn the_root_must_be_a_path_package() {
        let l = dev_lock();
        let e = closure(&l, "serde", &HashMap::new()).unwrap_err();
        assert!(e.contains("serde is not a path package") && e.contains("app"), "{e}");
        assert!(closure(&l, "nope", &HashMap::new()).unwrap_err().contains("app"));
        assert_eq!(path_packages(&l), ["app"]);
    }

    #[test]
    fn a_member_without_a_manifest_keeps_its_edges_and_is_listed() {
        let l = lock(&[
            pkg("app", "0.1.0", None, &["helper"]),
            pkg("helper", "0.1.0", None, &["proptest", "serde"]),
            reg("serde", "1.0.215", &[]),
            reg("proptest", "1.5.0", &[]),
        ]);
        let app = "[package]\nname = \"app\"\n[dependencies]\nhelper = { path = \"../helper\" }\n";
        let c = closure(&l, "app", &manifests(&[("app", app)])).unwrap();
        assert_eq!(c.paths, ["app", "helper"]);
        assert_eq!(c.unread, ["helper"]);
        assert_eq!(names(&c), ["proptest 1.5.0", "serde 1.0.215"]);

        let helper = "[package]\nname = \"helper\"\n[dependencies]\nserde = \"1\"\n[dev-dependencies]\nproptest = \"1\"\n";
        let c = closure(&l, "app", &manifests(&[("app", app), ("helper", helper)])).unwrap();
        assert!(c.unread.is_empty());
        assert_eq!(names(&c), ["serde 1.0.215"]);

        let e = closure(&l, "app", &manifests(&[("app", helper)])).unwrap_err();
        assert!(e.contains("supplied for app is helper's"), "{e}");
    }

    #[test]
    fn a_reached_crates_io_package_needs_a_checksum_and_a_readable_name() {
        let l = dev_lock();
        let no_sum = l.replacen(
            &format!("name = \"rand_core\"\nversion = \"0.6.4\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n", "ab".repeat(32)),
            &format!("name = \"rand_core\"\nversion = \"0.6.4\"\nsource = \"{CRATES_IO}\"\n"),
            1,
        );
        assert!(closure(&no_sum, "app", &HashMap::new()).unwrap_err().contains("rand_core 0.6.4: no crates.io checksum"));
        let bad = lock(&[pkg("app", "0.1.0", None, &["9lives"]), reg("9lives", "1.0.0", &[])]);
        assert!(closure(&bad, "app", &HashMap::new()).unwrap_err().contains("not a name and version the sentry reads"));
    }

    #[test]
    fn a_one_line_array_reads_like_cargos_layout() {
        let l = dev_lock().replacen(
            "dependencies = [\n \"cc\",\n \"proptest\",\n \"rand\",\n \"serde\",\n \"tempfile\",\n]",
            "dependencies = [\"cc\", \"proptest\", \"rand\", \"serde\", \"tempfile\"]",
            1,
        );
        assert_ne!(l, dev_lock());
        assert_eq!(closure(&l, "app", &manifests(&[("app", APP)])).unwrap(), closure(&dev_lock(), "app", &manifests(&[("app", APP)])).unwrap());
    }

    #[test]
    fn manifests_are_found_by_package_name_outside_skipped_directories() {
        let root = std::env::temp_dir().join(format!("pqtlsn-closure-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("pqtlsn-closure-out-{}", std::process::id()));
        let write = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write("Cargo.toml", "[workspace]\nmembers = [\"programs/*\"]\n");
        write("programs/app/Cargo.toml", "[package]\nname = \"app\"\n");
        write("programs/helper/Cargo.toml", "[package]\nname = \"helper\"\n");
        write("target/debug/build/x/Cargo.toml", "[package]\nname = \"in-target\"\n");
        write(".hidden/Cargo.toml", "[package]\nname = \"hidden\"\n");
        write("node_modules/y/Cargo.toml", "[package]\nname = \"in-node\"\n");
        write("templates/z/Cargo.toml", "[package\nname = {{ name }}\n");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("Cargo.toml"), "[package]\nname = \"outside\"\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();

        let found = manifests_under(&root);
        write("dup/Cargo.toml", "[package]\nname = \"app\"\n");
        let dup = manifests_under(&root);
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();

        let found = found.unwrap();
        let mut keys: Vec<_> = found.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["app", "helper"]);
        assert!(found["app"].contains("name = \"app\""));
        let e = dup.unwrap_err();
        assert!(e.contains("two manifests of package app") && e.contains("programs/app/Cargo.toml") && e.contains("dup/Cargo.toml"), "{e}");
    }

    #[test]
    #[ignore]
    fn scratch_candidates() {
        let locks = "/Users/ember/dev/pqtlsn-research/watchtower-candidates";
        let tomls = "/private/tmp/claude-501/-Users-ember-dev-qsag/01a2662c-e340-7422-9564-3e2c022fb288/scratchpad/data/tomls";
        let json = std::fs::read_to_string("/Users/ember/dev/pqtlsn-research/watchtower-cost-2026-12-12/data/closure.json").unwrap();
        let cands: [(&str, &str, &[(&str, &str)]); 3] = [
            ("squads-v3", "squads-mpl", &[("squads-mpl", "squads-v3/programs__squads-mpl__Cargo.toml")]),
            ("pyth-publisher-caps", "publisher-caps", &[("publisher-caps", "pyth-publisher-caps.toml")]),
            (
                "spl-token-2022",
                "spl-token-2022",
                &[
                    ("spl-token-2022", "spl-token-2022/program__Cargo.toml"),
                    ("spl-token-2022-interface", "spl-token-2022/interface__Cargo.toml"),
                    ("spl-elgamal-registry-interface", "spl-token-2022/confidential__elgamal-registry-interface__Cargo.toml"),
                    ("spl-token-confidential-transfer-ciphertext-arithmetic", "spl-token-2022/confidential__ciphertext-arithmetic__Cargo.toml"),
                    ("spl-token-confidential-transfer-proof-extraction", "spl-token-2022/confidential__proof-extraction__Cargo.toml"),
                ],
            ),
        ];
        for (name, root, files) in cands {
            let l = std::fs::read_to_string(format!("{locks}/{name}/Cargo.lock")).unwrap();
            let m: HashMap<String, String> =
                files.iter().map(|(k, f)| (k.to_string(), std::fs::read_to_string(format!("{tomls}/{f}")).unwrap())).collect();
            for (level, man) in [("L0", HashMap::new()), ("L1", m)] {
                let c = closure(&l, root, &man).unwrap();
                let mine: Vec<String> = c.entries.iter().map(|e| format!("{} {}", e.krate, e.version)).collect();
                let path = format!("/tmp/x");
                let _ = path;
                std::fs::write(format!("{tomls}/../closure-{name}-{level}.txt"), mine.join("\n")).unwrap();
                println!(
                    "{name} {level}: {} of {} entries; paths {:?} others {:?} unread {:?}",
                    c.entries.len(),
                    c.lockfile_entries,
                    c.paths,
                    c.others,
                    c.unread
                );
            }
        }
        let _ = json;
    }
}
