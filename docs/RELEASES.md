# Release builds

Two programs, `pqtlsn` (the notary's binary, which also carries sol-pqtlsn's prover and seat commands) and
`pqtlsn-sol` (sol-pqtlsn's Solana client; sol-pqtlsn is a separate project built on the notary), are built for every platform by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) with one recipe,
[`release/build.sh`](../release/build.sh). The workflow runs only when started by hand
(`workflow_dispatch`, with the commit to build); it creates no tag and no release. Cutting a release from its
artifacts is the owner's decision.

## What a run produces

One artifact named `release`:

| File | What |
|---|---|
| `pqtlsn-<target>[.exe]`, `pqtlsn-sol-<target>[.exe]` | the bare binaries (no archive, so the hash you check is of the file you run) |
| `SHA256SUMS` | `sha256sum` format, one line per binary |
| `release.json` | `{"format": "pqtlsn-release/1", "version", "commit", "rust_toolchain", "zig", "recipe", "artifacts": [{"name", "binary", "target", "sha256", "bytes", "same_bytes_on_rebuild", "cross_machine_reproducible"}]}`: the same facts for a program to read (nothing reads it yet) |

and a GitHub build provenance attestation (SLSA, signed through the workflow's OIDC identity) over every binary.

Targets: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`,
`x86_64-apple-darwin`, `x86_64-pc-windows-msvc`. The Linux binaries are static (musl). The macOS binaries link
only `/usr/lib/libSystem.B.dylib` and `/usr/lib/libiconv.2.dylib`, both part of every macOS; they are signed ad hoc
by the linker (no Developer ID), so macOS quarantines a downloaded copy until its user clears it. The Windows
binaries carry the static CRT.

`pqtlsn --version` prints the commit it was built from.

### On Windows

The Windows binaries do what the others do, with the platform's own means where Unix's are not there, and refuse,
naming the platform, the two things that have no equivalent here:

- **Refused: the key signers.** `pqtlsn notary signer` and `pqtlsn-sol seat signer` hold a key in a process of
  its own and serve it over a Unix socket, admitting each caller by the uid the kernel reports for it. Windows
  gives no such socket in Rust's standard library, nor peer credentials; both commands refuse before reading
  anything, as a daemon configured with `identity.signer_socket` does. A notary or seat on Windows keeps its key
  in its own process (`identity.seed_file`; a seat's keys directory).
- **Refused: `pqtlsn-sol local up|down`.** It runs `solana-test-validator`, which Agave builds for Linux and macOS
  only; run it under WSL.
- **Owner-only files** (seeds, registrations, relay pairings, secrets, keypairs, profiles, the release key's
  journals) get a protected DACL whose one entry gives the user who runs the program full control, set through the
  handle that created the file before anything is written to it; a seat's keys directory gets the same entry,
  inherited by what is made in it. A seed is refused when its DACL lets anyone but that user, `SYSTEM` or the
  Administrators read it, as a seed with group or other mode bits is on Unix (the error gives the `icacls` line
  that narrows it).
- **Port mappings** (`--portmap`) are removed when the console's Ctrl-C, Ctrl-Break, close or shutdown event ends
  the program, as SIGINT, SIGTERM and SIGHUP do on Unix; `taskkill /F`, like SIGKILL, cannot be caught and leaves
  the mapping to expire. The router is found by the IP helper's best route to 0.0.0.0.
- **The rest is the same code**: WebTransport and wss (poll is WSAPoll), the relay, `pqtlsn-sol status`
  (`--on-change` runs its command by `cmd /C`, and a daemon's PID is checked against its command line through
  PowerShell's `Win32_Process`), and the profile directory, `%USERPROFILE%\.config\pqtlsn-sol` (Windows sets no
  `HOME`).

## Checking a binary

```sh
sha256sum -c SHA256SUMS --ignore-missing         # macOS: shasum -a 256 -c SHA256SUMS
gh attestation verify pqtlsn-x86_64-unknown-linux-musl --repo emberian/pqtlsn
```

The attestation says which workflow run, commit and runner built the file. The hash says it is the file the
run produced. For Linux, a third check needs nobody's word: build it yourself (below) and compare.

## What is bit-for-bit reproducible, and why

The recipe pins the toolchain (`nightly-2026-06-21`), builds with `--locked`, one codegen unit and fat LTO,
strips symbols, and remaps every build path (the checkout, `CARGO_HOME`, the target directory) for rustc and
for the C compilers of the two C libraries in the tree (aws-lc, under `rustls`, for the WebSocket tier; `ring`,
under the Solana client's HTTPS). Each workflow job also rebuilds its target from a second checkout path into a
second target directory and compares the bytes.

| Target | Same bytes on another machine? | Why |
|---|---|---|
| `x86_64-unknown-linux-musl` | **yes** (checked: see below) | the whole toolchain is pinned: Rust by version, and the C compiler, libc and linker are zig's (`ZIG_VERSION`, by SHA-256), the same on any x86_64 Linux host. A difference fails the workflow. |
| `aarch64-unknown-linux-musl` | **yes** (checked: see below) | the same, cross-compiled by zig from an x86_64 host. |
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | only with the same Xcode (checked on a Mac: see below) | the linker (`ld64`) and the SDK come from the runner image's Xcode, which GitHub updates; a different Xcode can change the bytes. `ZERO_AR_DATE` and the path remapping remove dates and paths. `ld64` derives the binary's `LC_UUID` from the paths of the objects it links, and the ad hoc signature covers the page holding it: two target directories gave 48 differing bytes until the recipe read the target directory, like the source, through one fixed path (`/tmp/pqtlsn-release-target`). The workflow records whether its own rebuild matched. |
| `x86_64-pc-windows-msvc` | only on the same runner image | `link.exe /Brepro` removes the PE timestamp, but MSVC's `cl.exe` (aws-lc's C) takes no file-prefix map, so a build path can reach the binary; the runner's checkout path is fixed, and the MSVC version is the image's. The workflow records whether its own rebuild matched. |

### Checked

2026-12-10 on bb2 (Debian 13, x86_64), the shared tree at `cf06b79` plus the lanes' uncommitted work, built twice
by `release/build.sh`: once from one checkout into one target directory, once from a copy at another path
into a cold target directory. All four Linux binaries came out identical, static and stripped:

| Binary | Bytes | SHA-256 (that tree, not a release) |
|---|---|---|
| `pqtlsn-x86_64-unknown-linux-musl` | 29.2 MB | `87e3acf95da8b5c370ac2faf6dc6681a581ca076d1513c61d84a9924aa8dde9d` |
| `pqtlsn-sol-x86_64-unknown-linux-musl` | 2.6 MB | `27218d0227e1ce616515d1b002e5b599f5f60026c95b75c79a85b4b1db031281` |
| `pqtlsn-aarch64-unknown-linux-musl` | 27.2 MB | `d9c2e7fa0d38b97d5e754b1e1f38de1da336628a602b491048b933dc177050bf` |
| `pqtlsn-sol-aarch64-unknown-linux-musl` | 2.2 MB | `e664691f9b6ed0c0ebce4382e21c7a08c67be454005e26c5b0ba3b7423172e79` |

The first run, before the fixed source path, gave identical `pqtlsn` binaries and different `pqtlsn-sol`
ones (same size, code in another order): that is how the path hashing above was found.

2026-12-10 on the Mac (Apple silicon, Xcode 27.2), from two `git archive` exports of `2ff9ed5` (with the fixed
target path above) at two paths, into two cold target directories, one after the other: both macOS targets came
out identical (`x86_64-apple-darwin` cross-built, as on the arm64 `macos-15` runner; it runs under Rosetta).
`--version` prints the commit.

| Binary | Bytes | SHA-256 (that tree, not a release) |
|---|---|---|
| `pqtlsn-aarch64-apple-darwin` | 39.2 MB | `7a017c642d13f9fa9d4a46fa45013a5b6be1e3673d7bc343c4c71794a5316253` |
| `pqtlsn-sol-aarch64-apple-darwin` | 2.5 MB | `5d10cb0b5499c8c751f65ca669a95d1cfba9f83488bdd0feb5243efa6c5b1a34` |
| `pqtlsn-x86_64-apple-darwin` | 40.9 MB | `c83fb3d9a95d57f783525efa8e9a3c1288a930f941049894c2e54afbf17a2e9c` |
| `pqtlsn-sol-x86_64-apple-darwin` | 2.8 MB | `ad3b4a6da583d7f76c47787708a5c9f1c7bc2641e4c5f53f6dac61cbd4218d8a` |

Windows: `cargo xwin check --target x86_64-pc-windows-msvc` of both binaries on the Mac (clang-cl and the MSVC
CRT and SDK that `cargo-xwin` fetches) found that `pqtlsn` did not compile for Windows at `2ff9ed5` (the wss tier,
`pqtlsn_transport::wss`, was Unix-only and used unconditionally); the release rehearsal on `8370d19` failed the
same way. 2026-12-12: the wss tier and the UDP driver run on WSAPoll, and the rest is above ("On Windows"); both
binaries' crates check clean for the target (release profile, `--locked`), and clippy finds nothing in them.
That is a type check with another C compiler, not the workflow's MSVC build, and nothing of it has run on Windows.

Not yet checked: the same bytes from a GitHub runner (that needs the workflow's first run; a runner's Xcode may
differ from this Mac's), and a Windows binary built by MSVC and run on Windows.

## Building the Linux binaries yourself

On any x86_64 Linux host:

```sh
rustup toolchain install nightly-2026-06-21 --profile minimal \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
curl -sSfLO https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz
echo "70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00  zig-x86_64-linux-0.16.0.tar.xz" | sha256sum -c -
tar -xJf zig-x86_64-linux-0.16.0.tar.xz && export PATH=$PWD/zig-x86_64-linux-0.16.0:$PATH
cargo install --locked cargo-zigbuild@0.24.1
git clone https://github.com/emberian/pqtlsn && cd pqtlsn && git checkout <commit from release.json>
release/build.sh x86_64-unknown-linux-musl out
release/build.sh aarch64-unknown-linux-musl out
```

and compare `out/*` with `SHA256SUMS`.

## Cutting a release (the owner)

1. Actions, "release binaries", Run workflow, with the commit.
2. Download the `release` artifact; check `SHA256SUMS` against a Linux build of your own.
3. Create the tag and the GitHub release from those files (`gh release create v<version> --target <commit>
   dist/*`), and publish `release.json` with it.
