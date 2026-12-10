# Release builds

The prover's two programs, `pqtlsn` and `pqtlsn-sol`, are built for every platform by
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
| `release.json` | `{"format": "pqtlsn-release/1", "version", "commit", "rust_toolchain", "zig", "recipe", "artifacts": [{"name", "binary", "target", "sha256", "bytes", "same_bytes_on_rebuild", "cross_machine_reproducible"}]}`: what the web page reads to show the expected hashes |

and a GitHub build provenance attestation (SLSA, signed through the workflow's OIDC identity) over every binary.

Targets: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`,
`x86_64-apple-darwin`, `x86_64-pc-windows-msvc`. The Linux binaries are static (musl). The macOS binaries link
only the system's `libSystem`, as every macOS program must. The Windows binaries carry the static CRT.

`pqtlsn --version` prints the commit it was built from.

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
| `aarch64-apple-darwin`, `x86_64-apple-darwin` | only with the same Xcode | the linker (`ld64`) and the SDK come from the runner image's Xcode, which GitHub updates; a different Xcode can change the bytes. `ZERO_AR_DATE` and the path remapping remove dates and paths; the linker's ad hoc signature is computed from the content. The workflow records whether its own rebuild matched. |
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
ones (same size, code in another order): that is how the path hashing above was found. Not yet checked: the
same bytes from a GitHub runner (that needs the workflow's first run), and any macOS or Windows leg.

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
