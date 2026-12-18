# `headgatectl` Runtime & Prebuilt Binaries

`tools/headgatectl` compiles with **`serde_json` only** (11 lockfile packages, `opt-level = 2`, `strip = true`, Rust 2021) into a static Linux musl binary (`x86_64` and `aarch64`) published via `.github/workflows/release.yml` with `SHA256SUMS.txt`.
- **Action bootstrap:** `.github/actions/headgate-runtime/action.yml` downloads and SHA256-verifies the matching release tarball before falling back to `cargo build --release --locked`.
- **15 active subcommands:** `prepare`, `budget-plan`, `gate apply`, `preflight`, `build-context`, `evaluate-gate`, `reconcile`, `check-runtime-deps`, `parity`, `gh-guard`, `submit-review`, `submit-preflight`, `prepare-git-refs`, `review`, `finalize`.
- **Single-pass Go preflight:** `preflight.rs` runs all 21 Go rules across threads with a 256-byte LUT, `Cow` slices, and a reusable 64KB file buffer.
