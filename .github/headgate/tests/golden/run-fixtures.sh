#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
BIN="${HEADGATECTL_BIN:-$ROOT/tools/headgatectl/target/release/headgatectl}"
[ -x "$BIN" ] || cargo build --release --locked --manifest-path "$ROOT/tools/headgatectl/Cargo.toml"
exec "$BIN" parity --fixtures "$(cd "$(dirname "$0")" && pwd)/fixtures"
