#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
DBG="$ROOT/tools/headgatectl/target/debug/headgatectl"
REL="$ROOT/tools/headgatectl/target/release/headgatectl"
if [ -n "${HEADGATECTL_BIN:-}" ]; then
  [ -x "$HEADGATECTL_BIN" ] || { echo "HEADGATECTL_BIN is not executable: $HEADGATECTL_BIN" >&2; exit 1; }
  BIN="$HEADGATECTL_BIN"
elif [ -x "$DBG" ] && [ -x "$REL" ]; then
  if [ "$DBG" -nt "$REL" ]; then BIN="$DBG"; else BIN="$REL"; fi
elif [ -x "$DBG" ]; then
  BIN="$DBG"
elif [ -x "$REL" ]; then
  BIN="$REL"
else
  cargo build --locked --manifest-path "$ROOT/tools/headgatectl/Cargo.toml"
  BIN="$DBG"
fi
exec "$BIN" parity --fixtures "$(cd "$(dirname "$0")" && pwd)/fixtures"
