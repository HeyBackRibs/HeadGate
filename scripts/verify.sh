#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  echo 'Usage: ./scripts/verify.sh [--changed | --full] [--base REF] [--release] [--dry-run]' >&2
  exit 2
}

base=HEAD
mode=
full=false
dry=false
release=false
while (($#)); do
  case "$1" in
    --changed|--full)
      [[ -z $mode ]] || usage
      mode=$1
      if [[ $mode == --full ]]; then full=true; fi ;;
    --release) release=true ;;
    --dry-run) dry=true ;;
    --base)
      [[ -n ${2:-} && $2 != -* ]] || usage
      base=$2
      shift ;;
    *) usage ;;
  esac
  shift
done

# Keep Git failures visible. Process substitution can turn them into a clean tree.
ref=$(git rev-parse --verify "$base^{commit}")
paths=$(mktemp "${TMPDIR:-/tmp}/verify-paths.XXXXXX")
trap 'rm -f "$paths"' EXIT
git diff --no-renames --name-only -z "$ref" -- > "$paths"
git ls-files -z --others --exclude-standard >> "$paths"
if ! $full && [[ ! -s $paths ]]; then
  echo 'PASS (no changes)'
  exit 0
fi

steps=
logs=
count=0
step() {
  local name=$1 log rc
  shift
  steps="$steps $name"
  if $dry; then return; fi
  if [[ -z $logs ]]; then logs=$(mktemp -d "${TMPDIR:-/tmp}/headgate-verify.XXXXXX"); fi
  log="$logs/$name.log"
  "$@" >"$log" 2>&1 || {
    rc=$?
    echo "FAIL $name ($rc) log: $log" >&2
    tail -n 40 "$log" | LC_ALL=C cut -c 1-500 >&2 || :
    exit "$rc"
  }
  count=$((count + 1))
}

rust=$full
js=$full
while IFS= read -r -d '' file; do
  case "$file" in
    tools/headgatectl/*|Cargo.*|*/Cargo.*|.github/headgate/tests/golden/*) rust=true ;;
    scripts/*.js|.github/headgate/*|.claude/*) js=true ;;
    *.md) ;;
    *) rust=true; js=true ;;
  esac
done < "$paths"

if $rust; then
  if $release; then
    build_target=headgatectl-build
    bin="$PWD/tools/headgatectl/target/release/headgatectl"
  else
    build_target=headgatectl-build-dev
    bin="$PWD/tools/headgatectl/target/debug/headgatectl"
  fi
  if ! $dry; then export HEADGATECTL_BIN="$bin"; fi
  for target in headgatectl-fmt headgatectl-lint headgatectl-test "$build_target"; do
    step "$target" make "$target"
  done
  # Both targets depend on the phony dev build that was just built (or superseded by --release).
  step headgatectl-parity make -o headgatectl-build-dev headgatectl-parity
fi
if $js || $rust; then step test-js make test-js; fi
if $rust; then step test-guard make -o headgatectl-build-dev test-guard; fi

if [[ -z $steps ]]; then
  echo 'PASS (docs-only)'
elif $dry; then
  echo "PLAN:$steps"
else
  if [[ -n $logs ]]; then rm -rf "$logs"; fi
  echo "PASS [$count/$count] (${SECONDS}s):$steps"
fi
