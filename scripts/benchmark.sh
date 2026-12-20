#!/usr/bin/env bash
# Real-world corpus benchmark for pqc-ast.
#
# Shallow-clones a few well-known public repos into /tmp, builds the
# release binary, and reports: supported-language lines of code, wall
# scan time (best of 3 runs), and finding count. Numbers are measured,
# never estimated — rerun this script to reproduce the README table.
#
# Usage: scripts/benchmark.sh [repo-url ...]
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"

cargo build --release -q
BIN="$PWD/target/release/pqc-ast"
WORK="${BENCH_DIR:-/tmp/pqc-ast-bench}"
mkdir -p "$WORK"

REPOS=("$@")
if [ "${#REPOS[@]}" -eq 0 ]; then
  REPOS=(
    "https://github.com/psf/requests"
    "https://github.com/gin-gonic/gin"
    "https://github.com/tokio-rs/tokio"
  )
fi

echo "| Repo | Supported LOC | Scan time (best of 3) | Findings |"
echo "| --- | ---: | ---: | ---: |"
for url in "${REPOS[@]}"; do
  name="$(basename "$url" .git)"
  dir="$WORK/$name"
  if [ ! -d "$dir/.git" ]; then
    git clone -q --depth 1 "$url" "$dir"
  fi
  # Lines in files pqc-ast actually parses (same extensions as scanner).
  loc=$(find "$dir" -type f \( -name '*.rs' -o -name '*.py' -o -name '*.pyi' \
      -o -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.jsx' \
      -o -name '*.ts' -o -name '*.mts' -o -name '*.cts' -o -name '*.tsx' \
      -o -name '*.go' -o -name '*.java' -o -name '*.cs' \) \
      -not -path '*/node_modules/*' -not -path '*/target/*' -not -path '*/vendor/*' \
      -print0 | xargs -0 wc -l 2>/dev/null | tail -1 | awk '{print $1}')
  best=""
  findings=""
  for _ in 1 2 3; do
    start=$(date +%s%N)
    out=$("$BIN" scan "$dir" --format json --fail-on never)
    end=$(date +%s%N)
    ms=$(( (end - start) / 1000000 ))
    if [ -z "$best" ] || [ "$ms" -lt "$best" ]; then best=$ms; fi
    findings=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["summary"]["total"])')
  done
  echo "| $name | $loc | ${best} ms | $findings |"
done
echo
echo "Method: shallow clone (depth 1), release binary, default scan options"
echo "(test dirs skipped), best of 3 wall-clock runs, $(date -u +%Y-%m-%d), $(uname -srm)."
