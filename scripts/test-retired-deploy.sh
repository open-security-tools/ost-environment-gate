#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
printf 'touch "%s/executed"\n' "$scratch" > "$scratch/env"
if ENV_FILE="$scratch/env" bash "$root/scripts/deploy.sh" >"$scratch/output" 2>&1; then
  echo 'retired helper unexpectedly succeeded' >&2
  exit 1
fi
test ! -e "$scratch/executed"
grep -q 'Serverless Application Repository' "$scratch/output"
