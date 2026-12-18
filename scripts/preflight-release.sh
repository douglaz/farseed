#!/usr/bin/env bash
# The checks to pass before the served bundle and the relay go public (docs/release-runbook.md).
# A dry run: it builds and reads, and never deploys, pushes, pays or changes a remote system.
#
#   scripts/preflight-release.sh
#       Every local check, from a clean build of dist/served to the header check below.
#   scripts/preflight-release.sh --check-served-headers
#       Serves dist/served on loopback with the headers a real host must send and reads it back.
#   scripts/preflight-release.sh --check-url https://HOST/PATH/ [--bundle DIR] [--ca-file PEM] [--allow-wildcard-cors]
#       Reads a staging or public address with GET requests only: the policy header, caching,
#       compression, the manifest and the icon. With --bundle, every file must equal that build.
set -uo pipefail
cd "$(dirname "$0")/.."

usage() {
  sed -n '5,11p' "$0" | sed 's/^#   //' >&2
  exit 2
}

case "${1:-}" in
  --check-url)
    [ $# -ge 2 ] || usage
    shift
    exec node scripts/release-origin.mjs url "$@"
    ;;
  --check-served-headers)
    [ $# -eq 1 ] || usage
    exec node scripts/release-origin.mjs fixture dist/served
    ;;
  '') ;;
  *) usage ;;
esac

failed=()
step() {
  local title=$1
  shift
  echo "== $title"
  if "$@"; then echo "PASS $title"; else failed+=("$title"); echo "FAIL $title"; fi
}

# The shipped relay template must stay unusable until its two public keys are real ones.
relay_template_refused() {
  local output
  if output=$(cargo run --locked --quiet -p farseed-relay -- check-config --config packaging/relay/relay.toml.example 2>&1); then
    echo "check-config accepted the template: $output"
    return 1
  fi
  echo "$output"
  grep -q 'public key' <<<"$output"
}

step 'the served build (ARC-32)' scripts/build-web.sh served
step 'no test key, pin source or test switch in it' cargo run --locked --quiet -p tracer -- check-absence dist/served
step "the page's policy is ARC-33's" cargo run --locked --quiet -p tracer -- check-csp dist/served
step 'the wasm32 graph holds nothing ADR-0024 keeps out' scripts/check-adr-0024.sh
step 'the relay refuses its template until the keys are filled in' relay_template_refused
step 'the bundle: manifest, icon, sidecars and no Service Worker' node scripts/release-origin.mjs bundle dist/served
step 'a host with the required headers serves it back unchanged' node scripts/release-origin.mjs fixture dist/served
step 'no attribution, private address or credential in tracked files' python3 -B scripts/release_scan.py

if [ ${#failed[@]} -gt 0 ]; then
  printf 'FAIL preflight: %s\n' "${failed[@]}"
  exit 1
fi
changes=$(git status --porcelain)
echo "PASS preflight: every local release check, at $(git rev-parse HEAD)${changes:+ with uncommitted changes}. Nothing was deployed."
