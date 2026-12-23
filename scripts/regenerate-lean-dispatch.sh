#!/usr/bin/env bash
# Regenerate crates/tau-web-lean/src/generated/dispatch.rs offline from
# spec/tools/formal/TauWeb/Dispatch.lean using conao3/lean-leanfran 0.27.0.
# Normal Cargo builds never run this script or require Lean/Lake.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/spec/tools/formal/TauWeb/Dispatch.lean"
OUTPUT="$ROOT/crates/tau-web-lean/src/generated/dispatch.rs"

if [ ! -f "$SOURCE" ]; then
  echo "missing source: $SOURCE" >&2
  exit 1
fi

LEANFRAN="${LEANFRAN:-leanfran}"
LAKE="${LAKE:-lake}"

if ! command -v "$LEANFRAN" >/dev/null 2>&1; then
  echo "leanfran not found (set LEANFRAN or add it to PATH)" >&2
  exit 1
fi
if ! command -v "$LAKE" >/dev/null 2>&1; then
  echo "lake not found (set LAKE or add it to PATH)" >&2
  exit 1
fi

SOURCE_SHA256="$(sha256sum "$SOURCE" | awk "{print \$1}")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/tau-web-lean-extract.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/TauWeb"
cp "$SOURCE" "$WORK/TauWeb/Dispatch.lean"

# 13-line attribute-discard shim: accepts @[req "..."], discards the string, adds 0 axioms.
cat > "$WORK/TauWeb/Req.lean" << 'EOF'
import Lean

namespace TauWeb

syntax (name := req) "req " str : attr

initialize Lean.registerBuiltinAttribute {
  name := `req
  descr := "requirement marker"
  add := fun _ _ _ => pure ()
}

end TauWeb
EOF

cat > "$WORK/lakefile.toml" << 'EOF'
name = "tau-web-dispatch-extract"
defaultTargets = ["TauWeb"]

[[lean_lib]]
name = "TauWeb"
EOF

(
  cd "$WORK"
  "$LAKE" build TauWeb.Dispatch
  "$LEANFRAN" --lang rust module generate \
    --module-name TauWeb.Dispatch \
    --roots \
      TauWeb.Dispatch.current \
      TauWeb.Dispatch.admit \
      TauWeb.Dispatch.accepts \
      TauWeb.Dispatch.inEffect \
      TauWeb.Dispatch.openIntents \
      TauWeb.Dispatch.unresolved \
      TauWeb.Dispatch.standing \
      TauWeb.Dispatch.restricted \
      TauWeb.Dispatch.restriction \
      TauWeb.Dispatch.associationRecord \
      TauWeb.Dispatch.identityRisks \
      TauWeb.Dispatch.receiptMatches \
      TauWeb.Dispatch.machineTraffic \
      TauWeb.Dispatch.approvalWithdrawn \
      TauWeb.Dispatch.approvedRescueReset \
      TauWeb.Dispatch.acceptsWithdrawal \
      TauWeb.Dispatch.installationOf \
      TauWeb.Dispatch.offersReset \
      TauWeb.Dispatch.step \
    --search-path .lake/build/lib/lean \
    --runtime-path ::leanfran_runtime \
    --internal-only \
    --output-file "$WORK/dispatch.raw.rs"
)

mkdir -p "$(dirname "$OUTPUT")"
{
  printf "// Extracted offline from spec/tools/formal/TauWeb/Dispatch.lean.\n"
  printf "// Regenerate with scripts/regenerate-lean-dispatch.sh; do not edit by hand.\n"
  printf "pub(crate) const DISPATCH_SOURCE_SHA256: &str = \"%s\";\n\n" "$SOURCE_SHA256"
  # Exactly one trailing newline, so `git diff --check` stays clean.
  printf '%s\n' "$(cat "$WORK/dispatch.raw.rs")"
} > "$OUTPUT"

echo "wrote $OUTPUT (source sha256: $SOURCE_SHA256)"
