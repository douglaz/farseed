#!/usr/bin/env bash
# Regenerate crates/tau-web-lean/src/generated/allocation.rs offline from
# spec/tools/formal/TauWeb/Allocation.lean using conao3/lean-leanfran 0.27.0.
# Normal Cargo builds never run this script or require Lean/Lake.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/spec/tools/formal/TauWeb/Allocation.lean"
OUTPUT="$ROOT/crates/tau-web-lean/src/generated/allocation.rs"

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
cp "$SOURCE" "$WORK/TauWeb/Allocation.lean"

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
name = "tau-web-allocation-extract"
defaultTargets = ["TauWeb"]

[[lean_lib]]
name = "TauWeb"
EOF

(
  cd "$WORK"
  "$LAKE" build TauWeb.Allocation
  "$LEANFRAN" --lang rust module generate \
    --module-name TauWeb.Allocation \
    --roots \
      TauWeb.Allocation.count \
      TauWeb.Allocation.row \
      TauWeb.Allocation.indexLimit \
      TauWeb.Allocation.current \
      TauWeb.Allocation.admits \
      TauWeb.Allocation.init \
      TauWeb.Allocation.step \
      TauWeb.Allocation.Journal.fresh \
    --search-path .lake/build/lib/lean \
    --runtime-path ::leanfran_runtime \
    --internal-only \
    --output-file "$WORK/allocation.raw.rs"
)

mkdir -p "$(dirname "$OUTPUT")"
{
  printf "// Extracted offline from spec/tools/formal/TauWeb/Allocation.lean.\n"
  printf "// Regenerate with scripts/regenerate-lean-allocation.sh; do not edit by hand.\n"
  printf "pub(crate) const ALLOCATION_SOURCE_SHA256: &str = \"%s\";\n\n" "$SOURCE_SHA256"
  # Exactly one trailing newline, so `git diff --check` stays clean.
  printf '%s\n' "$(cat "$WORK/allocation.raw.rs")"
} > "$OUTPUT"

echo "wrote $OUTPUT (source sha256: $SOURCE_SHA256)"
