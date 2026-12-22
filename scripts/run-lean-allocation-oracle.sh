#!/usr/bin/env bash
# Run a native Lean 4 oracle built from the unmodified spec/tools/formal/TauWeb/Allocation.lean
# to generate or verify crates/tau-web-lean/tests/allocation-oracle.txt (and optional full 82,000-step
# trace dump for live differential comparison).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/spec/tools/formal/TauWeb/Allocation.lean"
GOLDEN="$ROOT/crates/tau-web-lean/tests/allocation-oracle.txt"
LAKE="${LAKE:-lake}"

MODE="write"
FULL_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --write) MODE="write"; shift ;;
    --check) MODE="check"; shift ;;
    --full) FULL_OUT="$2"; shift 2 ;;
    *) echo "usage: $0 [--write|--check] [--full PATH]" >&2; exit 2 ;;
  esac
done

if [ ! -f "$SOURCE" ]; then
  echo "missing source: $SOURCE" >&2
  exit 1
fi
if ! command -v "$LAKE" >/dev/null 2>&1; then
  echo "lake not found (set LAKE or add it to PATH)" >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/tau-web-lean-oracle.XXXXXX")"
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
name = "tau-web-allocation-oracle"
defaultTargets = ["oracle"]

[[lean_lib]]
name = "TauWeb"

[[lean_exe]]
name = "oracle"
root = "Main"
EOF

cat > "$WORK/Main.lean" << 'EOF'
import TauWeb.Allocation

open TauWeb.Allocation

private def famStr : Family → String
  | .machine => "M"
  | .pass    => "P"
  | .handoff => "H"

private def credStr : Credential → String
  | .sshClient       => "sshClient"
  | .attestSender    => "attestSender"
  | .attestRecipient => "attestRecipient"
  | .relay           => "relay"
  | .postHarness     => "postHarness"
  | .attestAuthority => "attestAuthority"

private def secStr : Secret → String
  | .ed25519Seed => "ed25519Seed"
  | .secp256k1   => "secp256k1"

private def statusStr : Status → String
  | .reserved  => "R"
  | .created   => "C"
  | .failed    => "F"
  | .destroyed => "D"

private def compStr : Completion → String
  | .fullReentry => "full"
  | .skipped     => "skip"

private def boolStr (b : Bool) : String := if b then "1" else "0"

private def idStr (i : Identity) : String :=
  s!"{i.epoch}:{i.version}:{famStr i.family}:{i.index}"

private def entryStr (e : Entry) : String :=
  s!"{idStr e.id}={statusStr e.status}"

private def joinWith (sep : String) (xs : List String) : String :=
  String.intercalate sep xs

private def idsStr (ids : List Identity) : String :=
  s!"[{joinWith "," (ids.map idStr)}]"

private def failureStr (f : Identity × Nat) : String :=
  s!"{idStr f.1}@{f.2}"

private def mappingStr (m : Mapping) : String :=
  let pred := match m.predecessor with
    | none => "-"
    | some i => idStr i
  let mach := match m.machine with
    | none => "-"
    | some n => s!"{n}"
  s!"{idStr m.allocation}>{m.entry}/{pred}/{mach}"

private def journalStr (j : Journal) : String :=
  let cer := match j.ceremony with
    | none => "-"
    | some c => compStr c
  let ents := joinWith "," (j.entries.map entryStr)
  s!"{j.epoch};{j.version};{j.next.machine}/{j.next.pass}/{j.next.handoff};{boolStr j.restored};{cer};[{ents}];{idsStr j.createIntents};[{joinWith "," (j.mappings.map mappingStr)}];{j.sequence};[{joinWith "," (j.failures.map failureStr)}]"

private def worldStr (p : Params) (w : World) : String :=
  let adm := s!"{boolStr (admits p w.journal .machine)}{boolStr (admits p w.journal .pass)}{boolStr (admits p w.journal .handoff)}"
  let sh := match w.sheet with
    | none => "-"
    | some s => journalStr s
  s!"{adm}|{journalStr w.journal}|{sh}|{w.nextSeed}|{idsStr w.issued}|{idsStr w.pending}|{idsStr w.sent}"

private def fnv1aUpdate (h : UInt64) (s : String) : UInt64 :=
  s.toUTF8.foldl (fun acc b => (acc ^^^ b.toUInt64) * 0x100000001b3) h

private def nextRng (s : UInt64) : UInt64 :=
  s * 6364136223846793005 + 1442695040888963407

private def famOf (n : UInt64) : Family :=
  match (n % 3).toNat with
  | 0 => .machine
  | 1 => .pass
  | _ => .handoff

private def pickEvent (rng : UInt64) (w : World) : Event × UInt64 :=
  let r1 := nextRng rng
  let r2 := nextRng r1
  let kind := (r1 >>> 32) % 15
  let arg := r2 >>> 32
  let pickId (fallbackFam : Family) : Identity :=
    let len := w.journal.entries.length
    if len > 0 && (arg % 4 != 3) then
      let idx := (arg % len.toUInt64).toNat
      (w.journal.entries.getD idx ⟨w.journal.fresh fallbackFam, .reserved⟩).id
    else
      { epoch := w.journal.epoch, version := 1, family := fallbackFam, index := (arg % 5).toNat }
  -- Bits the identity choice does not use.
  let coin := (r2 >>> 40) % 4 != 3
  let ev :=
    if kind == 0 then
      .ceremony (if arg % 2 == 0 then .fullReentry else .skipped) (arg % 3 != 0)
    else if kind == 1 || kind == 2 || kind == 3 then
      .allocate (famOf arg)
    else if kind == 4 then
      .created (pickId (famOf arg))
    else if kind == 5 then
      .failed (pickId (famOf arg)) (w.journal.sequence + if coin then 0 else 1) (arg % 5 != 0)
    else if kind == 6 then
      .destroy (pickId (famOf arg))
    else if kind == 7 then
      .exportSheet
    else if kind == 8 then
      .restore
    else if kind == 9 then
      .replace
    else if kind == 10 then
      .beginCreate (pickId (famOf arg))
    else if kind == 11 then
      .createIntent (pickId (famOf arg)) coin
    else if kind == 12 then
      .sendCreate (w.pending.headD (pickId (famOf arg))) coin
    else if kind == 13 then
      .inconclusive (arg % 4).toNat
    else
      .replay
  (ev, r2)

private def machine (index : Nat) : Identity :=
  { epoch := 0, version := 1, family := .machine, index }

/-- Opaque associations every transition must retain: both optional members present, then absent. -/
private def mappings : List Mapping :=
  [ ⟨machine 1, 7, some (machine 0), some 3⟩, ⟨machine 0, 8, none, none⟩ ]

private def prefixEvents : List Event :=
  [ .allocate .machine
  , .ceremony .skipped false
  , .ceremony .fullReentry true
  , .allocate .machine
  , .exportSheet
  , .allocate .pass
  , .beginCreate (machine 0)
  , .sendCreate (machine 0) true
  , .created (machine 0)
  , .destroy (machine 0)
  , .allocate .machine
  , .beginCreate (machine 1)
  , .failed (machine 1) 4 true
  , .sendCreate (machine 1) true
  , .restore
  , .allocate .handoff
  , .replace
  ]

private def hex64 (v : UInt64) : String :=
  let digits := "0123456789abcdef".toList
  let rec go (n : Nat) (rem : UInt64) (acc : List Char) : String :=
    match n with
    | 0 => String.ofList acc
    | k + 1 =>
      let d := digits.getD (rem % 16).toNat '0'
      go k (rem / 16) (d :: acc)
  go 16 v []

def main (args : List String) : IO Unit := do
  let fullPath? := match args with
    | ["--full", p] => some p
    | _ => none
  let mut fullLines : Array String := #[]

  IO.println s!"CONST|count={count}|indexLimit={indexLimit}|current={boolStr current.restoredAllocatesNone},{boolStr current.backupRecorded},{boolStr current.unsentFailure},{boolStr current.failureDurable},{boolStr current.senderFence}"

  -- Roles 0..=15
  for r in List.range 16 do
    let desc := match row r with
      | none => "none"
      | some rw => s!"some:{famStr rw.family},{credStr rw.credential},{secStr rw.secret}"
    IO.println s!"ROLE|{r}|{desc}"

  -- 6 boundary cases: 2^31 - 1 and 2^31 across all 3 families, two allocations each
  for fam in [Family.machine, Family.pass, Family.handoff] do
    for start in [indexLimit - 1, indexLimit] do
      let next0 := Next.set ⟨0, 0, 0⟩ fam start
      let w0 : World := {
        init with
        journal := { init.journal with next := next0, ceremony := some .fullReentry }
      }
      let w1 := step current w0 (.allocate fam)
      let w2 := step current w1 (.allocate fam)
      IO.println s!"BOUND|{famStr fam}|{start}|0|{worldStr current w0}"
      IO.println s!"BOUND|{famStr fam}|{start}|1|{worldStr current w1}"
      IO.println s!"BOUND|{famStr fam}|{start}|2|{worldStr current w2}"

  -- 2,000 x 41 traces (17-event prefix + 24 seeded events) from a journal that carries mappings
  for traceId in List.range 2000 do
    let mut rng : UInt64 := (traceId.toUInt64 + 1) * 0x9e3779b97f4a7c15
    let mut w : World := { init with journal := { init.journal with mappings := mappings } }
    let mut h : UInt64 := 0xcbf29ce484222325
    let s0 := worldStr current w
    h := fnv1aUpdate (fnv1aUpdate h s0) "\n"
    if fullPath?.isSome then
      fullLines := fullLines.push s!"STEP|{traceId}|0|{s0}"
    let mut stepIdx : Nat := 0
    for ev in prefixEvents do
      stepIdx := stepIdx + 1
      w := step current w ev
      let st := worldStr current w
      h := fnv1aUpdate (fnv1aUpdate h st) "\n"
      if fullPath?.isSome then
        fullLines := fullLines.push s!"STEP|{traceId}|{stepIdx}|{st}"
    for _ in List.range 24 do
      stepIdx := stepIdx + 1
      let (ev, rng') := pickEvent rng w
      rng := rng'
      w := step current w ev
      let st := worldStr current w
      h := fnv1aUpdate (fnv1aUpdate h st) "\n"
      if fullPath?.isSome then
        fullLines := fullLines.push s!"STEP|{traceId}|{stepIdx}|{st}"
    IO.println s!"TRACE|{traceId}|{hex64 h}|{worldStr current w}"

  match fullPath? with
  | some p => IO.FS.writeFile p (String.intercalate "\n" fullLines.toList ++ "\n")
  | none => pure ()
EOF

(
  cd "$WORK"
  "$LAKE" build oracle >&2
  if [ -n "$FULL_OUT" ]; then
    .lake/build/bin/oracle --full "$FULL_OUT" > "$WORK/oracle.txt"
  else
    .lake/build/bin/oracle > "$WORK/oracle.txt"
  fi
)

if [ "$MODE" = "write" ]; then
  mkdir -p "$(dirname "$GOLDEN")"
  cp "$WORK/oracle.txt" "$GOLDEN"
  echo "wrote $GOLDEN ($(wc -l < "$GOLDEN") lines, $(wc -c < "$GOLDEN") bytes)"
else
  if diff -u "$GOLDEN" "$WORK/oracle.txt"; then
    echo "PASS: $GOLDEN matches native Lean oracle output byte for byte"
  else
    echo "FAIL: $GOLDEN drifted from native Lean oracle" >&2
    exit 1
  fi
fi
