#!/usr/bin/env bash
# Run a native Lean 4 oracle built from the unmodified spec/tools/formal/TauWeb/Pins.lean
# to generate or verify crates/tau-web-lean/tests/pins-oracle.txt (and optionally every step of every
# trace, for a live differential comparison that names the first divergent step and field).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/spec/tools/formal/TauWeb/Pins.lean"
GOLDEN="$ROOT/crates/tau-web-lean/tests/pins-oracle.txt"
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
cp "$SOURCE" "$WORK/TauWeb/Pins.lean"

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
name = "tau-web-pins-oracle"
defaultTargets = ["oracle"]

[[lean_lib]]
name = "TauWeb"

[[lean_exe]]
name = "oracle"
root = "Main"
EOF

cat > "$WORK/Main.lean" << 'EOF'
import TauWeb.Pins

open TauWeb.Pins

/-! Text forms, mirrored by `crates/tau-web-lean/tests/support/pins_oracle.rs`. -/

private def b01 (b : Bool) : String := if b then "1" else "0"
private def list (xs : List String) : String := "[" ++ String.intercalate "," xs ++ "]"
private def nats (xs : List Nat) : String := list (xs.map toString)
private def opt {α : Type} (f : α → String) : Option α → String
  | none => "-"
  | some x => f x
private def per : Per → String
  | .boot n => s!"b{n}"
  | .machine => "m"
private def src : Source → String
  | .rescueLast => "r"
  | .readyToReset => "y"
  | .attest author => s!"a{author}"
  | .published => "p"
  | .modelText => "t"
private def pinStr (p : Pin) : String :=
  s!"{p.entry}/{per p.per}/{nats p.keys}/{src p.source}/{p.installation}"
private def sess (s : Session) : String :=
  s!"{s.entry}/{s.system.ctorIdx}/{s.boot}/{s.keys}/{pinStr s.pin}/{s.installation}"
private def halt (h : Halted) : String :=
  s!"{h.entry}/{h.system.ctorIdx}/{h.keys}/{h.reason.ctorIdx}"
private def wait (a : Awaited) : String := s!"{a.entry}/{a.into.ctorIdx}/{opt nats a.expect}"
private def group (g : PublicationGroup) : String := s!"{g.entry}/{list (g.observations.map nats)}"
private def pair (x : Nat × Nat) : String := s!"{x.1}/{x.2}"
private def chk : Check → String
  | .admitted p => s!"A{pinStr p}"
  | .halted h => s!"H{h.ctorIdx}"

private def entries : List Entry := [1, 2147483648, 18446744073709551615]
/-- Four disjoint publications crossing every boundary a fingerprint ordinal can. -/
private def pool : List Fingerprint :=
  [ 7, 2147483647, 2147483648, 4294967295, 4294967296, 9223372036854775808
  , 18446744073709551613, 18446744073709551614, 18446744073709551615, 42, 43, 44 ]

/-- The compared fields, in column order: the whole knowledge, then every query over it. -/
private def fields (p : Params) (k : Knowledge) : List String :=
  [ nats k.consumed
  , list (k.pins.map pinStr)
  , list (k.snapshot.map fun s => s!"{s.1}/{opt nats s.2}")
  , list (k.boot.map pair)
  , list (k.awaiting.map wait)
  , list (k.confirmed.map fun c => s!"{c.1}/{c.2.ctorIdx}")
  , list (k.sessions.map sess)
  , list (k.halts.map halt)
  , list (k.publicationGroups.map group)
  , list (k.installedGeneration.map pair)
  , nats k.pendingReinstall
  , nats k.pendingVerification
  , list (entries.map fun m =>
      list ([Per.machine, .boot 0, .boot 1].map fun pr => opt pinStr (pinAt k m pr)))
  , list (entries.map fun m =>
      list ([System.rescue, .installed].map fun s => opt pinStr (pinFor k m s)))
  , list (entries.map fun m =>
      list ([System.rescue, .installed].map fun s => list (pool.map fun key => chk (check k m s key))))
  , list (entries.map fun m => b01 (offersVerification k m))
  , list (entries.map fun m => b01 (retryAvailable p k m)) ]

/-! The seeded choices: one draw each, in the mirrored order. -/

private abbrev Gen := StateM UInt64

private def draw (n : Nat) : Gen Nat := do
  let s := (← get) * 6364136223846793005 + 1442695040888963407
  set s
  return (s >>> 33).toNat % n

private def genEntry : Gen Entry := do
  let n ← draw 4
  return entries.getD (n - 1) 1

private def triple (set : Nat) : Keys := (pool.drop (3 * set)).take 3

/-- A whole publication, or one cut short, reordered, empty, overlapping another, or the held
installed set again. -/
private def genKeys (k : Knowledge) (m : Entry) : Gen Keys := do
  let what ← draw 12
  let set ← draw 4
  let whole := triple set
  let held := ((pinAt k m .machine).map (·.keys)).getD whole
  return if what < 5 then whole
    else if what == 5 then whole.take 2
    else if what == 6 then whole.reverse
    else if what == 7 then []
    else if what == 8 then (triple ((set + 1) % 4)).take 1 ++ whole.drop 1
    else if what < 11 then held.reverse
    else held

private def genSome (k : Knowledge) (m : Entry) : Gen (Option Keys) := do
  let empty ← draw 6
  let keys ← genKeys k m
  return if empty == 0 then none else some keys

private def genPer : Gen Per := do
  let what ← draw 8
  let boot ← draw 3
  return if what == 0 then .boot boot else .machine

private def genSystem : Gen System := do
  return if (← draw 2) == 0 then .rescue else .installed

private def genEvent (k : Knowledge) : Gen Event := do
  let what ← draw 32
  let m ← genEntry
  if what < 4 then
    let sys ← genSystem
    let known ← draw 4
    let at' ← draw 12
    let pins := k.pins.filter (·.entry == m)
    let keys := (pins.getD (at' % 3) ⟨m, .machine, [], .published, 0⟩).keys
    return .connect m sys (if known == 0 then pool.getD at' 0 else keys.getD (at' % 4) 7)
  else if what < 7 then return .reset m (← genSystem)
  else if what < 11 then return .rescueLast m (← genSome k m)
  else if what < 14 then return .readyToReset m (← genKeys k m)
  else if what < 17 then
    let pr ← genPer
    let keys ← genKeys k m
    let other ← draw 4
    let author ← genEntry
    let kept ← draw 4
    return .attest m pr keys (if other == 0 then author else plantedSender m) (kept != 0)
  else if what < 21 then
    let pr ← genPer
    return .published m pr (← genKeys k m)
  else if what < 24 then return .reinstall m
  else if what < 26 then return .restore m
  else if what < 30 then
    let keys ← genSome k m
    let authorized ← draw 4
    let kept ← draw 3
    return .verify m keys (authorized != 0) (kept != 0)
  else if what == 30 then return .restart
  else
    let pr ← genPer
    return .claim m pr (← genKeys k m)

/-- A quarter of the traces begin with a confirmed rescue boot and a planned reset under way, a
quarter with a restored published pin awaiting revalidation, and a quarter in a new installation
of a machine whose introduction was used in the last one. -/
private def prelude (which : Nat) : List Event :=
  if which == 0 then
    [ .rescueLast 1 none, .reset 1 .rescue, .rescueLast 1 (some (triple 1))
    , .readyToReset 1 (triple 0), .reset 1 .installed ]
  else if which == 1 then [.published 1 .machine (triple 0), .restore 1]
  else if which == 2 then [.attest 1 .machine (triple 2) 1 true, .reinstall 1]
  else []

/-- The rules as they stand, then each guard broken alone. -/
private def variants : List Params :=
  [ current
  , { current with sourceAdmitsPin := false }, { current with attestAuthorMatches := false }
  , { current with attestSingleUse := false }, { current with attestDurable := false }
  , { current with attestFirstContact := false }, { current with publishedComplete := false }
  , { current with publishedFresh := false }, { current with publishedWithin := false }
  , { current with reinstallRetiresPin := false }, { current with installedFirstContact := false }
  , { current with readyAfterReinstallFresh := false }, { current with restoreBeforeContact := false }
  , { current with restoreReadAuthorized := false }, { current with restoreSavedPin := false }
  , { current with restoreEvidenceDurable := false } ]

private def paramsStr (p : Params) : String :=
  s!"{b01 p.sourceAdmitsPin}{b01 p.attestAuthorMatches}{b01 p.attestSingleUse}{b01 p.attestDurable}{b01 p.attestFirstContact}{b01 p.publishedComplete}{b01 p.publishedFresh}{b01 p.publishedWithin}{b01 p.reinstallRetiresPin}{b01 p.installedFirstContact}{b01 p.readyAfterReinstallFresh}{b01 p.restoreBeforeContact}{b01 p.restoreReadAuthorized}{b01 p.restoreSavedPin}{b01 p.restoreEvidenceDurable}"

/-- Every source over both kinds of pin and every machine. -/
private def admitted (p : Params) : String :=
  let sources := [Source.rescueLast, .readyToReset, .published, .modelText] ++ entries.map .attest
  String.join (sources.map fun s => String.join ([Per.boot 0, .machine].map fun pr =>
    String.join (entries.map fun m => b01 (admits p s pr m))))

/-- One machine reinstalled `count` times, each installation publishing a fresh set. -/
private def deep (base count : Nat) : Knowledge :=
  (List.range count).foldl (fun k n =>
    let key := base - 3 * n
    let k := step current k (.reinstall base)
    step current k (.published base .machine [key, key - 1, key - 2])) init

private def fnv (h : UInt32) (s : String) : UInt32 :=
  (s ++ "\n").toUTF8.foldl (fun acc b => (acc ^^^ b.toUInt32) * 16777619) h

private def hex (v : UInt32) : String :=
  String.ofList ((List.range 8).map fun i =>
    "0123456789abcdef".toList.getD ((v >>> (28 - 4 * i).toUInt32) % 16).toNat '0')

def main (args : List String) : IO Unit := do
  let full? := match args with
    | ["--full", p] => some p
    | _ => none
  let mut full : Array String := #[]
  IO.println s!"CONST|{paramsStr current}"
  for p in variants do
    IO.println s!"ADMITS|{paramsStr p}|{admitted p}"
  for base in [2147483647, 2147483648, 4294967295, 4294967296, 18446744073709551615] do
    for count in [1, 32, 48] do
      let k := deep base count
      let last := base - 3 * (count - 1)
      IO.println s!"DEEP|{base}|{count}|{k.pins.length}|{k.publicationGroups.length}|{opt pinStr (pinFor k base .installed)}|{chk (check k base .installed last)}|{chk (check k base .installed (last + 1))}"
  let count := variants.length
  for id in List.range (count * 80) do
    let p := variants.getD (id % count) current
    let mut rng : UInt64 := (id.toUInt64 + 1) * 0x9e3779b97f4a7c15
    let mut k := run p init (prelude (id / count % 4))
    let mut hashes := (fields p k).map (fnv 2166136261)
    for n in List.range 24 do
      let (event, rng') := (genEvent k).run rng
      rng := rng'
      k := step p k event
      let now := fields p k
      hashes := List.zipWith fnv hashes now
      if full?.isSome then full := full.push s!"STEP|{id}|{n}|{String.intercalate "|" now}"
    IO.println s!"TRACE|{id}|{String.intercalate "|" (hashes.map hex)}"
  match full? with
  | some p => IO.FS.writeFile p (String.intercalate "\n" full.toList ++ "\n")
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
