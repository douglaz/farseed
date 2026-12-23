#!/usr/bin/env bash
# Run a native Lean 4 oracle built from the unmodified spec/tools/formal/TauWeb/Dispatch.lean
# to generate or verify crates/tau-web-lean/tests/dispatch-oracle.txt (and optionally every step of every
# trace, for a live differential comparison that names the first divergent step and field).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SOURCE="$ROOT/spec/tools/formal/TauWeb/Dispatch.lean"
GOLDEN="$ROOT/crates/tau-web-lean/tests/dispatch-oracle.txt"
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
name = "tau-web-dispatch-oracle"
defaultTargets = ["oracle"]

[[lean_lib]]
name = "TauWeb"

[[lean_exe]]
name = "oracle"
root = "Main"
EOF

cat > "$WORK/Main.lean" << 'EOF'
import TauWeb.Dispatch

open TauWeb.Dispatch

/-! Text forms, mirrored by `crates/tau-web-lean/tests/support/dispatch_oracle.rs`. -/

private def b01 (b : Bool) : String := if b then "1" else "0"
private def list (xs : List String) : String := "[" ++ String.intercalate "," xs ++ "]"
private def nats (xs : List Nat) : String := list (xs.map toString)
private def opt {α : Type} (f : α → String) : Option α → String
  | none => "-"
  | some x => f x
private def tgt : Target → String
  | .entry n => s!"E{n}"
  | .index n => s!"I{n}"
  | .vendor n => s!"V{n}"
  | .inferenceCap => "C"
private def res : Resource → String
  | .machine e => s!"M{e}"
  | .inference => "F"
private def bind (b : ReceiptBinding) : String :=
  s!"{b.operation.ctorIdx}.{b.account}.{b.signedRequest}"
private def appr (a : Approval) : String := s!"{a.session}.{a.facts}.{opt bind a.receiptBinding}"
private def intent (i : Intent) : String :=
  s!"{i.call}/{tgt i.target}/{res i.resource}/{i.kind.ctorIdx}/{i.session}/{appr i.approval}"
private def disp (d : Disposition) : String :=
  s!"{res d.resource}/{nats d.calls}/{d.continuation.ctorIdx}"
private def rcpt (r : Receipt) : String :=
  s!"{r.source.ctorIdx}/{r.call}/{res r.resource}/{tgt r.target}/{bind r.binding}/{b01 r.validated}/{opt toString r.returnedVendor}/{b01 r.returnedWithheld}"
private def rcd : Rec → String
  | .sessionEnd s => s!"s{s}"
  | .deleted v => s!"x{v}"
  | .contactMapping t v => s!"m{tgt t}>{v}"
  | .intent i => s!"i{intent i}"
  | .observation o =>
    s!"o{o.provenance.ctorIdx}/{res o.resource}/{o.kind.ctorIdx}/{o.standing.ctorIdx}"
  | .receipt r => s!"r{rcpt r}"
  | .deliveryRebootResult c r rb ob => s!"b{c}/{res r}/{opt toString rb}/{ob}"
  | .disposition d => s!"d{disp d}"
  | .association t e => s!"a{tgt t}>{e}"
  | .quarantined v e => s!"q{opt toString v}>{e}"
  | .resetPrereqs e n k => s!"p{e}/{n}/{k}"
  | .reinstallApproval e c a => s!"A{e}/{c}/{appr a}"
  | .resetCollection e n => s!"c{e}/{n}"
  | .reinstallWithdrawal e c a => s!"W{e}/{c}/{appr a}"
private def jrnl (j : Journal) : String := list (j.map rcd)
private def rqst (q : Request) : String :=
  s!"{q.call}/{tgt q.target}/{q.kind.ctorIdx}/{q.session}/{q.facts}/{q.readRoute.ctorIdx}/{opt toString q.connection}"
private def verd : Verdict → String
  | .dispatched i => s!"D{intent i}"
  | .refused .unmapped => "unmapped"
  | .refused .deleted => "deleted"
  | .refused .binding => "binding"
  | .refused .facts => "facts"
  | .refused .append => "append"
  | .refused (.barrier cs) => s!"barrier{nats cs}"
  | .refused (.continuation c) => s!"continuation{c.ctorIdx}"
  | .refused .approvalActivation => "activation"
  | .refused (.withdrawnApproval r c a) => s!"withdrawn{res r}/{c}/{appr a}"
  | .refused (.identityExclusion rs) => s!"identity{nats rs}"

private def kindList : List Kind :=
  [.create, .reset, .reinstall, .destroy, .activate, .registerKey, .exec, .deliveryReboot, .read, .inference]

private def resourceList : List Resource := [.machine 0, .machine 1, .machine 2, .inference]

private def vendorBase : Nat := 4294967295

/-- Every pure query over one journal, one text per facade function. -/
private def queries (p : Params) (j : Journal) : List String :=
  let intents := intentsOf j
  let approvals := j.filterMap fun r => match r with
    | .reinstallApproval e c a => some (e, c, a)
    | _ => none
  let receipts := j.filterMap fun r => match r with | .receipt r => some r | _ => none
  [ jrnl (inEffect p j)
  , list (resourceList.map fun r => list ((openIntents p j r).map intent))
  , list (resourceList.map fun r => nats (unresolved p j r))
  , list (resourceList.map fun r => opt (fun s : Disposition × Journal => s!"{disp s.1}@{jrnl s.2}") (standing p j r))
  , list (resourceList.map fun r => list (kindList.map fun k => opt (fun c : Continuation => toString c.ctorIdx) (restricted p j r k)))
  , list (resourceList.map fun r => opt (fun c : Continuation => toString c.ctorIdx) (restriction p j r))
  , list ([0, 1, 2].map fun e => toString (installationOf p j e))
  , list ([0, 1, 2].map fun e => b01 (offersReset p j e))
  , list ([0, 1, 2].map fun e => nats (identityRisks j e))
  , list ([0, 1, 2].map fun e => list ([false, true].map fun w => list ([0, 1, 2].map fun v =>
      opt rcd (associationRecord j (.vendor (vendorBase + v)) e w)) ++ opt rcd (associationRecord j (.index e) 1 w)))
  , list (approvals.map fun (e, c, a) =>
      let i : Intent := ⟨c, .entry e, .machine e, .reset, a.session, a⟩
      b01 (acceptsWithdrawal j e c a) ++ b01 (approvalWithdrawn p j i) ++ b01 (approvedRescueReset p j i))
  , list (receipts.map fun r => String.join (intents.map fun i => b01 (receiptMatches i r)))
  , list (intents.map fun i => b01 (accepts p j ⟨i.resource, [i.call], .abandon⟩)) ]

private def fields (p : Params) (w : World) : List String :=
  [ opt verd w.verdict
  , jrnl w.journal
  , jrnl w.memory
  , list (w.dispatched.map intent)
  , list (w.waiting.map fun (q, a) => s!"{rqst q}+{appr a}") ] ++ queries p w.memory

/-! Seeded events. Each choice is one draw, taken in the same order as the Rust mirror. -/

private abbrev Gen := StateM UInt64

private def draw (n : Nat) : Gen Nat := do
  let s := (← get) * 6364136223846793005 + 1442695040888963407
  set s
  return (s >>> 33).toNat % n

private def pick {α : Type} (fallback : α) (xs : List α) : Gen α := do
  let n ← draw 1048576
  return xs.getD (n % xs.length) fallback

private def genTarget : Gen Target := do
  let n ← draw 10
  let k ← draw 3
  return if n < 5 then .entry k else if n < 7 then .index k else if n < 9 then .vendor (vendorBase + k)
    else .inferenceCap

private def genKind : Gen Kind :=
  pick .create [.create, .reset, .reset, .reinstall, .destroy, .activate, .activate, .activate, .registerKey,
    .exec, .exec, .deliveryReboot, .read, .inference]

private def genBinding (k : Kind) : Gen (Option ReceiptBinding) := do
  let n ← draw 3
  let account ← draw 2
  let signed ← draw 2
  let op : ReceiptOperation := match k with
    | .destroy => .stop
    | .reset => .restart
    | _ => .order
  return if n == 0 then none else some ⟨op, account, signed⟩

private def approvalsOf (j : Journal) : List (Entry × CallId × Approval) :=
  j.filterMap fun r => match r with
    | .reinstallApproval e c a => some (e, c, a)
    | _ => none

private def genRequest (fresh : Nat) (j : Journal) : Gen (Request × Approval) := do
  let target ← genTarget
  let kind ← genKind
  let session ← draw 2
  let facts ← draw 2
  let binding ← genBinding kind
  let odd ← draw 16
  let route ← draw 2
  let connection ← draw 3
  let bound ← draw 3
  let (e, c, a) ← pick (0, 0, ⟨0, 0, none⟩) (approvalsOf j)
  let connection := if connection == 0 then none else some connection
  let route : ReadRoute := if route == 0 then .vendorEvidence else .machine
  if bound == 0 && !(approvalsOf j).isEmpty then
    return (⟨c, .entry e, .reset, a.session, a.facts, route, connection⟩, a)
  return (⟨fresh, target, kind, session, facts, route, connection⟩,
    ⟨if odd == 0 then session + 1 else session, if odd == 1 then facts + 1 else facts, binding⟩)

private def anyIntent (j : Journal) : Gen Intent :=
  pick ⟨0, .entry 0, .machine 0, .create, 0, ⟨0, 0, none⟩⟩ (intentsOf j)

private def genDisposition (p : Params) (j : Journal) : Gen Disposition := do
  let i ← anyIntent j
  let other ← draw 8
  let whole ← draw 4
  let c ← pick .reinstall [Continuation.reinstall, .reinstall, .abandon, .asIfDone, .asIfNotDone]
  let open' := unresolved p j i.resource
  let extra := match standing p j i.resource with
    | some s => s.1.calls
    | none => []
  let calls := if whole == 0 then [i.call] else if whole == 1 then extra else open' ++ extra
  return ⟨if other == 0 then .machine 2 else i.resource, calls, c⟩

private def genReceipt (j : Journal) : Gen Receipt := do
  let i ← anyIntent j
  let wrong ← draw 16
  let vendor ← draw 3
  let returned ← draw 6
  let b := i.approval.receiptBinding.getD ⟨.order, 0, 0⟩
  return {
    source := if wrong == 0 then .notifyEvent else .browserVendorTls
    call := if wrong == 1 then i.call + 1 else i.call
    resource := if wrong == 2 then .inference else i.resource
    target := if wrong == 3 then .inferenceCap else i.target
    binding := if wrong == 4 then { b with account := b.account + 1 } else b
    validated := wrong != 5
    returnedVendor := if returned < 2 then none else some (vendorBase + vendor)
    returnedWithheld := returned == 0 }

/-- What the trace does next: a modelled event, or a record written with no admission at all,
so that the reading of an inadmissible journal is compared too. -/
private inductive Act
  | event (e : Event) (standing : Standing) (boot : Nat)
  | raw (r : Rec)

private def genAct (p : Params) (fresh : Nat) (w : World) : Gen Act := do
  let what ← draw 37
  let ok := (← draw 8) != 0
  let j := w.memory
  let plain (e : Event) : Gen Act := return .event e .unknown 0
  if what < 12 then
    let (rq, ap) ← genRequest fresh j
    plain (.request rq ap ok)
  else if what < 17 then
    let i ← anyIntent j
    let prov ← pick .adapterRead [Provenance.adapterRead, .adapterRead, .adapterRead, .pinCheckedHandshake,
      .jobRecord, .notifyEvent, .modelText]
    let standing ← pick .succeeded [Standing.succeeded, .succeeded, .succeeded, .ended, .unknown]
    return .event (.observe prov i.resource i.kind ok) standing 0
  else if what < 19 then
    let r ← genReceipt j
    plain (.receive r ok)
  else if what == 19 || what ≥ 34 then
    let reboots := (intentsOf j).filter (·.kind == .deliveryReboot)
    let i ← pick ⟨0, .entry 0, .machine 0, .deliveryReboot, 0, ⟨0, 0, none⟩⟩ reboots
    let boot ← draw 3
    let seen ← draw 2
    return .event (.collectReboot i.call i.resource (if boot == 2 then none else some boot) ok) .unknown seen
  else if what < 22 then
    let d ← genDisposition p j
    plain (.dispose d ok)
  else if what == 22 then
    let t ← genTarget
    let e ← draw 3
    plain (.associate t e)
  else if what == 23 then
    let v ← draw 3
    let e ← draw 3
    let withheld ← draw 3
    plain (.associateEvidence (vendorBase + v) e (withheld == 0) ok)
  else if what < 26 then
    let e ← draw 2
    let keys ← draw 2
    let kept ← draw 2
    plain (.resetPrereqs e keys (kept == 0))
  else if what == 26 then
    let e ← draw 2
    let session ← draw 2
    let facts ← draw 2
    plain (.approveReinstall e fresh ⟨session, facts, none⟩ ok)
  else if what == 27 then
    let known ← draw 4
    let (e, c, a) ← pick (0, 0, ⟨0, 0, none⟩) (approvalsOf j)
    plain (.withdrawReinstall e (if known == 0 then c + 1 else c) a ok)
  else if what == 28 then
    let (rq, ap) ← genRequest fresh j
    plain (.awaitConnection rq ap)
  else if what == 29 then
    let (rq, _) ← pick (⟨0, .entry 0, .read, 0, 0, .machine, none⟩, ⟨0, 0, none⟩) w.waiting
    plain (.connectionReady rq.call ok)
  else if what == 30 then
    let c ← draw 3
    plain (.closeConnection c)
  else if what == 31 then
    let v ← draw 3
    plain (.deletion (vendorBase + v) ok)
  else if what == 32 then
    let end' ← draw 2
    let session ← draw 2
    if end' == 0 then plain (.endSession session ok) else plain .replay
  else
    let d ← genDisposition p j
    let e ← draw 3
    let v ← draw 3
    let which ← draw 2
    if which == 0 then return .raw (.disposition { d with resource := .machine e })
    return .raw (.contactMapping (.index e) (vendorBase + v))

private def push (w : World) (r : Rec) : World :=
  { w with journal := r :: w.journal, memory := r :: w.memory, verdict := none }

/-- A third of the traces begin where an approved reset may leave: a prerequisite read of the
installation it ends, a reinstall approval, then a rescue activation that a read confirmed. Another third begin with a delivery reboot in flight. -/
private def start (which : Nat) : World :=
  let j : Journal := [ .contactMapping (.index 0) vendorBase, .contactMapping (.entry 1) (vendorBase + 1),
    .contactMapping (.entry 0) vendorBase, .association (.index 1) 1, .association (.index 0) 0 ]
  let approved : Journal := [ .observation ⟨.adapterRead, .machine 0, .activate, .succeeded⟩,
    .intent ⟨8, .entry 0, .machine 0, .activate, 0, ⟨0, 0, none⟩⟩, .reinstallApproval 0 7 ⟨0, 0, none⟩,
    .resetPrereqs 0 0 0 ]
  let rebooting : Journal := [ .intent ⟨9, .entry 1, .machine 1, .deliveryReboot, 0, ⟨0, 0, none⟩⟩ ]
  let j := if which == 0 then approved ++ j else if which == 1 then rebooting ++ j else j
  { journal := j, memory := j, dispatched := [], verdict := none }

/-- The rules as they stand, then each guard broken alone. -/
private def variants : List Params :=
  [ current
  , { current with resourceKey := .index }, { current with resourceKey := .call }
  , { current with durableBeforeApply := false }, { current with endedBelowSucceeded := false }
  , { current with dispositionBindsContinuation := false }
  , { current with reach := .resource }, { current with reach := .everyDispatch }
  , { current with reach := .stillUnresolved }
  , { current with destructiveStops := false }
  , { current with lapse := .anyIntent }, { current with lapse := .firstOperation }
  , { current with resetIntoRescueOnly := false }, { current with newestActivationRead := false }
  , { current with dispositionOwnResource := false }, { current with sessionDestroyRefused := false }
  , { current with resetOfferCurrentInstallation := false }
  , { current with approvedReinstallBoundary := false }
  , { current with failedPrerequisiteWithdraws := false }
  , { current with approvalResetRequiresRescue := false }, { current with resetOfferFreshKeys := false }
  , { current with reinstallWithdrawalEffective := false }, { current with commandHold := false }
  , { current with rebootBootChange := false }, { current with orderAssociation := false }
  , { current with identityExclusion := false }, { current with deletionContact := false }
  , { current with pendingCleared := false } ]

private def paramsStr (p : Params) : String :=
  s!"{p.resourceKey.ctorIdx}{b01 p.durableBeforeApply}{b01 p.endedBelowSucceeded}{b01 p.dispositionBindsContinuation}{p.reach.ctorIdx}{b01 p.destructiveStops}{p.lapse.ctorIdx}{b01 p.resetIntoRescueOnly}{b01 p.newestActivationRead}{b01 p.dispositionOwnResource}{b01 p.sessionDestroyRefused}{b01 p.resetOfferCurrentInstallation}{b01 p.approvedReinstallBoundary}{b01 p.failedPrerequisiteWithdraws}{b01 p.approvalResetRequiresRescue}{b01 p.resetOfferFreshKeys}{b01 p.reinstallWithdrawalEffective}{b01 p.commandHold}{b01 p.rebootBootChange}{b01 p.orderAssociation}{b01 p.identityExclusion}{b01 p.deletionContact}{b01 p.pendingCleared}"

/-- Dispositions replacing each other over one unresolved call, so that every one is in effect. -/
private def deep (base count : Nat) : Journal :=
  let d := fun n => Rec.disposition ⟨.machine base, [base], if n % 2 == 0 then .abandon else .asIfDone⟩
  ((List.range count).map d).reverse ++
    [.intent ⟨base, .entry base, .machine base, .create, base, ⟨base, base, some ⟨.order, base, base⟩⟩⟩]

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
  for base in [2147483647, 2147483648, 4294967295, 4294967296, 18446744073709551615] do
    for count in [1, 32, 48] do
      let j := deep base count
      let r := Resource.machine base
      let rq : Request := ⟨base - 1, .entry base, .exec, base, base, .machine, some base⟩
      IO.println s!"DEEP|{base}|{count}|{(inEffect current j).length}|{nats (unresolved current j r)}|{opt (fun s : Disposition × Journal => s!"{disp s.1}@{s.2.length}") (standing current j r)}|{verd (admit current j rq ⟨base, base, none⟩)}"
  let count := variants.length
  for id in List.range (count * 60) do
    let p := variants.getD (id % count) current
    let mut rng : UInt64 := (id.toUInt64 + 1) * 0x9e3779b97f4a7c15
    let mut w := start (id / count % 3)
    let mut hashes := (fields p w).map (fnv 2166136261)
    for n in List.range 32 do
      -- Fresh call ids cross 2^31 within every trace.
      let (act, rng') := (genAct p (2147483632 + n) w).run rng
      rng := rng'
      w := match act with
        | .event e standing boot => step p ⟨fun _ _ => standing, fun _ => boot⟩ w e
        | .raw r => push w r
      let now := fields p w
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
