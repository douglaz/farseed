import TauWeb.Confinement

open Lean TauWeb.Confinement

def vectors (input results : String) : Except String Unit := do
  let cases : List (List Nat × List (List Nat)) ← fromJson? (← Json.parse input)
  let actual : List (Option (List Nat)) ← fromJson? (← Json.parse results)
  unless !cases.isEmpty && cases.length == actual.length do throw "vector count"
  for (body, held) in cases, result in actual, i in [:cases.length] do
    let expected := redactBytes (body.map Nat.toUInt8) some (held.map (·.map Nat.toUInt8))
    unless expected.toOption.map (·.map UInt8.toNat) == result do throw s!"vector {i}"

/- Each admitted identity has one immutable account and no renewal. The latest
read is invalidated at intent, even when its reply never arrives. -/
structure Entry where
  ledger : Ledger := {}
  cap : Nat := 0
  latest : Option String := none
  off : Bool := false

def natural (s : String) : Except String Nat :=
  match s.toNat? with
  | some n => .ok n
  | none => .error "invalid number"

def amount (digits : Nat) (s : String) : Except String Nat := do
  match s.splitOn "." with
  | [n] => return (← natural n) * 10^digits
  | [n, f] =>
    unless f.length ≤ digits do throw "precision"
    return (← natural n) * 10^digits + (← natural f) * 10^(digits - f.length)
  | _ => throw "invalid decimal"

def update (digits : Nat) (e : Entry) (kind : String) (args : List String) :
    Except String Entry := do
  let t : Terms := ⟨e.cap, 10^(digits - 2), false, 0⟩
  let s := e.ledger
  match kind, args with
  | "read", [n] => return { e with latest := some n, off := false }
  | "answer", [n, b] =>
    unless b == "true" || b == "false" do throw "invalid read"
    if e.latest != some n then return e
    return { e with off := b == "true" }
  | "mint", [cap, requested] =>
    let terms := { t with cap := ← natural cap }
    unless (← amount digits requested) == terms.limit do throw "mint cap"
    let (next, release) := advance terms s (.mint ⟨0, e.off⟩ none)
    unless release == .body do throw "mint refused"
    return { e with ledger := next, cap := terms.cap }
  | "charge", [value] =>
    unless !s.reads.isEmpty do throw "charge without mint"
    let next := (advance t s (.usage false (← amount digits value))).1
    unless next.first ≤ t.limit do throw "overspend"
    return { e with ledger := next }
  | "end", [] => return { e with ledger := (advance t s .endWork).1 }
  | "command", [] | "body", [] =>
    let cmd := kind == "command"
    let (_, release) := advance t s (if cmd then .command else .body)
    unless release == (if cmd then .command else .body) do throw "release after end"
    return e
  | _, _ => throw "bad event"

def replay (input : String) : Except String Unit := do
  let rows := input.trimAscii.toString.splitOn "\n"
  let digits := rows.foldl (fun d row => max d ((row.splitOn ".").getD 1 "").length) 2
  let mut entries : Std.HashMap String Entry := {}
  let mut begun := false
  let mut count := 0
  for line in rows, i in [:rows.length] do
    match line.splitOn " " with
    | ["begin"] => entries := {}; begun := true
    | ["open", id] =>
      unless begun && !entries.contains id do throw "invalid admission"
      entries := entries.insert id {}
    | ["cleanup"] => unless begun do throw "missing start"
    | kind :: id :: args =>
      let some e := entries[id]? | throw "unknown identity"
      match update digits e kind args with
      | .error reason => throw s!"line {i+1}: {reason}"
      | .ok next => entries := entries.insert id next
      count := count + 1
    | _ => throw "malformed event"
  unless count > 0 do throw "empty trace"

def main (args : List String) : IO Unit := do
  match args with
  | ["vectors", input, results] =>
    IO.ofExcept (vectors (← IO.FS.readFile input) (← IO.FS.readFile results))
  | ["trace", path] => IO.ofExcept (replay (← IO.FS.readFile path))
  | _ => throw (IO.userError "expected vectors INPUT RESULTS or trace FILE")
