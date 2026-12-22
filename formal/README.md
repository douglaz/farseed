# Confinement checks

Run `python3 formal/check.py` at the repository root with the dependencies
pinned in the confinement workflow. The specification checkout needs full
history. The app keeps its original specification pin. The comparison builds
only the requirement tags and confinement definitions from the later revision.

## SEC-5

The checks take prepared bytes and supplied holdings. They exclude credential
enumeration, field selection, wiping, the long-value index and publication
rules. The bounded proofs compile source excerpts from the product.

* The merge loop takes zero to three nonempty sorted intervals over six
  positions. Three permit chained overlap, containment and an independent
  interval. Six positions also allow gaps and touching ranges. At an arbitrary
  position, coverage must equal the union and a marker starts exactly where
  no interval connects a covered byte to its predecessor. Slicing and loop
  unwinding checks stay enabled. Sorting is a precondition here.
* The final scan takes any candidate of zero to twelve bytes and two arbitrary
  values of lengths two and one. This includes a marker with both neighboring
  bytes, matches inside it and crossings at either edge. The check inspects
  every returned byte independently of the matcher and requires the same length.
* Concrete cases run collection, sorting, replacement and rescan together,
  including overlap, adjacent markers and a value spanning the entire marker.
  The combined symbolic proof was retired for cost. Controls merge touching
  intervals, skip the rescan and append an unchecked byte.
* Both implementations read the same generated corpus. A refusal must match
  a refusal and a success must match byte for byte. The control substitutes
  a success for a refusal.

## STA-23

Replay uses the one-slot terms, with one account per fixture. The input
records successful appends, runtime endings and observed request bodies.
Command intents are conservative release points. A mint intent consumes
the slot even on reply loss. A pending read invalidates previous evidence.
Amounts use the maximum observed decimal precision, at least hundredths.
Late charges and cleanup remain possible. Only reported spend is visible.

The release gate supplies no STA-23 trace stream. Replay covers seven offline
journal and transport fixtures, with controls for missing and empty traces.
Capture completeness, durable recovery of endings and issuer enforcement are
outside this coverage. The separate workflow reports failures independently
of the quick gate.
