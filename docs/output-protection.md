# Exact-copy output protection in the PoC

Output protection looks for exact raw copies, and in published text also for pieces left at a cut
(see below). Held credentials receive an exact-byte check:
seed and derived keys, the local data key, credit account credentials, account and live session
inference keys, the held application inference key, and provider and deployment relay keys.
Provider and deployment relay keys are checked as their canonical lowercase hex text. A credential
that has been discarded has no retained output filter. Values that merely look like credentials
receive no special treatment.

Operator email addresses entered for provider verification also join the held exact-byte values,
including replaced addresses, rebuilt from encrypted journal custody on unlock. Only the email
field contents of an `email_entered` record are exempt from journal public-byte scanning. Account
responses remain private worker input: their address is compared byte for byte and never added to
reports, task views or inference requests. The page receives only verification status and whether
an address was entered; it never receives the stored address.

Row 23 is removed from this PoC. There is no scan-reference inventory, loader, reload,
readiness barrier, synthetic producer or keyed window scanner. It returns with `place_secret`
in twr-ggw.23; a placed secret added then joins the held-credential check. Today a discarded
application inference key has no retained filter, and the rescue root password retains only
declared-field withholding.

The boundary checks original output bytes and structured string fields before serializing requests,
journal records, reports or cards, then checks the serialized bytes for exact copies introduced by
framing or escaping. Journal custody exemptions cover only credential field contents; public metadata
and framing are checked. Protocol parsing still reads response JSON and decodes the job record's
explicitly typed byte fields. Output text is never interpreted as another JSON document, an escaped
literal, hex, percent escapes or base64. Encoded and transformed copies pass. The final
inference request body retains its exact held-credential check.

Published text is also checked for pieces, because a long text may have been cut inside a secret. A
piece of 8 bytes or more is taken out where a text ends with the start of a held value or starts with
the end of one, and where such a start stands before a cut mark (`…`, or `[truncated]` on a new line).
At the ends of a text, two things stay: a whole text under 64 bytes that is nothing but such a piece, and
the 8 letters of a recovery phrase's first or last word when nothing more of the phrase is there, because
fixed texts contain the same letters, also inside a longer word such as `incomplete`. Before a cut mark
they are taken out. Pieces elsewhere in a text, or shorter ones, pass. Journal records and the final
request body are checked for full copies only.

Operator inference keys entered for an own endpoint are also kept in the vault, encrypted, as held
values only (`twr-tbj`). After a reload the worker no longer has the entered key, while recovery
already reads command output; the kept copy protects that output from unlock on. Requests still use
only the key entered in the running worker, so a reload still asks for it again.

Kept page bodies follow the holdings (`twr-uyd`). Every report and every task or delivery details
reply carries a holdings stamp: a local ordinal that advances whenever the complete held inventory
changes, computed on each publication with no cache. The page draws a kept task or delivery
entry only under the newest stamp it has seen from the current worker, and reads older entries
again. Only the ordinal crosses to the page.

The assembled page is checked as a whole (`twr-xkh51`). After each render the page sends its
rendered text and attribute values, in document order with no separator, to the worker, which
answers only whether a held value appears. A held value that only forms where the page joins
separate parts (a heading and an attribute, adjacent text nodes) hides the app's content and drops
kept details until a later assembled page passes. The page keeps unchecked content hidden and
shows it only after the worker accepted the same text and holdings stamp. A newer render stays
hidden while its check runs. The worker's yes/no reply can confirm a guessed held value to
compromised page script (`twr-6gdbr`).

Matches produce visible markers. A marker collision or final serialization hit withholds output. There is no protection-work guard, decoding-depth pause, clean-record
memo or protection warm-up.

Journal writes are version 5 (version 4 plus the operator key record) and reads accept versions 2,
4 and 5; a later version is refused unchanged as a vault from a newer Farseed (`docs/upgrade.md`). Earlier provider-protection
fingerprint records still decode and are ignored. Existing records are neither rewritten nor
resealed. Plain file transfers and application-key placement retain their existing flows.

Successful inference replies are classified for cut-off before protection. A truncated reply is
discarded and the existing completion cap can advance from 4000 to 8000 to 16000. For complete
replies the boundary checks message content, call IDs, function names, raw argument strings and
parsed arguments. Error messages are protected before they become diagnostics. Reasoning text and
unused response metadata are discarded: they are never journaled, shown, logged or sent onward,
and receive no protection pass. Any used field with an exact held-credential copy refuses the reply.

Removing row 23 contradicts `SEC-5` and ADR-0041's placed-secret requirements. This branch claims
no specification conformance, including the separate occurrence-custody and finalizer requirements.
