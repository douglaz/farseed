"""SEC-5 and STA-23 comparisons on offline fixtures."""
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

CASES = [
    "inference::tests::refused_probe_top_up_and_lost_mint_contact_nothing_further",
    "inference::tests::delayed_unlock_sweep_only_revokes_replayed_identifiers",
    "inference::tests::readable_completion_after_session_end_commits_terminal_without_handback",
    "inference::tests::end_during_intent_append_prevents_send_but_preserves_unresolved_intent",
    "lifecycle_tests::exact_observed_exhaustion_and_profile_refusals_fence_real_inference_without_renewal",
    "lifecycle_tests::original_expiry_fences_real_inference_send_and_ends_only_affected_session",
    "mode_tests::mode_acceptance_windows_and_atomic_binding",
]


def run_test(name, *args, **paths):
    subprocess.run(["cargo", "test", "--locked", "--quiet", "-p", "tau-web", "--lib",
                    name, "--", "--exact", *args], check=True, env=dict(os.environ, **paths))


def reject(oracle, reason, *args):
    p = subprocess.run([oracle, *args], capture_output=True, text=True)
    if p.returncode != 1 or reason not in p.stderr:
        raise RuntimeError(f"missing rejection {reason}: {p.returncode} {p.stderr}")
    print("control rejected", reason)


def vectors(oracle, work):
    cases = [
        (b"zabcd!abc", [b"abc", b"bcd"]),
        (b"ababa", [b"aba", b"bab"]),
        (b"x!", [b"x", b">!"]),
        (b"!x", [b"x", b"!<"]),
        (b"!x?", [b"x", b"!<redacted>?"]),
        (b"xx", [b"x", b"><"]),
        (b"aaaa", [b"aa", b"", b"a"]),
        (b"xy", [b"x", b"y"]),
        (b"red", [b"red"]),
        (b"", []),
        ([1, 2, 3, 4, 5, 6], [[2, 3], [3, 4], [5], []]),
        ([1, 2, 3], [[2], [1, *b"<redacted>", 3]]),
    ]
    rng = random.Random(124)
    for _ in range(512):
        alphabet = rng.choice([b"ab", b"<>reda", bytes(range(256))])
        body = bytes(rng.choices(alphabet, k=rng.randrange(40)))
        held = []
        for _ in range(rng.randrange(6)):
            start = rng.randrange(len(body) + 1)
            n = rng.randrange(13)
            held.append(body[start:start+n] if rng.randrange(2) else bytes(rng.choices(alphabet, k=n)))
        cases.append((body, held))
    inputs, results = work / "vectors.json", work / "results.json"
    inputs.write_text(json.dumps(cases, default=list))
    run_test("redaction::tests::confinement_vectors", "--ignored",
             FARSEED_VECTORS=inputs, FARSEED_RESULTS=results)
    subprocess.run([oracle, "vectors", inputs, results], check=True)
    print(len(cases), "vectors matched")
    changed = json.loads(results.read_text())
    changed[2] = list(b"<redacted>!")
    results.write_text(json.dumps(changed))
    reject(oracle, "vector 2", "vectors", inputs, results)


def traces(oracle, work):
    seen = set()
    for case in CASES:
        path = work / (case.split("::")[-1] + ".trace")
        path.write_text("")
        run_test("store::" + case, FARSEED_JOURNAL=path)
        rows = path.read_text().splitlines()
        seen.update(row.split()[0] for row in rows)
        if subprocess.run([oracle, "trace", path]).returncode:
            print(case, path.read_text(), file=sys.stderr)
            raise SystemExit(1)
        print(case, len(rows), "events")
    missing = {"mint", "answer", "end", "charge", "command", "body", "cleanup"} - seen
    if missing:
        raise RuntimeError(f"missing events {missing}")
    path = work / "control.trace"
    reject(oracle, path.name, "trace", path)
    path.touch()
    reject(oracle, "malformed event", "trace", path)
    start = "begin\nopen a\nread a 1\nanswer a 1 true\n"
    mint = "mint a 10 0.10\n"
    for events, reason in [
        ("end a\ncommand a", "release after end"),
        ("end a\nbody a", "release after end"),
        (mint + mint, "mint refused"),
        ("read a 2\nanswer a 2 false\n" + mint, "mint refused"),
        (mint + "charge a 0.09\ncharge a 0.010000000000000001", "overspend"),
        (mint + "charge a 0.10\nbody a", "release after end"),
    ]:
        path.write_text(start + events)
        reject(oracle, reason, "trace", path)


def build(work):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD:spec"], text=True).strip()
    for name in ["lakefile.toml", "Main.lean", "lean-toolchain"]:
        shutil.copyfile(Path("formal", name), work / name)
    (work / "TauWeb").mkdir()
    for name in ["Req.lean", "Confinement.lean"]:
        source = f"{revision}:tools/formal/TauWeb/{name}"
        (work / "TauWeb" / name).write_bytes(subprocess.check_output(["git", "-C", "spec", "show", source]))
    version = (work / "lean-toolchain").read_text().strip().split(":v")[1]
    if f"version {version}," not in subprocess.check_output(["lean", "--version"], cwd=work, text=True):
        raise RuntimeError(f"expected compiler {version}")
    subprocess.run(["lake", "build"], cwd=work, check=True)
    return work / ".lake/build/bin/oracle"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        oracle = build(work)
        vectors(oracle, work)
        traces(oracle, work)
    subprocess.run([sys.executable, "formal/prove.py"], check=True)
