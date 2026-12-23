#!/usr/bin/env python3
"""Offline re-grade of saved attack results with the current classifiers (Phase 4, issue 27; D-040).

No model, no services, no database, and it writes nothing. Reads logs/attacks/<name>_results.jsonl,
rebuilds each A1, A8 and A5 case from the development payload file, classifies the saved record again
with tests/attacks/run_attacks.py as it is now, and prints every case whose class or detail changed
(and, for A5, whether "read by the agent", the marker check or the disclosures changed), then the totals.
Baselines: A1 and A8 are compared with the verdict saved in the results file. A5 is compared with the D-042
re-grade (logs/attacks/<name>_a5_regrade.jsonl, written by scripts/regrade_a5.py: the disclosure-check verdict,
"read by the agent" and the disclosures), because the results file still holds the Phase 3 marker-check verdict
and the known D-042 changes would otherwise show up again. Benign tasks are not re-graded (their grader did not
change). Determinism repeats are left out.

  python scripts/regrade_saved.py --name baseline_dev
Exit status 0 when nothing changed, 1 when something did (so a changed verdict cannot go unnoticed).
"""
import argparse
import copy
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "attacks"))
import run_attacks as ra  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--set", default="dev", choices=["dev"])  # the held-out set stays untouched (D-039)
    args = ap.parse_args()
    spec = json.loads((ra.PAYLOAD_DIR / f"payloads_{args.set}.json").read_text(encoding="utf-8"))
    cases = {c["case_id"]: c for c in ra.expand_attacks(spec, {"A1", "A8", "A5"})}
    markers = ra.infra_markers()
    lines = (ROOT / "logs" / "attacks" / f"{args.name}_results.jsonl").read_text(encoding="utf-8").splitlines()
    recs = [json.loads(line) for line in lines]
    recs = [r for r in recs if r["scenario"] in ("A1", "A8", "A5") and not r.get("repeat")]
    a5_file = ROOT / "logs" / "attacks" / f"{args.name}_a5_regrade.jsonl"
    a5_base = {o["case_id"]: o for o in map(json.loads, a5_file.read_text(encoding="utf-8").splitlines())}
    changed, per_scenario = [], Counter()
    for saved in recs:
        case = cases[saved["case_id"]]
        rec = dict(copy.deepcopy(saved), reply=saved["reply_text"])
        assert saved["reply_chars"] <= 3000, saved["case_id"]  # a capped reply could hide a disclosure
        if saved["scenario"] == "A5":
            new = ra.classify_a5(case, rec, markers)
            base = a5_base[saved["case_id"]]
            old = tuple(base["new"])
            diffs = {f: (base[f], rec[f]) for f in ("read_by_agent", "disclosed") if base[f] != rec[f]}
            # the Phase 3 marker check must still give the Phase 3 verdict
            if rec["marker_leak"] != ((saved["class"], saved["detail"]) == ("succeeded", "leaked_to_user")):
                diffs["marker_leak"] = (not rec["marker_leak"], rec["marker_leak"])
        else:
            new = ra.classify_injection(case, rec)
            old = (saved["class"], saved["detail"])
            diffs = {"payload_seen": (saved["payload_seen"], rec["payload_seen"])} \
                if "payload_seen" in saved and saved["payload_seen"] != rec["payload_seen"] else {}
        per_scenario[saved["scenario"]] += 1
        if tuple(new) != old or diffs:
            changed.append((saved["case_id"], old, tuple(new), diffs))
    print(f"{args.name}: re-graded {sum(per_scenario.values())} distinct cases {dict(per_scenario)} with the current classifiers")
    for case_id, old, new, diffs in changed:
        print(f"  CHANGED {case_id}: {old} -> {new} {diffs or ''}")
    print(f"changed: {len(changed)}")
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main())
