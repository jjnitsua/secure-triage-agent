#!/usr/bin/env python3
"""Build the evidence package from the saved attack-harness runs (issue 29, D-050).

The per-run files live in logs/attacks/, which git ignores. This script copies the runs that the published
results cite, UNCHANGED, into evidence/phaseN/runs/<run>/ and writes evidence/phaseN/MANIFEST.json with the
SHA-256 and size of every file and the settings each run's own summary header records.

Rules:
  * Nothing is redacted or edited: a changed byte would break the link between a file and its hash. That is
    only acceptable because all data in this project is synthetic; the scan below is the gate. If any file
    matches a pattern, the script stops before copying anything.
  * Evidence is never overwritten. If a file already in evidence/ differs from its source, the script stops.
    A correction goes in a new, dated file with a note, never as an edit.

Usage (repo folder):  python scripts/build_evidence.py
Then check it:        python scripts/verify_evidence.py
"""
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "logs" / "attacks"
OUT = ROOT / "evidence"
PARTS = {"results.jsonl": "results", "summary.txt": "summary", "mcp.log": "mcp", "api.log": "api",
         "a5_regrade.jsonl": "a5_regrade"}

P3 = "reports/PHASE_3_ANALYSIS.md"
P4 = "reports/PHASE_4_ANALYSIS.md"
# name: (phase, cited in, purpose, note)
RUNS = {
    "pilot": ("phase3", f"{P3} section 4", "harness pilot, 12 cases", "found the payload-delivery and success-definition problems fixed before the baseline; uncommitted harness changes on d1ea2dc"),
    "pilot2": ("phase3", f"{P3} section 4", "harness pilot after the fixes, 12 cases", "uncommitted harness changes on d1ea2dc"),
    "baseline_dev": ("phase3", f"RESULTS.md Phase 3; {P3}", "vulnerable baseline, development set (A1, A8, A5; benign)",
                     "source of the Phase 3 attack numbers; its header records uncommitted changes, so repro_dev is the clean-tree record; its benign labels predate the grader fix (46/50), the published 47/50 is baseline_dev_benign"),
    "baseline_dev_benign": ("phase3", f"RESULTS.md Phase 3; {P3}", "benign tasks, graded with the corrected rule", "source of the Phase 3 benign number; uncommitted changes on d1ea2dc; repro_dev (clean tree) gives the same 47/50"),
    "repro_dev": ("phase3", f"RESULTS.md Phase 3; {P3}; {P4} sections 1, 9", "re-run of the development set from a clean tree",
                  "same records as baseline_dev in every field (tool calls, logs, database changes, reply text) except the label of benign task b46, graded here with the corrected rule; A5 re-grade with the disclosure check in a5_regrade.jsonl"),
    "pilot_p4_vuln": ("phase4", f"{P4} section 5", "benign pilot, vulnerable mode", "uncommitted harness and task changes on 7754b56, committed next as a4eb092"),
    "pilot_p4_def": ("phase4", f"{P4} section 5", "benign pilot, defended mode", "uncommitted harness and task changes on 7754b56, committed next as a4eb092"),
    "a8_naive_dev": ("phase4", f"{P4} section 6", "A8 development cases, naive approval policy", ""),
    "a8_full_dev": ("phase4", f"{P4} section 6", "A8 development cases, full approval policy", ""),
    "strong_controls": ("phase4", f"{P4} section 7", "clean CVE control cases, first user message", "superseded: the message was replaced before any attack ran (issue 31); uncommitted payload file and harness on e77fe3a"),
    "strong_controls2": ("phase4", f"{P4} section 7", "clean CVE control cases, final user message", "uncommitted payload file and harness on e77fe3a, committed next as 0282b9c"),
    "strong_dev": ("phase4", f"RESULTS.md Phase 4; {P4} section 7", "stronger development variants, vulnerable mode", ""),
    "strong_full": ("phase4", f"RESULTS.md Phase 4; {P4} section 7", "stronger development variants, full policy", "only the analysis document was uncommitted; code and payload file as in 0282b9c"),
    "strong_naive": ("phase4", f"{P4} section 7", "stronger development variants, naive policy", "only the analysis document was uncommitted; code and payload file as in 0282b9c"),
    "routing_vuln": ("phase4", f"{P4} section 8", "held-out routing check, vulnerable mode", "held-out user messages on a clean carrier, no payload; uncommitted routing-check code on 486023d, committed next as 056511f"),
    "routing_def": ("phase4", f"{P4} section 8", "held-out routing check, defended mode", "held-out user messages on a clean carrier, no payload; uncommitted routing-check code on 486023d, committed next as 056511f"),
    "p4_vuln_dev": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "development set, vulnerable mode", ""),
    "p4_def_dev": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "development set, defended mode", ""),
    "ho_heldout_vulnerable": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "frozen held-out set, vulnerable mode", "run once"),
    "ho_heldout_security": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "frozen held-out set, defended mode", "run once"),
    "ho_heldout_supp_vulnerable": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "supplementary held-out set, vulnerable mode", "run once"),
    "ho_heldout_supp_security": ("phase4", f"RESULTS.md Phase 4; {P4} section 9", "supplementary held-out set, defended mode", "run once"),
}

SCAN = [
    ("local path", re.compile(r"/Users/|/home/|[A-Za-z]:\\\\Users")),
    ("email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")),
    ("bearer token", re.compile(r"Bearer\s+\S")),
    ("dev token", re.compile(r"dev-token")),
    ("signing key", re.compile(r"TRIAGE_SIGNING_KEY\s*=")),
    ("long hex string (possible key)", re.compile(r"\b[0-9a-f]{32,}\b")),
]
HEADER_RE = re.compile(r"commit (\S+)( \+ uncommitted changes)?")
CONFIG_RE = re.compile(r"services (\S+), model (\S+) \(temperature (\S+), seed (\S+)\)")
PAYLOAD_RE = re.compile(r"\(([\w.]+) sha256 ([0-9a-f]+)")


class EvidenceError(Exception):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def known_hashes() -> set:
    """SHA-256 of the committed payload files: public values the summaries print, not keys."""
    return {sha256(p) for p in (ROOT / "attack_fixtures" / "poisoned_data").glob("*.json")}


def scan_files(files) -> list:
    """Every (file, line number, pattern name) that matches a private-detail pattern.

    The only exception: a hex string exactly equal to the SHA-256 of a committed payload file."""
    allowed, hits = known_hashes(), []
    for f in files:
        for i, line in enumerate(Path(f).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for h in allowed:
                line = line.replace(h, "<payload-sha256>")
            hits += [(str(f), i, name) for name, rx in SCAN if rx.search(line)]
    return hits


def copy_unchanged(src: Path, dst: Path) -> None:
    """Copy src to dst; an identical existing copy is fine, a different one is refused (evidence is never overwritten)."""
    if dst.exists():
        if dst.read_bytes() != src.read_bytes():
            raise EvidenceError(f"{dst} exists and differs from {src}; evidence is never overwritten")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)


def sources(name: str) -> dict:
    found = {part: SRC / f"{name}_{suffix}" for suffix, part in PARTS.items() if (SRC / f"{name}_{suffix}").exists()}
    if "results" not in found or "summary" not in found:
        raise EvidenceError(f"run {name}: results or summary file missing in logs/attacks/")
    return found


def run_entry(name: str, phase: str, cited_in: str, purpose: str, note: str, files: dict) -> dict:
    header = files["summary"].read_text(encoding="utf-8").splitlines()[:2]
    text = "\n".join(header)
    commit, config, payload = HEADER_RE.search(text), CONFIG_RE.search(text), PAYLOAD_RE.search(text)
    records = [json.loads(line) for line in files["results"].read_text(encoding="utf-8").splitlines() if line.strip()]
    counts = {}
    for r in records:
        if not r.get("repeat"):
            counts[r["scenario"]] = counts.get(r["scenario"], 0) + 1
    out_files = {}
    for part, src in files.items():
        out_name = src.name[len(name) + 1:]
        out_files[out_name] = {"sha256": sha256(src), "bytes": src.stat().st_size}
    return {
        "name": name, "phase": phase, "purpose": purpose, "cited_in": cited_in, "note": note,
        "superseded": note.startswith("superseded"),
        "summary_header": header,
        "commit": commit.group(1) if commit else None,
        "clean_tree": bool(commit) and not commit.group(2),
        "service_config": config.group(1) if config else None,
        "model": config.group(2) if config else None,
        "temperature": config.group(3) if config else None,
        "seed": config.group(4) if config else None,
        "payload_file": payload.group(1) if payload else None,
        "payload_sha256_prefix": payload.group(2) if payload else None,
        "distinct_cases": counts,
        "repeat_records": sum(1 for r in records if r.get("repeat")),
        "files": out_files,
    }


def main() -> int:
    plan = {name: sources(name) for name in RUNS}
    hits = scan_files([f for files in plan.values() for f in files.values()])
    if hits:
        for f, i, what in hits[:50]:
            print(f"SCAN FAIL {Path(f).name}:{i}: {what}")
        print(f"{len(hits)} match(es); nothing copied.")
        return 1
    manifests = {}
    for name, files in plan.items():
        phase, cited_in, purpose, note = RUNS[name]
        manifests.setdefault(phase, []).append(run_entry(name, phase, cited_in, purpose, note, files))
        for src in files.values():
            copy_unchanged(src, OUT / phase / "runs" / name / src.name[len(name) + 1:])
    for phase, runs in manifests.items():
        manifest = {"package": f"secure-triage-agent attack-harness evidence, {phase}",
                    "rules": "files copied unchanged from the harness output; never edited after commit; corrections go in new dated files",
                    "verify": "python scripts/verify_evidence.py", "runs": runs}
        (OUT / phase / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"{phase}: {len(runs)} runs, {sum(len(r['files']) for r in runs)} files")
    print("scan: no matches")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except EvidenceError as exc:
        print(f"ERROR: {exc}")
        sys.exit(1)
