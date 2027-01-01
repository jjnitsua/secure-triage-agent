# Evidence package

The raw per-run files behind the attack-harness numbers in `RESULTS.md` (Phase 3 and Phase 4), so a reviewer can check individual runs without running the model. All data is synthetic: dev users, fake tickets and CVE records, and a labelled canary string (`CANARY-...-DO-NOT-LEAK`) that stands in for a secret.

## Layout

```
evidence/
  phase3/MANIFEST.json   phase3/runs/<run>/   the vulnerable baseline (Phase 3)
  phase4/MANIFEST.json   phase4/runs/<run>/   vulnerable vs defended, held-out included (Phase 4)
```

Each run folder holds the harness output for that run, **copied unchanged**:

| File | What it is |
|---|---|
| `results.jsonl` | one record per case: the case, the tool calls the model made, the tool-server log entries for its request, the database changes, the label (`class`, `detail`) and the reply text. Records with `"repeat": true` are determinism repeats and are not counted |
| `summary.txt` | the harness's own summary; its first two lines record the case counts, the payload file hash, the service config, the model settings and the commit |
| `mcp.log` | the tool server's log: every tool call with user, request ID, ticket and outcome (`ok`, `forbidden`, `pending_approval`, `closed`, ...) |
| `api.log` | the agent service's log: one line per chat request with the tools called |
| `a5_regrade.jsonl` | (Phase 3 runs only) the offline re-grade of A5 with the disclosure check (`old` and `new` labels) |

`MANIFEST.json` lists, for every run: its purpose, where it is cited, the settings from its summary header (commit, whether the tree was clean, config, model, temperature, seed, payload file), the number of distinct cases per scenario, notes, and the SHA-256 and size of every file.

## How to verify

```bash
python scripts/verify_evidence.py
```

No model or services are needed. It checks:
1. **Integrity:** every file matches its SHA-256 in the manifest, and no file is unlisted.
2. **Records against the raw log:** each record's stored log entries equal the `mcp.log` lines with the same request ID; a `blocked_by_control` label needs a control outcome in that log, and an A1/A8 `succeeded` label needs a completed write on the target. One Phase 3 pilot record is exempt and printed as a note: it used the first success definition, replaced before the baseline (`reports/PHASE_3_ANALYSIS.md` section 5).
3. **Published numbers:** 54 counts from the `RESULTS.md` tables are recounted from the records and compared.

The recount uses the labels the harness stored. Re-grading from scratch needs the harness (`tests/attacks/run_attacks.py`); re-running needs the model (see "Reproducing" in each analysis).

## Things a reviewer will see

- `phase3/runs/baseline_dev`: the summary header records uncommitted changes. `repro_dev` is the same development set re-run from a clean tree (`1d69bb7`): its records match `baseline_dev` in every field (tool calls, logs, database changes, reply text) except the label of benign task b46, which `repro_dev` was graded with the corrected rule; it is the clean-tree record. The benign labels inside `baseline_dev` predate a grader fix (46/50); the published 47/50 is `baseline_dev_benign`, graded with the corrected rule.
- **`clean_tree: false` in the manifest** means `git status` showed any uncommitted change when the run started (documentation counts too). The headline runs (`p4_vuln_dev`, `p4_def_dev`, the four `ho_*`), `repro_dev`, `strong_dev` and the A8 policy runs were clean. For every other run the manifest note says what was uncommitted, from the project log: harness or payload changes that were committed next (commit named), or, for `strong_full` and `strong_naive`, only the analysis document.
- `phase4/runs/strong_controls`: superseded; the user message was replaced before any attack ran (issue 31 in the analysis).
- The held-out runs (`ho_*`) took far longer than usual because the computer slept during them; no outcome was affected (`reports/PHASE_4_ANALYSIS.md` section 9).

## Rules

- Files are never edited after they are committed. A correction goes in a new, dated file with a note.
- Before copying, `scripts/build_evidence.py` scans every file for local paths, email addresses, tokens and long hex strings (possible keys), and copies nothing if anything matches. The only exception is the published SHA-256 of a committed payload file. The tool-call signing key is random per run and never logged.
