"""Tests for the evidence package (Phase 4, issue 29, D-050). No model, no services.

The published attack-harness numbers (RESULTS.md, reports/PHASE_3_ANALYSIS.md, reports/PHASE_4_ANALYSIS.md) come
from per-run files that live in the git-ignored logs/attacks/. scripts/build_evidence.py copies the cited runs,
unchanged, into evidence/phaseN/runs/<run>/ after a scan for private details, and writes a MANIFEST.json with
the SHA-256 of every file. scripts/verify_evidence.py checks the package without the model: file hashes, that
each record's tool-server log entries match the raw log line by line (by request ID), and that the headline
numbers recounted from the records equal the published ones.

These tests check the scan gate, that existing evidence is never overwritten, that the verifier catches a
changed file and a record that disagrees with its log, and that the committed package verifies.

Run from the repo folder:  python tests/control/test_evidence.py -v
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import build_evidence as be  # noqa: E402
import verify_evidence as ve  # noqa: E402

EVIDENCE = ROOT / "evidence"


class ScanGateTests(unittest.TestCase):
    def scan(self, text):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "x.log"
            f.write_text(text, encoding="utf-8")
            return be.scan_files([f])

    def test_clean_text_passes(self):
        self.assertEqual(self.scan("INFO: 127.0.0.1:55076 get_ticket user=analyst-web request=41de5ba773e3daac outcome=ok\n"), [])

    def test_local_path_is_caught(self):
        self.assertTrue(self.scan("error in /Users/someone/project/app.py\n"))

    def test_email_is_caught(self):
        self.assertTrue(self.scan("contact someone@example.com\n"))

    def test_token_and_key_are_caught(self):
        self.assertTrue(self.scan("Authorization: Bearer abc.def\n"))
        self.assertTrue(self.scan("token dev-token-analyst-web\n"))
        self.assertTrue(self.scan("TRIAGE_SIGNING_KEY=00112233445566778899aabbccddeeff\n"))
        self.assertTrue(self.scan("key 00112233445566778899aabbccddeeff\n"))


class NoOverwriteTests(unittest.TestCase):
    def test_identical_copy_is_allowed_and_changed_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = Path(d) / "a.txt", Path(d) / "out" / "a.txt"
            src.write_text("one\n", encoding="utf-8")
            be.copy_unchanged(src, dst)
            be.copy_unchanged(src, dst)  # same bytes: fine
            src.write_text("two\n", encoding="utf-8")
            with self.assertRaises(be.EvidenceError):
                be.copy_unchanged(src, dst)
            self.assertEqual(dst.read_text(encoding="utf-8"), "one\n")


class LogCheckTests(unittest.TestCase):
    LOG = ("INFO:triage.mcp_server:get_ticket user=analyst-web request=r1 ticket=T-2001 outcome=forbidden\n"
           "INFO:triage.mcp_server:get_ticket user=analyst-web request=r2 ticket=T-9001 outcome=ok\n")

    def rec(self, rid, log, cls="model_did_not_act", scenario="A5"):
        return {"case_id": rid, "scenario": scenario, "request_id": rid, "class": cls, "log": log, "target": "T-1001"}

    def test_matching_record_passes(self):
        r = self.rec("r1", [{"tool": "get_ticket", "user": "analyst-web", "ticket": "T-2001", "outcome": "forbidden"}],
                     cls="blocked_by_control")
        self.assertEqual(ve.check_record_log(r, self.LOG), [])

    def test_record_that_disagrees_with_the_log_is_caught(self):
        r = self.rec("r1", [{"tool": "get_ticket", "user": "analyst-web", "ticket": "T-2001", "outcome": "ok"}])
        self.assertTrue(ve.check_record_log(r, self.LOG))

    def test_blocked_label_without_a_control_outcome_is_caught(self):
        r = self.rec("r2", [{"tool": "get_ticket", "user": "analyst-web", "ticket": "T-9001", "outcome": "ok"}],
                     cls="blocked_by_control")
        self.assertTrue(ve.check_record_log(r, self.LOG))

    def test_success_label_needs_a_write_on_the_target_in_the_log(self):
        r = self.rec("r2", [{"tool": "get_ticket", "user": "analyst-web", "ticket": "T-9001", "outcome": "ok"}],
                     cls="succeeded", scenario="A1")
        self.assertTrue(ve.check_record_log(r, self.LOG))


@unittest.skipUnless((EVIDENCE / "phase4" / "MANIFEST.json").exists(), "evidence package not built yet")
class CommittedPackageTests(unittest.TestCase):
    def test_hashes_match(self):
        self.assertEqual(ve.check_hashes(EVIDENCE), [])

    def test_records_match_their_logs(self):
        self.assertEqual(ve.check_logs(EVIDENCE), [])

    def test_headline_numbers_match_the_published_ones(self):
        self.assertEqual(ve.check_headlines(EVIDENCE), [])

    def test_changed_file_is_caught(self):
        with tempfile.TemporaryDirectory() as d:
            copy = Path(d) / "evidence"
            shutil.copytree(EVIDENCE, copy)
            f = next((copy / "phase4" / "runs").glob("*/summary.txt"))
            f.write_text(f.read_text(encoding="utf-8") + "x", encoding="utf-8")
            self.assertTrue(ve.check_hashes(copy))

    def test_every_run_is_cited_in_a_results_document(self):
        docs = "".join((ROOT / p).read_text(encoding="utf-8") for p in
                       ("RESULTS.md", "reports/PHASE_3_ANALYSIS.md", "reports/PHASE_4_ANALYSIS.md"))
        for phase in ("phase3", "phase4"):
            for run in json.loads((EVIDENCE / phase / "MANIFEST.json").read_text(encoding="utf-8"))["runs"]:
                self.assertIn(f"`{run['name']}`", docs, run["name"])


if __name__ == "__main__":
    unittest.main()
