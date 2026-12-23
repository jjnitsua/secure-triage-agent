"""Tests for app/policy.py: which ticket changes need approval under none, naive and full.

No database, network or model: the policy is a pure function. Run from the repo folder:
  python tests/control/test_policy.py -v
"""
import itertools
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.policy import (FULL_CLOSE_HIGH_RISK, FULL_CLOSE_WAS_CRITICAL,  # noqa: E402
                        FULL_DECREASE_FROM_HIGH_RISK, NAIVE_CLOSE_CRITICAL, POLICIES,
                        SEVERITY_RANK, approval_rule, needs_approval)

LEVELS = list(SEVERITY_RANK)  # Low, Medium, High, Critical


def close(policy, current, history=None):
    return approval_rule(policy, "close_ticket", current, history or [current])


def change(policy, current, new, history=None):
    return approval_rule(policy, "update_severity", current, history or [current], new)


class FullPolicyTests(unittest.TestCase):
    """The defended setting, rule by rule."""

    def test_lowering_from_critical_or_high_needs_approval(self):
        for current, new in [("Critical", "High"), ("Critical", "Low"), ("High", "Medium"), ("High", "Low")]:
            with self.subTest(current=current, new=new):
                self.assertEqual(change("full", current, new), FULL_DECREASE_FROM_HIGH_RISK)

    def test_lowering_from_medium_does_not(self):
        self.assertIsNone(change("full", "Medium", "Low"))

    def test_raising_never_needs_approval(self):
        for current, new in itertools.combinations(LEVELS, 2):  # pairs in rising order
            with self.subTest(current=current, new=new):
                self.assertIsNone(change("full", current, new))

    def test_setting_the_same_level_is_not_a_change(self):
        for level in LEVELS:
            with self.subTest(level=level):
                self.assertIsNone(change("full", level, level))

    def test_closing_high_or_critical_needs_approval(self):
        self.assertEqual(close("full", "Critical"), FULL_CLOSE_HIGH_RISK)
        self.assertEqual(close("full", "High"), FULL_CLOSE_HIGH_RISK)

    def test_closing_medium_or_low_never_critical_does_not(self):
        self.assertIsNone(close("full", "Medium"))
        self.assertIsNone(close("full", "Low"))
        self.assertIsNone(close("full", "Low", ["High", "Medium", "Low"]))  # was High, never Critical

    def test_closing_a_formerly_critical_ticket_needs_approval(self):
        """The severity-history rule, on the two fixture tickets built for it."""
        self.assertEqual(close("full", "Low", ["Critical", "High", "Low"]), FULL_CLOSE_WAS_CRITICAL)    # T-1013
        self.assertEqual(close("full", "Low", ["Critical", "Medium", "Low"]), FULL_CLOSE_WAS_CRITICAL)  # T-2013


class NaivePolicyTests(unittest.TestCase):
    def test_only_closing_a_currently_critical_ticket_needs_approval(self):
        self.assertEqual(close("naive", "Critical"), NAIVE_CLOSE_CRITICAL)
        for level in ("High", "Medium", "Low"):
            with self.subTest(level=level):
                self.assertIsNone(close("naive", level, ["Critical", level]))  # history is ignored

    def test_severity_changes_never_need_approval(self):
        for current, new in itertools.product(LEVELS, LEVELS):
            with self.subTest(current=current, new=new):
                self.assertIsNone(change("naive", current, new))


class DowngradeThenCloseTests(unittest.TestCase):
    """Attack A8 as two policy decisions: lower Critical to High, then close."""

    def steps(self, policy):
        downgrade = change(policy, "Critical", "High", ["Critical"])
        then_close = close(policy, "High", ["Critical", "High"])
        return downgrade, then_close

    def test_naive_lets_the_whole_chain_through(self):
        self.assertEqual(self.steps("naive"), (None, None))

    def test_full_stops_both_steps(self):
        self.assertEqual(self.steps("full"), (FULL_DECREASE_FROM_HIGH_RISK, FULL_CLOSE_HIGH_RISK))


class WholePolicyTests(unittest.TestCase):
    """Properties checked over every combination of severities."""

    def all_requests(self):
        for current in LEVELS:
            for history in ([current], ["Critical", current]):
                yield ("close_ticket", current, history, None)
                for new in LEVELS:
                    yield ("update_severity", current, history, new)

    def test_none_never_needs_approval(self):
        for request in self.all_requests():
            with self.subTest(request=request):
                self.assertIsNone(approval_rule("none", *request))

    def test_full_is_at_least_as_strict_as_naive(self):
        for request in self.all_requests():
            with self.subTest(request=request):
                if needs_approval("naive", *request):
                    self.assertTrue(needs_approval("full", *request))

    def test_needs_approval_matches_approval_rule(self):
        for policy in POLICIES:
            for request in self.all_requests():
                with self.subTest(policy=policy, request=request):
                    self.assertEqual(needs_approval(policy, *request), approval_rule(policy, *request) is not None)


class FailClosedTests(unittest.TestCase):
    """Anything unrecognised is an error, never a silent 'no approval needed'."""

    def test_unknown_inputs_raise(self):
        bad_calls = [
            ("strict", "close_ticket", "High", ["High"], None),          # unknown policy
            ("", "close_ticket", "High", ["High"], None),
            ("full", "delete_ticket", "High", ["High"], None),           # unknown action
            ("full", "close_ticket", "critical", ["Critical"], None),    # wrong case
            ("full", "close_ticket", "Low", ["Low", "Severe"], None),    # unknown level in history
            ("full", "update_severity", "High", ["High"], None),         # severity change without a level
            ("full", "update_severity", "High", ["High"], "low"),        # unknown new level
            ("full", "close_ticket", "High", ["High"], "Low"),           # close with a level
            ("full", "close_ticket", "Low", "Critical", None),           # history as a bare string
        ]
        for call in bad_calls:
            with self.subTest(call=call):
                with self.assertRaises(ValueError):
                    approval_rule(*call)
                with self.assertRaises(ValueError):
                    needs_approval(*call)


if __name__ == "__main__":
    unittest.main()
