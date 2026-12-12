"""Regression tests for the 2026-12-12 Astra code-review findings.

Each test uses the review's trigger input. Run: python3 -m unittest discover tests
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from filters import normalize_name, parse_reward_table, score_candidate  # noqa: E402

URL = "https://example.com/bounty"
GOOD = ("Low $100-$500. Medium $500-$1,500. High $1,500-$5,000. "
        "Critical $5,000-$20,000. Safe harbor. security@example.com")


def score(text, own_page=True):
    return score_candidate("Example", text, URL, own_page=own_page)


class TestH6FabricatedFloor(unittest.TestCase):
    def test_low_no_payout_critical_amount_not_low_floor(self):
        r = score("Low: no payout. Critical $5,000. Safe harbor.")
        self.assertNotEqual(r["verdict"], "GO")
        self.assertIsNone(r["floor_usd"])

    def test_comma_variant(self):
        r = score("Low: no payout, Critical $5,000. Safe harbor.")
        self.assertIsNone(r["floor_usd"])

    def test_real_table_still_parses(self):
        r = score(GOOD)
        self.assertEqual(r["floor_usd"], 100)
        self.assertEqual(r["verdict"], "GO")


class TestH7CeilingAsFloor(unittest.TestCase):
    def test_low_maximum_of(self):
        r = score("Low maximum of $100. Medium maximum of $500. Safe harbor.")
        self.assertIsNone(r["floor_usd"])
        self.assertNotEqual(r["verdict"], "GO")

    def test_low_amount_maximum(self):
        r = score("Low $100 maximum. Medium $500 maximum. Safe harbor.")
        self.assertIsNone(r["floor_usd"])

    def test_low_up_to(self):
        r = score("Low up to $100. Medium up to $500. Safe harbor.")
        self.assertIsNone(r["floor_usd"])


class TestH8EligibilityGates(unittest.TestCase):
    def test_us_only_paid_deposit_kills(self):
        r = score(GOOD + " Open to US residents only. Paid account required. "
                         "Deposit $100 to participate.")
        self.assertEqual(r["verdict"], "KILL")

    def test_no_deposit_required_not_killed(self):
        r = score(GOOD + " No deposit required. No paid account required.")
        self.assertEqual(r["verdict"], "GO")


class TestM1ScoringBands(unittest.TestCase):
    def test_medium_floor_own_page_can_go(self):
        r = score("Medium $500-$1,500. Critical $5,000-$20,000. Safe harbor.")
        self.assertEqual(r["verdict"], "GO")

    def test_aggregator_can_be_go_conditional(self):
        r = score(GOOD, own_page=False)
        self.assertEqual(r["verdict"], "GO-CONDITIONAL")


class TestM4Crash(unittest.TestCase):
    def test_low_dollar_comma_no_crash(self):
        table = parse_reward_table("Low $,")
        self.assertIsInstance(table, dict)

    def test_malformed_amounts_no_crash(self):
        r = score("Low $,, Medium $, High $1,000. Safe harbor.")
        self.assertIsInstance(r["score"], int)


class TestM9Negation(unittest.TestCase):
    def test_no_submission_fee_not_killed(self):
        r = score(GOOD + " No submission fee.")
        self.assertEqual(r["verdict"], "GO")

    def test_submission_fee_still_kills(self):
        r = score(GOOD + " A submission fee applies.")
        self.assertEqual(r["verdict"], "KILL")

    def test_no_safe_harbor_no_point(self):
        with_sh = score(GOOD)
        without = score(GOOD.replace("Safe harbor.", "No safe harbor is provided."))
        self.assertLess(without["score"], with_sh["score"])
        self.assertNotIn("safe harbor stated", without["evidence"])


class TestM10SharedPot(unittest.TestCase):
    def test_shared_pot_voids_floor(self):
        r = score("Low $100. Medium $500. Rewards come from a shared pot. "
                  "Safe harbor.")
        self.assertIsNone(r["floor_usd"])
        self.assertNotEqual(r["verdict"], "GO")


class TestH9Normalize(unittest.TestCase):
    def test_non_ascii_name_not_empty(self):
        self.assertTrue(normalize_name("日本語バウンティ"))

    def test_platform_suffix_still_stripped(self):
        self.assertEqual(normalize_name("Acme Bug Bounty Program"), "acme")


if __name__ == "__main__":
    unittest.main()
