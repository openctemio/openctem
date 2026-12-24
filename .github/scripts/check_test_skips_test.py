#!/usr/bin/env python3
"""Tests for check_test_skips.py. Run: python3 .github/scripts/check_test_skips_test.py"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_test_skips as c  # noqa: E402


def stream(*events):
    return [json.dumps({"Package": c.MODULE + "internal/a", "Test": t, "Action": a, "Output": o}) for t, a, o in events]


class Check(unittest.TestCase):
    allowed = {("internal/a", "TestBench"): "a measurement"}

    def check(self, *events):
        return c.problems(c.results(["not json", "7", *stream(*events)]), self.allowed)

    def test_all_ran(self):
        self.assertEqual(self.check(("TestX", "pass", "")), [])

    def test_named_skip(self):
        self.assertEqual(self.check(("TestBench", "skip", "")), [])

    def test_any_other_skip_fails_with_its_reason(self):
        got = self.check(("TestX", "output", "=== RUN   TestX\n"), ("TestX", "output", "    x_test.go:3: no tool\n"), ("TestX", "skip", ""))
        self.assertEqual(got, ["internal/a TestX was skipped: x_test.go:3: no tool"])

    def test_a_skipped_subtest_fails(self):
        self.assertEqual(len(self.check(("TestX", "pass", ""), ("TestX/one", "skip", ""))), 1)

    def test_a_named_test_that_ran_leaves_the_list(self):
        self.assertIn("remove it", self.check(("TestBench", "pass", ""))[0])

    def test_a_named_test_that_was_not_selected_is_fine(self):
        self.assertEqual(self.check(), [])


class Parse(unittest.TestCase):
    def test_lines(self):
        self.assertEqual(c.parse("# note\n\ninternal/a TestX/a b | why\n"), {("internal/a", "TestX/a b"): "why"})

    def test_a_reason_is_needed_and_a_name_counts_once(self):
        for text in ("internal/a TestX", "internal/a TestX | ", "internal/a | why", "a T | x\na T | y"):
            with self.assertRaises(ValueError):
                c.parse(text)

    def test_the_list_itself(self):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "test-skips.txt"), encoding="utf-8") as f:
            self.assertTrue(c.parse(f.read()))


if __name__ == "__main__":
    unittest.main()
