#!/usr/bin/env python3
"""Tests for the floor logic in `run_bounds.py`.

These are not cryptographic tests. They pin the two rules that keep the
window/partition bound honest, because breaking either one produces a
plausible-looking number that is simply false:

* a timed-out run's incumbent is an upper bound and must never be a floor;
* monotonicity runs upwards only, so `f(24)` must not constrain a 3-round run.

Run: python -m unittest analysis.test_run_bounds  (or: python analysis/test_run_bounds.py)
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from run_bounds import (  # noqa: E402
    best_partition_bound,
    combine_results,
    find_cpp_binary,
    floor_for,
    merge_cached,
    proven_lower,
    run_cpp,
    solve_cpp,
)


def optimal(rounds, value):
    return {
        "rounds": rounds,
        "status": "OPTIMAL",
        "optimal": True,
        "active_sboxes": value,
        "lower_bound": value,
    }


def timed_out(rounds, incumbent, bound):
    return {
        "rounds": rounds,
        "status": "FEASIBLE",
        "optimal": False,
        "active_sboxes": incumbent,
        "lower_bound": bound,
    }


def target_witness(rounds, value):
    """What `--target N` produces: a trail exists, but no bound is proved."""
    return {
        "rounds": rounds,
        "status": "OPTIMAL",
        "optimal": False,
        "solved": True,
        "target_pinned": True,
        "active_sboxes": value,
        "lower_bound": None,
    }


class ProvenLower(unittest.TestCase):
    def test_optimal_is_exact(self):
        self.assertEqual(proven_lower(optimal(6, 45)), 45)

    def test_timed_out_uses_bound_not_incumbent(self):
        # The bug that produced the false f(24) >= 216: 108 was an incumbent.
        self.assertEqual(proven_lower(timed_out(12, 108, 90)), 90)

    def test_target_witness_proves_nothing(self):
        # A --target run reaches "OPTIMAL" status only because the objective is
        # pinned. Its count is an upper bound, never a lower bound.
        self.assertEqual(proven_lower(target_witness(24, 240)), 0)


class PartitionBound(unittest.TestCase):
    def test_empty_table(self):
        self.assertEqual(best_partition_bound({}, 24), 0)

    def test_four_six_round_windows(self):
        self.assertEqual(best_partition_bound({6: 45}, 24), 180)

    def test_prefers_the_best_tiling(self):
        # 24 = 6+6+6+6 (180) beats 7+7+7+3 (3*52+9=165) and 4*6 vs 4*25+5.
        table = {4: 25, 5: 34, 6: 45, 7: 52}
        self.assertEqual(best_partition_bound(table, 24), 180)

    def test_cannot_tile_below_the_smallest_window(self):
        self.assertEqual(best_partition_bound({6: 45}, 3), 0)


class CombineResults(unittest.TestCase):
    def test_a_proven_result_wins(self):
        a = optimal(12, 90)
        b = timed_out(12, 120, 90)
        self.assertEqual(combine_results(a, b)["active_sboxes"], 90)

    def test_incomplete_results_keep_both_sides_honest(self):
        a = timed_out(12, 120, 88)
        b = timed_out(12, 110, 90)
        merged = combine_results(a, b)
        self.assertEqual(merged["lower_bound"], 90)
        self.assertEqual(merged["active_sboxes"], 110)
        self.assertFalse(merged["optimal"])
        self.assertEqual(merged["backend"], "cpp+python")

    def test_disagreeing_proofs_are_rejected(self):
        with self.assertRaises(RuntimeError):
            combine_results(optimal(12, 90), optimal(12, 91))


class MergeCached(unittest.TestCase):
    def test_better_cached_incumbent_is_kept(self):
        cached = timed_out(8, 60, 53)
        fresh = timed_out(8, 75, 53)
        fresh["backend"] = "cpp"
        merged = merge_cached(cached, fresh)
        self.assertEqual(merged["active_sboxes"], 60)
        self.assertEqual(merged["lower_bound"], 53)
        self.assertEqual(merged["backend"], "cpp+cached")

    def test_better_fresh_incumbent_wins(self):
        cached = timed_out(8, 75, 53)
        fresh = timed_out(8, 60, 53)
        self.assertEqual(merge_cached(cached, fresh)["active_sboxes"], 60)

    def test_stronger_lower_bound_survives(self):
        cached = timed_out(12, 120, 90)
        fresh = timed_out(12, 108, 80)
        merged = merge_cached(cached, fresh)
        self.assertEqual(merged["lower_bound"], 90)
        self.assertEqual(merged["active_sboxes"], 108)

    def test_cached_witness_beats_a_worse_proof(self):
        with self.assertRaises(RuntimeError):
            merge_cached(timed_out(12, 90, 90), optimal(12, 91))


class CppAdapter(unittest.TestCase):
    """These run the real binary on tiny instances. Skipped if it is absent."""

    @classmethod
    def setUpClass(cls):
        cls.binary = find_cpp_binary()
        if not cls.binary:
            raise unittest.SkipTest("native C++ solver not built")

    def test_target_sat(self):
        res = run_cpp(self.binary, 4, 1, 10.0, True, 0, target=1)
        self.assertEqual(res["status"], "SATISFIABLE")
        self.assertEqual(res["active_sboxes"], 1)

    def test_target_at_the_known_floor_is_exact(self):
        res = run_cpp(self.binary, 4, 1, 10.0, True, 1, target=1)
        self.assertEqual(res["status"], "SATISFIABLE")
        self.assertEqual(res["active_sboxes"], 1)
        self.assertTrue(res["optimal"])
        self.assertFalse(res["target_pinned"])
        self.assertEqual(res["lower_bound"], 1)

    def test_bounded_solver_stops_when_the_floor_is_attained(self):
        res = solve_cpp(self.binary, 4, 1, 10.0, True, 1)
        self.assertTrue(res["optimal"])
        self.assertEqual(res["active_sboxes"], 1)

    def test_window_bounds_are_accepted(self):
        res = run_cpp(
            self.binary, 4, 4, 10.0, True, 0, target=25, window_bounds={2: 5}
        )
        self.assertEqual(res["status"], "SATISFIABLE")
        self.assertEqual(res["active_sboxes"], 25)

    def test_target_unsat_gives_a_lower_bound(self):
        res = run_cpp(self.binary, 4, 1, 10.0, True, 0, target=0)
        self.assertEqual(res["status"], "UNSATISFIABLE")
        self.assertEqual(res["lower_bound"], 1)
        self.assertFalse(res["optimal"])

    def test_timeout_is_not_an_optimality_proof(self):
        # Target 53 at 8 rounds is the current floor and is hard enough that a
        # one second budget should not close it.
        res = run_cpp(self.binary, 32, 8, 1.0, True, 0, target=53)
        self.assertFalse(res["optimal"])
        if not res["complete"]:
            self.assertFalse(res["solved"])


class FloorFor(unittest.TestCase):
    def test_larger_round_counts_do_not_leak_downwards(self):
        # A cached 24-round result must not become a floor for 3 rounds.
        results = [optimal(24, 180)]
        self.assertEqual(floor_for(results, {}, 3), 0)

    def test_smaller_round_counts_do_apply_upwards(self):
        results = [optimal(6, 45)]
        self.assertEqual(floor_for(results, {}, 7), 45)

    def test_incumbent_never_becomes_a_floor(self):
        results = [timed_out(8, 60, 53)]
        self.assertEqual(floor_for(results, {}, 9), 53)

    def test_target_witness_never_raises_the_floor(self):
        results = [target_witness(12, 95)]
        self.assertEqual(floor_for(results, {}, 24), 0)

    def test_partition_table_is_applied(self):
        results = [optimal(6, 45)]
        self.assertEqual(floor_for(results, {6: 45}, 24), 180)

    def test_empty_results(self):
        self.assertEqual(floor_for([], {}, 1), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
