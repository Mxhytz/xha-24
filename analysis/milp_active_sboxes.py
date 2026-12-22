#!/usr/bin/env python3
"""
XHA-24: MILP/CP-SAT model for the minimum number of active S-boxes.

Model
-----
For R rounds over a 4 x `cols` byte state:

    x[r][i]  = 1 iff byte i is active at the *input* of round r's S-box layer
    d[r][c]  = 1 iff column c is active in round r's MixColumns

SubBytes preserves activity.  ShiftRows is a permutation of positions.
MixColumns is MDS with branch number 5, so for every column:

    a_i <= d,  b_i <= d          (d = OR of the column's activity)
    sum(a) + sum(b) >= 5 * d

where a is the column activity entering MixColumns (after ShiftRows) and b is
the activity leaving it (= the next round's S-box input).

Objective: minimise sum over rounds 0..R-1 of all active bytes.

This is the standard Mouha et al. / Sun et al. truncated-differential model.
It lower-bounds both differential and linear trail weight, because the MDS
branch number is the same in both directions.

Usage:
    python analysis/milp_active_sboxes.py --cols 32 --rounds 4
    python analysis/milp_active_sboxes.py --cols 32 --rounds 24 --time-limit 600
    python analysis/milp_active_sboxes.py --cols 32 --rounds 24 --witness out.json
"""

import argparse
import json
import math
import sys
import time

try:
    from ortools.sat.python import cp_model
except ImportError:
    sys.exit(
        "ortools is not installed.\n"
        "  python -m pip install ortools\n"
        "OR-Tools ships CP-SAT wheels for CPython 3.9-3.14; it is the only\n"
        "solver dependency of this analysis."
    )


BRANCH = 5  # AES MixColumns [2,3,1,1] is MDS with branch number 5
OFFSETS = (0, 1, 2, 3)  # implemented ShiftRows: row r moves left by r columns


def build(cols: int, rounds: int, sym_break: bool = True, min_active: int = 0, window_table=None,
          target=None, period=None):
    n = 4 * cols
    model = cp_model.CpModel()

    x = [[model.NewBoolVar(f"x_{r}_{i}") for i in range(n)] for r in range(rounds + 1)]
    d = [[model.NewBoolVar(f"d_{r}_{c}") for c in range(cols)] for r in range(rounds)]

    for r in range(rounds):
        for c in range(cols):
            # activity entering MixColumns: after ShiftRows, position (i,c)
            # holds the byte from column (c + OFFSETS[i]) mod cols
            a = [x[r][i * cols + ((c + OFFSETS[i]) % cols)] for i in range(4)]
            b = [x[r + 1][i * cols + c] for i in range(4)]
            for v in a:
                model.Add(v <= d[r][c])
            for v in b:
                model.Add(v <= d[r][c])
            model.Add(sum(a) + sum(b) >= BRANCH * d[r][c])

    # a trail must start somewhere
    model.Add(sum(x[0]) >= 1)

    if sym_break:
        # The round function commutes with cyclic column rotation, so any trail
        # can be rotated until column 0 is active. Same objective value.
        model.Add(sum(x[0][i * cols + 0] for i in range(4)) >= 1)

    # Redundant but extremely strong: the restriction of an R-round trail to
    # any window of L consecutive rounds is itself a valid L-round trail, so it
    # must have at least min(L) active S-boxes. `window_table[L]` must be an
    # independently *proven optimal* value for L rounds on this same state size,
    # or on a width that divides it (d | cols, d >= 4): reducing a trail modulo
    # d gives a valid d-wide trail with no more active S-boxes, so f_d <= f_cols.
    # Do not use a width that does not divide cols. Either way this is pure
    # pruning and cannot change the optimum.
    if window_table:
        for L, bound in window_table.items():
            if L >= rounds or L < 1 or bound <= 0:
                continue
            for s in range(rounds - L + 1):
                model.Add(
                    sum(x[r][i] for r in range(s, s + L) for i in range(n)) >= bound
                )

    model.Minimize(sum(x[r][i] for r in range(rounds) for i in range(n)))
    # Monotonicity: min_active(R) >= min_active(R-1), because the prefix of an
    # R-round trail is a feasible (R-1)-round trail. Passing the previous
    # optimum prunes the search without changing the answer.
    if min_active > 0:
        model.Add(sum(x[r][i] for r in range(rounds) for i in range(n)) >= min_active)
    # Target mode: instead of proving the minimum, just look for a trail of
    # exactly this size. Combined with a proven lower bound (e.g. from the
    # window/partition lemma) a single witness proves the two are equal, which
    # is far cheaper than making the solver close the optimality gap.
    if target is not None:
        model.Add(sum(x[r][i] for r in range(rounds) for i in range(n)) == target)
    # Periodic-trail restriction: force the activity pattern to repeat with
    # period P. This only *shrinks* the feasible set, so anything found is a
    # genuine trail (an upper bound on f(rounds)); if the value matches a
    # proven lower bound, the two meet and the minimum is exact. Useful when
    # the unrestricted instance is too large to close.
    if period is not None:
        if period < 1 or rounds % period != 0:
            raise ValueError("period must divide rounds")
        # x[r] == x[r+P] for r = 0..R-P, i.e. including the closing boundary
        # x[R-P] == x[R]. That closure is what makes the period-P pattern a
        # cycle that can be repeated, so R = k·P rounds really is k copies.
        for r in range(rounds - period + 1):
            for i in range(n):
                model.Add(x[r][i] == x[r + period][i])
    return model, x, d


def solve(cols, rounds, time_limit, workers, sym_break, verbose, min_active=0, window_table=None,
          target=None, period=None):
    model, x, d = build(cols, rounds, sym_break, min_active, window_table, target, period)
    solver = cp_model.CpSolver()
    solver.parameters.max_time_in_seconds = float(time_limit)
    solver.parameters.num_search_workers = int(workers)
    solver.parameters.log_search_progress = bool(verbose)

    t0 = time.time()
    status = solver.Solve(model)
    elapsed = time.time() - t0

    name = solver.StatusName(status)
    if status in (cp_model.OPTIMAL, cp_model.FEASIBLE):
        obj = int(round(solver.ObjectiveValue()))
        # CP-SAT minimises, so BestObjectiveBound() is a valid lower bound on
        # the optimum, even when the search timed out. Round it *up* to an
        # integer, since the true optimum is an integer.
        bound = solver.BestObjectiveBound()
        lower = int(math.ceil(bound - 1e-6))
        # In --target mode the objective is *pinned*, so "OPTIMAL" only means
        # "found a trail of exactly this size". It is not a proof about the
        # minimum, and neither its objective nor its bound may ever be reused
        # as a bound. Recording that here keeps a witness file from being
        # mistaken for a proof by any downstream script.
        pinned = target is not None
        return {
            "cols": cols,
            "rounds": rounds,
            "status": name,
            "active_sboxes": obj,
            "lower_bound": None if pinned else lower,
            "optimal": (status == cp_model.OPTIMAL) and not pinned,
            "solved": status == cp_model.OPTIMAL,
            "target_pinned": pinned,
            "seconds": round(elapsed, 3),
            "trail": activity(solver, x, rounds, 4 * cols),
        }
    return {
        "cols": cols,
        "rounds": rounds,
        "status": name,
        "active_sboxes": None,
        "lower_bound": None,
        "optimal": False,
        "solved": False,
        "target_pinned": target is not None,
        "seconds": round(elapsed, 3),
        "trail": None,
    }


def activity(solver, x, rounds, n):
    """Per-round list of active byte indices (for the witness)."""
    out = []
    for r in range(rounds + 1):
        out.append([i for i in range(n) if solver.Value(x[r][i])])
    return out


def main():
    ap = argparse.ArgumentParser(description="Minimum active S-boxes for XHA-24")
    ap.add_argument("--cols", type=int, default=32, choices=[4, 32, 64, 128])
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--time-limit", type=float, default=120.0)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--no-sym-break", action="store_true")
    ap.add_argument("--min-active", type=int, default=0,
                    help="known lower bound from a smaller round count (monotonicity)")
    ap.add_argument("--window-bounds", type=str, default=None,
                    help="JSON {rounds: proven-optimal min} table used as redundant "
                         "window constraints (must come from already-solved instances)")
    ap.add_argument("--target", type=int, default=None,
                    help="search for a trail of exactly this many active S-boxes "
                         "(feasibility only; cheap way to turn a proven lower bound "
                         "into an exact value)")
    ap.add_argument("--period", type=int, default=None,
                    help="restrict to trails whose activity repeats with this period "
                         "(must divide --rounds); gives upper bounds cheaply")
    ap.add_argument("--witness", type=str, default=None)
    ap.add_argument("--json", type=str, default=None)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    window_table = None
    if args.window_bounds:
        with open(args.window_bounds, encoding="utf-8") as f:
            raw = json.load(f)
        window_table = {int(k): int(v) for k, v in raw.items()}

    res = solve(
        args.cols,
        args.rounds,
        args.time_limit,
        args.workers,
        not args.no_sym_break,
        args.verbose,
        args.min_active,
        window_table,
        args.target,
        args.period,
    )

    tag = "OPTIMAL" if res["solved"] else res["status"]
    if res["active_sboxes"] is None:
        print(f"cols={res['cols']} rounds={res['rounds']}: {tag} (no feasible solution found)")
    elif args.target is not None:
        # Optimality here is trivial: the objective is pinned to `target`. The
        # information is that a valid trail of that size EXISTS. Pair it with a
        # proven lower bound to get an exact minimum.
        print(
            f"cols={res['cols']} rounds={res['rounds']}: "
            f"found a valid trail with exactly {res['active_sboxes']} active S-boxes "
            f"({tag}, {res['seconds']}s)"
        )
        if res["trail"]:
            print("  per-round active bytes:", [len(a) for a in res["trail"]])
    else:
        print(
            f"cols={res['cols']} rounds={res['rounds']}: "
            f"active S-boxes = {res['active_sboxes']} "
            f"(lower bound {res['lower_bound']}, {tag}, {res['seconds']}s)"
        )
        if res["trail"]:
            counts = [len(a) for a in res["trail"]]
            print("  per-round active bytes:", counts)

    if args.witness and res["trail"]:
        with open(args.witness, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
        print(f"  witness -> {args.witness}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)

    sys.exit(0 if res["solved"] else 3)


if __name__ == "__main__":
    main()
