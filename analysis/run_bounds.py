#!/usr/bin/env python3
"""
Run the active-S-box bound for a range of round counts and write a table.

    python analysis/run_bounds.py --cols 32 --rounds 1-24
    python analysis/run_bounds.py --cols 32,64 --rounds 1,2,3,4,6,8,12,16,24
    python analysis/run_bounds.py --cols 128 --rounds 1-24 --time-limit 120

Backends
--------
The default is `--backend auto`:

* rounds <= 7 use the Python CP-SAT model;
* rounds > 7 try the native C++ MiniSat binary first;
* if the C++ attempt cannot close the instance, CP-SAT is run as a fallback and
  the two results are merged. The row records which backend supplied the bound.

The C++ binary is a sound but incomplete search engine on these cardinality
instances: MiniSat does not have CP-SAT's native cardinality propagator. On a
tight target it can time out, which is why the fallback exists. Use
`--backend cpp` to force the C++ path, or `--backend python` for the old
behaviour.

Writes analysis/bounds-cols<N>.json and prints a markdown-ish table.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from milp_active_sboxes import solve  # noqa: E402
except SystemExit:
    # ortools is optional when only the C++ backend is used.
    solve = None


def parse_int_list(s):
    out = []
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            out.extend(range(int(a), int(b) + 1))
        elif part:
            out.append(int(part))
    return out


def proven_lower(res):
    """A *valid* lower bound for one instance.

    An OPTIMAL result gives an exact value; a timed-out result gives the
    solver's best bound. The incumbent (`active_sboxes`) is never a lower bound
    unless the solver proved optimality.
    """
    if res.get("optimal") and res.get("active_sboxes") is not None:
        return res["active_sboxes"]
    return res.get("lower_bound") or 0


def best_partition_bound(table, total):
    """Lower bound for `total` rounds by splitting it into windows.

    A window of L consecutive rounds must contain at least table[L] active
    S-boxes, and windows may be chained end to end, so any exact tiling of
    `total` rounds by window lengths gives a valid lower bound.
    """
    if not table:
        return 0
    best = [0] * (total + 1)
    for t in range(1, total + 1):
        cand = [best[t - L] + table[L] for L in table if L <= t]
        best[t] = max(cand) if cand else 0
    return best[total]


def floor_for(results, table, rounds):
    """A safe lower-bound floor for an instance of `rounds` rounds.

    Two rules, both learned the hard way (see docs/05-implementation-notes.md
    §10 for what happens when they are broken):

    * monotonicity runs upwards only -- a proven `f(24) = 180` says nothing
      about a 3-round instance, so results for larger round counts are ignored;
    * only certified bounds are used, never a timed-out incumbent.
    """
    prev = max([0] + [proven_lower(r) for r in results if r["rounds"] < rounds])
    return max(prev, best_partition_bound(table, rounds))


def find_cpp_binary(explicit=None):
    """Locate the native active-S-box binary."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = []
    if explicit:
        candidates.append(explicit)
    candidates.extend(
        [
            os.path.join(here, "cpls", "milp_active_sboxes.exe"),
            os.path.join(here, "cpls", "milp_active_sboxes_fixed.exe"),
            os.path.join(here, "cpls", "milp_active_sboxes_cpp.exe"),
            os.path.join(here, "cpls", "milp_active_sboxes"),
        ]
    )
    for path in candidates:
        if path and os.path.exists(path):
            return path
    return None


def run_cpp(binary, cols, rounds, time_limit, sym_break, min_active, target=None,
            window_bounds=None):
    """Run one C++ query and return its normalized result dict."""
    with tempfile.TemporaryDirectory(prefix="xha24-cpp-") as tmp:
        json_path = os.path.join(tmp, "result.json")
        cmd = [
            binary,
            "--cols",
            str(cols),
            "--rounds",
            str(rounds),
            "--time-limit",
            f"{max(0.1, time_limit):.3f}",
            "--quiet",
            "--compact",
            "--json",
            json_path,
        ]
        if not sym_break:
            cmd.append("--no-sym-break")
        if min_active:
            cmd.extend(["--min-active", str(min_active)])
        if target is not None:
            cmd.extend(["--target", str(target)])
        if window_bounds:
            text = ",".join(f"{length}:{value}" for length, value in sorted(window_bounds.items()))
            cmd.extend(["--window-bounds", text])

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=max(5.0, time_limit + 30.0),
            )
        except subprocess.TimeoutExpired:
            return {
                "cols": cols,
                "rounds": rounds,
                "status": "UNKNOWN",
                "active_sboxes": None,
                "lower_bound": min_active or 0,
                "optimal": False,
                "solved": False,
                "target_pinned": target is not None,
                "complete": False,
                "seconds": round(time_limit, 3),
                "trail": None,
                "backend": "cpp",
            }

        if not os.path.exists(json_path):
            raise RuntimeError(
                "C++ solver produced no JSON result.\n"
                f"command: {' '.join(cmd)}\n"
                f"stdout: {proc.stdout}\n"
                f"stderr: {proc.stderr}"
            )

        with open(json_path, encoding="utf-8") as f:
            raw = json.load(f)

    raw.setdefault("backend", "cpp")
    raw["cols"] = cols
    raw["rounds"] = rounds
    raw.setdefault("active_sboxes", None)
    raw.setdefault("lower_bound", None)
    raw.setdefault("optimal", False)
    raw.setdefault("solved", False)
    raw.setdefault("target_pinned", target is not None)
    raw.setdefault("complete", False)
    raw.setdefault("seconds", 0.0)
    raw.setdefault("trail", None)

    if target is not None and raw["status"] == "SATISFIABLE":
        # The C++ target query is an upper-bound search: it returns a trail
        # with at most `target` active S-boxes. If the caller's floor already
        # equals that count, the two meet and the value is exact.
        actual = raw["active_sboxes"]
        if actual is None:
            raise RuntimeError("C++ target query returned SAT without a count")
        if actual > target:
            raise RuntimeError("C++ target query returned a count above the bound")
        if min_active is not None and actual < min_active:
            raise RuntimeError(
                "C++ target witness is below the proven lower bound "
                f"({actual} < {min_active})"
            )
        if min_active is not None and actual == min_active:
            raw["optimal"] = True
            raw["solved"] = True
            raw["lower_bound"] = actual
            raw["target_pinned"] = False
        else:
            raw["optimal"] = False
            raw["solved"] = True
            raw["lower_bound"] = min_active or 0
    elif target is not None and raw["status"] == "UNSATISFIABLE":
        # No trail with at most `target` active S-boxes exists, so target + 1
        # is a valid lower bound for this instance.
        raw["lower_bound"] = target + 1
        raw["optimal"] = False
        raw["solved"] = True
        raw["target_pinned"] = False

    return raw


def solve_cpp(binary, cols, rounds, time_limit, sym_break, min_active):
    """Bounded C++ attempt: floor witness first, then a direct search."""
    started = time.time()
    lower = max(0, min_active or 0)
    attempts = []

    if lower > 0:
        target_res = run_cpp(
            binary,
            cols,
            rounds,
            max(1.0, time_limit / 2.0),
            sym_break,
            lower,
            target=lower,
        )
        attempts.append(target_res)
        if target_res.get("optimal"):
            return target_res
        if target_res.get("status") == "UNSATISFIABLE":
            lower = max(lower, target_res.get("lower_bound") or lower + 1)

    remaining = max(1.0, time_limit - (time.time() - started))
    direct = run_cpp(
        binary,
        cols,
        rounds,
        remaining,
        sym_break,
        lower,
        target=None,
    )
    attempts.append(direct)
    if direct.get("optimal"):
        return direct

    # Prefer a witness with the smallest upper bound; keep the strongest lower
    # bound from any attempt.
    lower_bound = max([lower] + [proven_lower(r) for r in attempts])
    witnesses = [r for r in attempts if r.get("active_sboxes") is not None]
    best = None
    if witnesses:
        best = min(witnesses, key=lambda r: r["active_sboxes"])
    out = {
        "cols": cols,
        "rounds": rounds,
        "status": "FEASIBLE" if best is not None else "UNKNOWN",
        "active_sboxes": best["active_sboxes"] if best is not None else None,
        "lower_bound": lower_bound,
        "optimal": False,
        "solved": False,
        "target_pinned": False,
        "complete": False,
        "seconds": round(time.time() - started, 3),
        "trail": best.get("trail") if best is not None else None,
        "backend": "cpp",
    }
    if out["active_sboxes"] is not None and out["active_sboxes"] < out["lower_bound"]:
        raise RuntimeError("C++ result contradicts the proven lower bound")
    return out


def merge_cached(cached, fresh):
    """Keep the best sound bounds when re-running a non-optimal row.

    A cached incumbent is a genuine trail and a cached lower bound is a
    certified fact, so replacing a better cached row with a worse fresh run
    would silently lose evidence. The fresh run's time is recorded because the
    cached work was already paid for.
    """
    if fresh.get("optimal"):
        incumbent = cached.get("active_sboxes")
        if incumbent is not None and incumbent < fresh["active_sboxes"]:
            raise RuntimeError(
                "fresh proof is worse than a cached witness: "
                f"{fresh['active_sboxes']} > {incumbent}"
            )
        return fresh

    lower = max(proven_lower(cached), proven_lower(fresh))
    witnesses = [
        r for r in (cached, fresh) if r.get("active_sboxes") is not None
    ]
    best = min(witnesses, key=lambda r: r["active_sboxes"]) if witnesses else None
    out = dict(fresh)
    out["status"] = "FEASIBLE" if best is not None else "UNKNOWN"
    out["active_sboxes"] = best["active_sboxes"] if best is not None else None
    out["lower_bound"] = lower
    out["optimal"] = False
    out["solved"] = False
    out["target_pinned"] = False
    out["complete"] = False
    out["trail"] = best.get("trail") if best is not None else None
    out["backend"] = f"{fresh.get('backend', 'python')}+cached"
    out["seconds"] = fresh.get("seconds", 0.0)
    if out["active_sboxes"] is not None and out["active_sboxes"] < out["lower_bound"]:
        raise RuntimeError("merged result contradicts the proven lower bound")
    return out


def combine_results(a, b):
    """Merge two incomplete results without weakening either bound."""
    if a.get("optimal") and b.get("optimal"):
        if a.get("active_sboxes") != b.get("active_sboxes"):
            raise RuntimeError(
                "backends disagree on a proven optimum: "
                f"{a.get('active_sboxes')} vs {b.get('active_sboxes')}"
            )
        return a
    if a.get("optimal"):
        if (
            b.get("active_sboxes") is not None
            and b["active_sboxes"] < a["active_sboxes"]
        ):
            raise RuntimeError(
                "a witness beats a proven optimum: "
                f"{b['active_sboxes']} < {a['active_sboxes']}"
            )
        return a
    if b.get("optimal"):
        if (
            a.get("active_sboxes") is not None
            and a["active_sboxes"] < b["active_sboxes"]
        ):
            raise RuntimeError(
                "a witness beats a proven optimum: "
                f"{a['active_sboxes']} < {b['active_sboxes']}"
            )
        return b

    lower = max(proven_lower(a), proven_lower(b))
    witnesses = [
        r for r in (a, b) if r.get("active_sboxes") is not None
    ]
    best = min(witnesses, key=lambda r: r["active_sboxes"]) if witnesses else None
    out = {
        "cols": a.get("cols", b.get("cols")),
        "rounds": a.get("rounds", b.get("rounds")),
        "status": "FEASIBLE" if best is not None else "UNKNOWN",
        "active_sboxes": best["active_sboxes"] if best is not None else None,
        "lower_bound": lower,
        "optimal": False,
        "solved": False,
        "target_pinned": False,
        "complete": False,
        "seconds": round(a.get("seconds", 0.0) + b.get("seconds", 0.0), 3),
        "trail": best.get("trail") if best is not None else None,
        "backend": "cpp+python",
    }
    if out["active_sboxes"] is not None and out["active_sboxes"] < out["lower_bound"]:
        raise RuntimeError("merged result contradicts the proven lower bound")
    return out


def solve_instance(cols, rounds, args, floor, table, binary):
    """Choose a backend and return a result row."""
    use_cpp = rounds > 7 and args.backend in ("auto", "cpp") and binary
    if not use_cpp:
        if solve is None:
            raise RuntimeError(
                "rounds <= 7 need the Python CP-SAT backend, but ortools is "
                "not installed. Install it with: python -m pip install ortools"
            )
        res = solve(
            cols,
            rounds,
            args.time_limit,
            args.workers,
            not args.no_sym_break,
            False,
            floor,
            table,
        )
        res["backend"] = "python"
        return res

    cpp_res = solve_cpp(
        binary,
        cols,
        rounds,
        args.cpp_time_limit,
        not args.no_sym_break,
        floor,
    )
    if args.backend == "cpp" or cpp_res.get("optimal"):
        return cpp_res

    if solve is None:
        return cpp_res

    # The C++ lower bound is valid, so pass it on to CP-SAT as a floor. This
    # can only prune, never change the true optimum.
    py_floor = max(floor, proven_lower(cpp_res))
    py_res = solve(
        cols,
        rounds,
        args.time_limit,
        args.workers,
        not args.no_sym_break,
        False,
        py_floor,
        table,
    )
    py_res["backend"] = "python"
    return combine_results(cpp_res, py_res)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cols", default="32")
    ap.add_argument("--rounds", default="1-24")
    ap.add_argument("--time-limit", type=float, default=300.0,
                    help="time limit for one CP-SAT backend call")
    ap.add_argument("--cpp-time-limit", type=float, default=30.0,
                    help="total time limit for the C++ attempt on one instance")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--backend", choices=["auto", "python", "cpp"],
                    default="auto",
                    help="auto: CP-SAT for <=7, C++ then CP-SAT fallback for >7")
    ap.add_argument("--cpp", default=None,
                    help="explicit path to the native active-S-box binary")
    ap.add_argument("--out", default=None,
                    help="output JSON path (default: analysis/bounds-cols<N>.json)")
    ap.add_argument("--no-sym-break", action="store_true")
    ap.add_argument("--no-windows", action="store_true",
                    help="do not use solved small-round values as redundant window constraints")
    args = ap.parse_args()

    cols_list = parse_int_list(args.cols)
    rounds_list = sorted(set(parse_int_list(args.rounds)))

    here = os.path.dirname(os.path.abspath(__file__))
    binary = find_cpp_binary(args.cpp)
    if args.backend in ("auto", "cpp") and rounds_list and max(rounds_list) > 7:
        if not binary:
            if args.backend == "cpp":
                ap.error("--backend cpp requested but no C++ binary was found")
            print(
                "warning: C++ binary not found; rounds > 7 will use CP-SAT",
                file=sys.stderr,
            )
        else:
            print(f"# C++ backend: {binary}", flush=True)

    for cols in cols_list:
        path = args.out or os.path.join(here, f"bounds-cols{cols}.json")

        # Resume: keep results for rounds we have already solved, so a long run
        # can be interrupted and restarted without losing work.
        results = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                results = json.load(f)
        done = {r["rounds"]: r for r in results}

        # Window table: only values this run (or a previous one) proved OPTIMAL.
        window_table = {}
        if not args.no_windows:
            for r in results:
                if r.get("optimal") and r["active_sboxes"] is not None:
                    window_table[r["rounds"]] = r["active_sboxes"]

        print(f"\n# cols={cols}  ({4 * cols} bytes, {32 * cols} bits)", flush=True)
        if window_table:
            print(f"# window table (proven optimal): {window_table}", flush=True)
        print("rounds | active S-boxes | lower bound | status | backend | seconds", flush=True)
        print("-------|----------------|-------------|--------|---------|--------", flush=True)

        for rounds in rounds_list:
            if rounds in done and done[rounds].get("optimal"):
                r = done[rounds]
                print(
                    f"{rounds:6d} | {r['active_sboxes']:14d} | {r['lower_bound']:11d} | "
                    f"{r['status']:6s} | {r.get('backend', 'python'):7s} |  (cached)",
                    flush=True,
                )
                continue

            # Never use a window length >= the instance we are solving.
            table = {L: v for L, v in window_table.items() if L < rounds}
            floor = floor_for(results, table, rounds)

            fresh = solve_instance(cols, rounds, args, floor, table, binary)
            cached = done.get(rounds)
            res = fresh
            if cached is not None and not cached.get("optimal"):
                res = merge_cached(cached, fresh)
                if (
                    res.get("active_sboxes") != fresh.get("active_sboxes")
                    or res.get("lower_bound") != fresh.get("lower_bound")
                ):
                    print(
                        f"# kept cached evidence for {rounds} rounds: "
                        f"incumbent {res.get('active_sboxes')}, "
                        f"lower bound {res.get('lower_bound')}",
                        flush=True,
                    )
            results = [r for r in results if r["rounds"] != rounds]
            results.append(res)
            results.sort(key=lambda r: r["rounds"])
            with open(path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)

            if res["active_sboxes"] is not None:
                # Only PROVEN lower bounds may become a floor for the next
                # instance. The incumbent of a timed-out run is an upper bound;
                # feeding it back as a floor would cut off valid trails and make
                # the next "proof" circular.
                if res.get("optimal") and not args.no_windows:
                    window_table[rounds] = res["active_sboxes"]
                print(
                    f"{rounds:6d} | {res['active_sboxes']:14d} | {res['lower_bound']:11d} | "
                    f"{res['status']:6s} | {res.get('backend', 'python'):7s} | "
                    f"{res['seconds']:7.1f}",
                    flush=True,
                )
            else:
                print(
                    f"{rounds:6d} | {'-':>14} | {res.get('lower_bound') or 0:11d} | "
                    f"{res['status']:6s} | {res.get('backend', 'python'):7s} | "
                    f"{res['seconds']:7.1f}",
                    flush=True,
                )

        print(f"\nwrote {path}", flush=True)
        final_table = {
            r["rounds"]: r["active_sboxes"]
            for r in results
            if r.get("optimal") and r["active_sboxes"] is not None
        }
        if final_table:
            analytic = best_partition_bound(final_table, rounds_list[-1])
            print(
                f"partition bound for {rounds_list[-1]} rounds: {analytic} "
                f"(from {final_table})",
                flush=True,
            )

        # Save the best witness at the largest fully-solved round count.
        best = None
        for r in results:
            if r.get("trail") and r.get("optimal"):
                best = r
        if best:
            wpath = os.path.join(here, f"witness-cols{cols}-r{best['rounds']}.json")
            with open(wpath, "w", encoding="utf-8") as f:
                json.dump(best, f, indent=2)
            print(f"wrote {wpath}  (verify: node analysis/verify_trail.js {wpath})", flush=True)


if __name__ == "__main__":
    main()
