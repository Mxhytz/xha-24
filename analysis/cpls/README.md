# Native C++ active-S-box analysis

This directory contains a C++ DIMACS generator and MiniSat driver for the
active-S-box trail model. It is an optional backend for rounds greater than 7;
the CP-SAT model in `analysis/milp_active_sboxes.py` remains the reference and
the fallback. The C++ path is sound but incomplete: MiniSat has no native
cardinality propagator, so a tight cardinality instance can time out.

Build on Linux:

```sh
cmake -S analysis/cpls -B build/cpls
cmake --build build/cpls
```

Place a `minisat` executable in `analysis/cpls/`, or build the bundled solver
and copy it there:

```sh
cp analysis/cpls/minisat-build/Release/minisat analysis/cpls/minisat
chmod +x analysis/cpls/minisat
```

Build on Windows:

```bat
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\Tools\VsDevCmd.bat"
cd /d analysis\cpls
build.bat
```

Smoke test (the instance the CI job runs):

```bat
milp_active_sboxes.exe --cols 4 --rounds 1 --target 1 --time-limit 20 --minisat minisat.exe --compact
```

Run an exact search:

```bat
milp_active_sboxes.exe --cols 32 --rounds 8 --time-limit 60 --json out.json
```

Run a bounded witness search:

```bat
milp_active_sboxes.exe --cols 32 --rounds 5 --target 34 --time-limit 60 --json out.json
```

`--target N` asks for a trail with **at most** `N` active S-boxes. It is not an
equality proof. The result is exact only when the caller already has a proven
lower bound equal to the witness's actual count. This is the mode
`analysis/run_bounds.py` uses to test whether the partition floor is attained.

Useful options:

| Option | Meaning |
|---|---|
| `--cols 4\|32\|64\|128` | state geometry |
| `--rounds N` | number of rounds |
| `--time-limit S` | total wall-clock budget for all solver calls |
| `--target N` | find a trail with at most `N` active S-boxes |
| `--min-active N` | start the exact search from a proven lower bound |
| `--window-bounds L:V,...` | add proven `L`-round window floors as pruning |
| `--period P` | restrict to trails whose activity repeats with period `P` |
| `--no-sym-break` | disable the column-0 symmetry break |
| `--json PATH` | write the normalized result |
| `--witness PATH` | write the result and trail to a second file |
| `--compact` | one-line JSON |
| `--stats` | print CNF variable and clause counts to stderr |
| `--keep-cnf PATH` | keep the generated CNF (debugging only) |
| `--minisat PATH` | use a specific MiniSat executable |
| `--quiet` / `--verbose` | control solver and driver output |

## Result semantics

The driver returns three states:

- `SATISFIABLE`: a model was found. In target mode it has at most `target`
  active S-boxes; in exact mode the row is a valid upper bound.
- `UNSATISFIABLE`: no model exists under the current constraints. In target
  mode `target + 1` is a valid lower bound.
- `UNKNOWN`: the deadline was reached, MiniSat returned `INDET`, or no result
  file was written. **Never treat this as a proof.**

Exit codes: `0` optimal or target satisfied, `3` a feasible/UNSAT result that is
not an optimum, `4` unknown/timeout, `2` driver error.

## Timeouts

This MiniSat build ignores `-cpu-lim` on Windows and prints
`WARNING! CPU-time limit not supported on this architecture.` The driver
therefore runs MiniSat as a child process and terminates it at a wall-clock
deadline. Each CNF and result file gets a unique name and is removed after the
call, so a stale `SAT` from an earlier run cannot be attributed to the current
one.

## Why the Python fallback exists

The CNF model is correct: appending the known 34-active 5-round trail as unit
clauses makes MiniSat return SAT immediately. The difficulty is search. The
sequential counter used for global cardinality is still expensive at this
scale, even with the direct `atLeast` encoding and after removing the unused
`--min-active` constraint. For tight bounds at 8 or more rounds,
`analysis/run_bounds.py` gives the C++ attempt a bounded window and then lets
CP-SAT finish. The merge keeps the strongest certified
lower bound and the best witness from either backend.

Measured on this machine:

| Query | Result |
|---|---|
| `cols=4, rounds=4`, exact | 25 in about 42 s |
| `cols=32, rounds=5, target 34` | no result in 60 s |
| `cols=32, rounds=5, target 200` | 159 active in at most 20 s |
| `cols=32, rounds=12`, hybrid | incumbent 95, lower bound 90, 311.9 s |
| `cols=32, rounds=24`, hybrid | incumbent 190, lower bound 180, 333.8 s |

The 12- and 24-round exact values still come from the partition bound plus the
verified 90 and 180 witnesses, not from closing the optimisation in the hybrid
run.
