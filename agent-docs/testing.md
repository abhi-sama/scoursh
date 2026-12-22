# Tests and hosted CI

The suites, the lints and what the hosted workflow does.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## Tests

```
tests/run-tests.sh                 # everything: every suite, every linter, then the shellcheck stage
tests/run-tests.sh --list          # the source of truth for exactly which suites, linters and stages exist today
tests/run-tests.sh <suite-name>    # one suite, e.g. tests/run-tests.sh sca
tests/run-tests.sh sca-precision   # dependency identity, replacement, marker and comment regressions
tests/run-tests.sh static-precision # native safe/unsafe pairs and same-file neighbors; see docs/NATIVE-PRECISION.md
tests/run-tests.sh lint-rules      # or one linter by name
tests/run-tests.sh shellcheck      # or the whole-tree shellcheck STAGE alone (the slowest thing in a
                                    # full run; it is neither a suite nor a linter file, so it lives in
                                    # STAGES and is listed separately by --list)
tests/lint-rules.sh                # record-format linter, error codes in rules/RULE-FORMAT.md §13
tests/lint-shell.sh                # the tension 4, 9, 24 and 26 shell lints
tests/lint-aws-readonly.sh         # read-only AWS lint, docs/FOUNDATION.md tension 23
tests/lint-status.sh               # the generated build-status blocks are current, and the guard bites
tests/lint-no-ai.sh                # no AI/LLM provider hostname, SDK name, or API-key env var
                                    # anywhere in the shipped tool (excludes docs and its own two files)
tests/lint-source-graph.sh         # caps the shellcheck -x hub fan-out per entry point at 17 (see
                                    # "Sharp edges" above); catches the shape in milliseconds, before
                                    # the shellcheck stage would spend minutes and 30+ GB finding it
tests/lint-docs-build.sh           # docs/build.html stays static: no external resource, no
                                    # network API, nothing executed
tools/gen-status.sh --write        # regenerate those blocks after landing a module
tests/e2e/fixture-scan.sh <dir>    # the end-to-end path on its own, for eyeballing a report
tests/localstack/run.sh [up|verify|down|all]   # OPT-IN: real API shapes via a local emulator.
                                    # Needs docker and a real `aws` CLI (neither is a scoursh
                                    # runtime dependency). NOT part of the suite above - see the
                                    # "AWS module" section below.
tools/daily-suite.sh               # the scheduled local runner: the whole suite on BSD, again on
                                    # GNU in a container, and a byte-for-byte diff of the two
tools/daily-suite.sh --status      # what the last scheduled run said (and whether one happened)
```

**`tests/run-tests.sh --list` is the source of truth for the current suite and linter names, not this
paragraph.**
This file used to hand-copy that list (as "eight suites: records | core | config | checks | findings |
report | http | e2e | scan"), and it silently went stale the moment `sast`, `sast-history`, `sca`, `iac`,
`exit-code-matrix`, `gate-mutation-proof`, and `ci-smoke` were registered - each addition is a one-line
edit to `SUITES=(...)` in `tests/run-tests.sh` itself (the "Adding a suite or linter" checklist in
`docs/CI-RUNBOOK.md`, updated 2026-09-21) that this
doc has no way of tracking automatically. Run `tests/run-tests.sh --list` to see what actually exists;
do not hand-maintain a duplicate enumeration here or trust one written before your current checkout.

**`--shard I/N` is WEIGHT-AWARE (LPT), not a plain `idx % N` deal** - a positional split could not
tell `tests/suites/scan.sh` (documented ~91 minutes alone) from a suite costing seconds, and CI run
35064153768 (dev, six shards) showed the consequence: the same two shards, on both userlands, clustered
enough cost to blow the ceiling while the lightest shard finished in a fraction of the time. The full
rationale, the LPT algorithm, and the default-weight degrade path (an item with no row still runs, at
an estimated average cost, never dropped) are in `tests/run-tests.sh`'s own `--shard` header comment -
read that before touching the mechanism. `tests/shard-weights.tsv` is the checked-in per-item cost
table; it carries real, sourced numbers for exactly two items today (`scan`, `color`) and refreshes only
by hand, from `SCOURSH_SHARD_RECORD=<path>` real timing data (CI's own "Run the suite" step already
collects and uploads this as a `shard-timing-<os>-shard<N>` artifact) - there is no automatic importer,
deliberately.

**The whole-tree shellcheck STAGE is not one item in that plan any more - its FILE LIST is, one item per
file.** It used to be a single `stage:shellcheck` entry, pinned like any other item to exactly one shard,
which made the stage itself the pole once the tree grew: CI run 35167252242 (dev, ten shards, both
userlands) had ZERO test failures - 18 of 20 jobs green - and the two shards that drew the stage were both
cancelled at the 150-minute ceiling mid-way through the stage's own pass 2 (the real-RSS watchdog runs the
tree's heaviest files ONE AT A TIME against a runner's whole headroom, on purpose - see the memory-model
bullet below), while nineteen other jobs sat idle with nothing to help. Every file `sc_stage` would
otherwise discover is now its own `file:<relpath>` item in the SAME LPT plan as every suite and linter; a
shard that owns some of them makes ONE `sc_stage` call at the end of its own list, over exactly that
subset, via `SCOURSH_SHELLCHECK_FILE_LIST` - which is no longer solely a test seam, it is now this
mechanism's real plumbing too (`tests/run-tests.sh`'s dispatch loop sets it itself, scoped to that one
call via bash's prefix-assignment semantics, never `export`). `_sc_run_pass`'s two-pass typical/runaway
budgeting and its real-RSS watchdog are UNCHANGED by this - a shard still checks its files exactly as
`sc_stage` always has; only WHICH files land in front of that machinery changed. `_sc_discover_files`
(`tests/run-tests.sh`) is the one place that walks `lib/tests/tools/modules/aws` + `scan.sh`, shared by
`sc_stage`'s own default discovery and the `--shard` planner, so the two can never check a different set
of files from each other.

**A file's weight is its `tests/lint-source-graph.sh` HUB SUM, cubed** (`_sc_file_weight_seconds`,
`tests/run-tests.sh`), not a hand-typed list of "today's heavy files" and not the flat
`SHARD_DEFAULT_WEIGHT_SECONDS`. The hub-sum walker itself now lives in `tests/lib/hubsum.sh`, shared
between that lint (which caps it) and this planner (which uses it as a cost proxy) - one definition, so
the two can never drift on what shellcheck -x actually follows. This is real, self-updating signal rather
than a snapshot: hub sum is recomputed from the tree's OWN current source graph every time the plan is
built, so a file that grows a new source edge next month is weighted correctly with no list for anyone to
remember to update - deliberately rejected the alternative of hardcoding "the 18 files pass 2 named on one
CI run" as the whole mechanism, since that list is a fact about the tree on one day and goes stale exactly
like `data/versions.db` would (the DAST-09 bullet above) - quietly, in the direction that reads as fine. A
real, measured `file:<path>` row in `tests/shard-weights.tsv` still wins over the computed default the
instant one is folded in, exactly like a suite's - nothing here forecloses hand-tuning a specific file once
real `SCOURSH_SHARD_RECORD` numbers exist for it.
`tests/suites/run-tests-stage.sh`'s `--shard` section is the proof, including the union-reconstruction
loop (unchanged code - it never looks at what KIND of item a line names) now covering file items for free,
and a dedicated section proving files spread across multiple shards, that heavy FILE items get separated
by weight the same way heavy suites already do, and that the DEFAULT weight is real hub-sum signal (two
single-file `hubsum_for` calls, not a whole-tree pass) rather than a placeholder. Almost every case in that
section runs under one shared, exported `SCOURSH_SHARD_WEIGHTS_FILE` override pinning every real file back
to the flat default - real, unoverridden hub-sum weighting is a full ~50-second whole-tree walk (paid once,
for `SHARD_FULL`, the section's own ground truth), and none of the STRUCTURAL properties being proved
(completeness, no duplicates, degeneration to round-robin, weight causing separation) depend on which real
numbers the weights happen to be - LPT visits every item exactly once regardless of the weight values,
so a bug that dropped or doubled an item is still caught under controlled weights, at a cost of seconds
rather than minutes.

See `docs/CI-RUNBOOK.md` for how the suite is run: the hosted workflow, the daily local runner, how to install and remove its schedule, how to read a result, the GNU/BSD dual-userland rationale, and the checklist for adding a new suite or linter.

`package.json` at the repository root exists **only** so the conventional `pnpm test` / `npm test`
entry point runs the real suite above.
`pnpm test` is a thin alias for `bash tests/run-tests.sh`: no dependencies, no lockfile, no
`node_modules`, no build step.
scoursh has no Node runtime dependency and is not becoming a Node project; the shell entry point,
`tests/run-tests.sh`, remains the real one and the one to run directly when Node/npm/pnpm are not on
the box.
Anyone tempted to add a dependency, a devDependency, or tooling config to `package.json` has
misunderstood why it exists - don't.

`build` is a no-op (`echo` plus `true`) for the same reason `test` is a thin alias: the agent
platform's hand-off gate runs `pnpm run build --if-present`, and measured behavior on pnpm 10.29.3 is
that `--if-present` does NOT suppress `ERR_PNPM_NO_SCRIPT` when the `build` key is absent from
`scripts` entirely - it only no-ops when the key exists. scoursh has no build step; the script exists
solely so the gate's `--if-present` check has a script to find.

Each suite runs in its own process, because `lib/core.sh` installs traps, sets shell options and owns a
scratch directory: a suite sharing a shell with another would not be testing what the tool does.
`shellcheck` runs over everything if it is installed and is skipped with a notice if it is not, since an
air-gapped host may not have it.

**Every test that pins a decision names the reading it fails under.**
That is not a style preference: review round 5 found that four rounds had all written the test after the
rule, so every suite agreed with its author's reading and certified the defect green.
A test that passes under both the correct and the rejected reading pins nothing and is worse than no
test, because it buys false confidence.

What the suite covers now, per `docs/DESIGN.md` §12 and the resolutions above:

- Every worked example in `rules/RULE-FORMAT.md` §12 and every negative example in §12.6, with the right error code at the right line and column.
- Fingerprint stability under reindentation and line shifts; five byte-identical matches in one file yielding five fingerprints; no duplicate fingerprint in the merged output.
- Tension 6's derived-finding case table, including cases 5, 6, 7, 8 and 9, each of which the round-2 rule returned `fixed` for.
- Redaction across all four output formats, with two distinct secrets yielding two distinct digests.
- Hostile evidence: a script tag, an ANSI sequence, a raw newline, invalid UTF-8 and a backtick run, asserted escaped in every emitter, with the CSP present and no `<script>` in the HTML.
- Byte-reproducible `findings.jsonl` across two runs.
- The five closed findings, each with a test that fails under the original implementation.

Still to come with its step: the read-only lint over a non-empty `aws/live/` (step 6). SARIF schema
validation (step 10) is done - see `tests/suites/sarif-schema.sh`, docs/STEP10-SARIF-PLAN.md's SARIF-05 -
and a no-egress run under `--paranoid` (step 8) is done - see `tests/suites/paranoid.sh`.
Byte-identical findings between GNU and BSD userlands is checked by `tools/daily-suite.sh`, not by
CI - see "The hosted workflow RUNS now - the repository went public - but it does not gate merges" below.

## The hosted workflow RUNS now - the repository went public - but it does not gate merges

**This section used to say the workflow was dormant. It is not: `abhi-sama/scoursh` is public, so the
`suite` job's `if: ${{ !github.event.repository.private }}` guard evaluates true and the job really
executes - but a `pull_request` run is now Ubuntu-only, not both legs.**
That guard is still correct and still wanted - it is what made the job report `skipped` rather than a
red X with zero steps while the repository was private and the account had no runner to assign - so do
not remove it when troubleshooting a "why didn't CI run" question.

**By later, maintainer-directed change, a PR waits on the Ubuntu leg alone.** The `suite` job's
`strategy.matrix.include` is itself built from `github.event_name`
(`.github/workflows/ci.yml`): a `pull_request` run gets the `ubuntu-latest` entry alone, so the
`macos-latest` leg is never generated as a job on that trigger - not generated and skipped. **`matrix`
is deliberately kept out of the job's own `if:`**: only `github`, `inputs`, `needs` and `vars` are valid
contexts there (`actionlint` catches a job `if:` that reads `matrix` - the first version of this change
shipped exactly that mistake, and it zeroed out every job on every trigger, reported as a `push`-event
run with zero check runs and no error surfaced anywhere but `actionlint`). The macOS leg (~2.5h) was the
pole every PR waited on while the maintainer merges on the Ubuntu leg (~1.5h). `push` to `main` or `dev`
still gets both legs - `push` gained `dev` alongside `main` for exactly this - so a macOS-only
regression is still caught on `dev` before it is promoted to `main`, just after merge rather than
before it. The `compare` job (the tension-24 GNU/BSD findings diff) needs both legs' artifacts, so it
carries `if: github.event_name != 'pull_request'` (a job-level `if:` reading only `github`, which is
fine) and is skipped, not failed, on a `pull_request` run. Neither leg's own checks were weakened - only
when the macOS leg and `compare` run moved.

Two things follow, and they pull in opposite directions:

- **A red check is now real information**, not an artefact of a billing condition. When this section
  was written CI had been red on `dev` on BOTH legs for a long time, and the cause was the
  whole-tree `shellcheck` stage rather than any defect in the tree - see "the memory model" in
  `docs/CI-RUNBOOK.md` and the CI-path notes in `tests/run-tests.sh`.
- **CI still does not gate merges**, by standing maintainer instruction. The verification gate for a
  change here remains a real local `bash tests/run-tests.sh` run, reported honestly. Do not read a
  green check as a substitute for it, and do not block on a red one without reading what failed.

**`shellcheck`'s FINDINGS ARE NOT VERSION-STABLE, so `.github/workflows/ci.yml` PINS AN EXACT VERSION on both legs and the stage PRINTS the version next to its verdict.** It used to install `shellcheck` from `apt` on Linux and `brew` on macOS - two versions on the two legs, and a third on whatever a contributor has. The first CI run that got far enough to reach a verdict reported **56 findings across 18 files** on `ubuntu-latest` that no local run and no `macos-latest` run could reproduce over the identical tree. Measured rather than inferred: **0.9.0** (apt's build) over 14 of those 18 files reports SC2119 x17, SC2317 x14, SC2002 x6, SC2120 x4, SC2015 x2, and **0.11.0** over the same 14 reports **zero**. SC2317 ("command appears unreachable") is the bulk of it and is exactly what this codebase provokes by design, since traps and the `SCOURSH_HTTP_TRANSPORT`/`SCOURSH_PARANOID_*` seams invoke functions indirectly. Do not "fix" findings that appear only on CI before checking the version line the stage now prints.

**A "the read is BOUNDED at read time" assertion is STRUCTURAL, never a wall clock - `tests/lib/bounded-read.sh` is the one implementation.** The obvious assertion ("the variable holds exactly `cap` bytes") passes under BOTH readings, because the pre-fix code slurped everything and then trimmed - so five suites reached for elapsed time as a proxy, with an 800ms ceiling calibrated on one contributor's Mac. On `macos-latest` one measured 801ms and failed a whole job by a millisecond; on `ubuntu-latest` three measured 1593/1220/1215ms with every implementation correct. The replacement applies PR #107's lesson (a rendezvous, not a clock): the body is served through a FIFO by a producer that writes a completion marker **only if `dd` drained the source**, so a bounded reader leaves it parked and an un-bounded one lets it finish. Four things there are easy to get backwards and each shipped as a PASSING test before it was measured:
  - the backgrounded producer inherits the transport's stdout, and `lib/http.sh` runs the transport inside `$(...)`, which does not return until every holder of that pipe closes it - the producer needs `>/dev/null 2>&1 </dev/null` or `http_request` deadlocks against it;
  - the marker must be written with `dd ... && printf done`, never as two statements: a bounded reader closes the pipe, `dd` dies of SIGPIPE, and the next statement writes the marker anyway - measured, the assertion passed under the reading it exists to reject;
  - a FIFO is consumed ONCE and `modules/dast/auth_engine.sh` reads its body sink twice (the bounded `read -N`, then `cat -- "$bodyf" >>"$corpus"`), so the producer must serve later openers an immediate EOF or the second reader blocks forever;
  - a time ceiling cannot discriminate at all below a certain fixture size - the ~5 MiB header case's un-bounded read completes in **208ms**, so its 800ms ceiling reported `ok` under the defect and only the byte-exact cap assertion caught it. Every one of the five is now mutation-proven in both directions.

**The one thing about the CI shellcheck stage that must not be undone: it runs ONE `shellcheck`
invocation per FILE, never a batch.** `shellcheck` holds every file it is given plus each one's whole
`-x` closure in a single heap, so a batched invocation's peak is the **sum** over its batch rather
than the **max** over it. The stage used to hand `(files + 1) / 2` files - 85 of them - to each of two
processes, which killed the `ubuntu-latest` job outright (exit 143, "The runner has received a
shutdown signal", no stage output and not even the `if: always()` log upload) and made `macos-latest`
swap for 41m45s to do the same work. Batching looks like an obvious speed-up and is the single change
that breaks CI hardest; `tests/suites/run-tests-stage.sh` section M asserts the per-file contract from
inside the stub `shellcheck`, because a batched run and a per-file run print an identical verdict and
nothing in the stage's own output can tell them apart. Two further properties of that path are
deliberate: the CI path has a real-RSS watchdog, and no `skipped` outcome (on CI the runner IS the target,
so a file that cannot be checked FAILS rather than being dropped - which is what keeps a green CI run
from meaning "every file we felt like checking was clean").

What actually runs today is `tools/daily-suite.sh`, a local runner on a `launchd` daily schedule.
`docs/CI-RUNBOOK.md` is the authority for how it is installed, what it records, and how to read a
result; three things are worth knowing before touching it:

- **A missing or stale result is never a pass.**  `--status` reports `NEVER RUN`, `DID NOT FINISH` and
  `STALE` as distinct non-zero outcomes, and a run writes `verdict=INCOMPLETE` to `STATUS` *before* it
  starts work rather than writing a verdict after it succeeds.  With no PR check watching, a cron job
  that quietly stopped firing would otherwise leave a genuine old `PASS` behind and read as green.
- **A skipped leg is not a pass either.**  If docker is unusable the GNU leg is recorded as skipped and
  the verdict is `PASS-PARTIAL`, exit 5 - because tension 24's cross-userland guarantee genuinely was
  not checked that run.
- **The runner pins `/usr/bin:/bin:/usr/sbin:/sbin` ahead of `PATH` and then PROVES the userland is
  BSD, aborting if it is not.**  On this class of machine an interactive `PATH` resolves `grep` to
  ugrep and `find` to bfs; a suite run under those goes green while testing tools scoursh does not ship
  on, which is worse than not running it at all.  `tests/suites/daily-suite.sh` section B pins that the
  guard bites, in both directions - a shadow reachable only through `PATH` must be *overridden* by the
  pin and the run must proceed, so the suite can tell the pin working from the pin missing.

**Pinning the system path also pins `/bin/bash` 3.2.57, and `tests/run-tests.sh` spawns every suite as
a bare `bash "$path"`.**
That is measured, on the first real end-to-end run: all 35 checks died with "bash >= 4.2 required"
while the runner itself was healthy.  The fix is a one-entry shim directory holding only a `bash`
symlink, placed ahead of the pinned path - prepending the modern bash's own directory instead would put
Homebrew or a Nix profile back in front of `/usr/bin` and hand the grep shadow its win back.

**`SCOURSH_SCRATCH` is EXPORTED, so a nested `tools/*.sh` invocation shares its parent's scratch
directory** (`lib/core.sh`: that is deliberate, so `xargs -P` workers use the parent's; only
`SCOURSH_SCRATCH_OWNER` is non-exported, which is what keeps a worker from erasing it).
The consequence bit on the second real end-to-end run: `tests/suites/daily-suite.sh` runs
`tools/daily-suite.sh` as a subprocess, so the nested run got the same scratch directory AND its own
`$BASH` was the outer run's bash shim - one fixed shim path plus an underefenced `ln -sf` pointed that
shim at itself, and every check spawned after that suite died with "Too many levels of symbolic links",
from a run that had been green until then.
Anything writing a fixed-name file into `$SCOURSH_SCRATCH` from a `tools/` script has the same problem:
name it per-PID, and dereference `$BASH` before treating it as a real interpreter path.
