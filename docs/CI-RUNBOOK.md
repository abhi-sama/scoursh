# Runbook: how this project's tests are actually run

> **Current-status note (2026-09-21).** Pull requests run a 10-shard Ubuntu matrix. Pushes to `dev` and
> `main` additionally run macOS and the GNU/BSD comparison. The heaviest ShellCheck files are handed to
> the scheduled local `tools/daily-suite.sh` path; see `tests/shellcheck-heavy-files.txt`.

Audience: engineers contributing to scoursh (PR authors), and whoever administers the machine the local suite runs on.

## Two paths, and which one actually runs right now

There are two ways this project's suite gets run: a local daily runner on the maintainer's own machine, and a GitHub Actions workflow (`.github/workflows/ci.yml`) that runs for real now that the repository is public, though a pull request gets the Ubuntu leg only (see the next bullet for what that leaves out).

- **`tools/daily-suite.sh` is the maintainer's real path, and it runs today.**
  It is described in full below: the BSD-userland assertion, the GNU leg via a container, the byte-for-byte cross-userland diff, and how to install its daily schedule.
- **`.github/workflows/ci.yml` RUNS. The repository is public now, but a `pull_request` run is Ubuntu-only.**
  This bullet used to say the workflow was dormant, and the mechanism it described was correct while it lasted: the `suite` job carries `if: ${{ !github.event.repository.private }}`, which the Actions scheduler evaluates before ever asking for a runner, so on a private repository the job was **skipped** rather than attempted - no red X from the missing-machine billing condition described under "Why" below. `abhi-sama/scoursh` is public, that condition is `false`, and the guard now lets the job through exactly as designed. **Keep the guard**: it is what makes the workflow safe to carry in a fork or if the repository is ever made private again.
  By later, maintainer-directed change, the `suite` job's `strategy.matrix.include` is itself built from `github.event_name`: a `pull_request` run gets the `ubuntu-latest` entry alone, so the `macos-latest` leg is never generated as a job at all on that trigger - not generated and skipped, which is a difference that matters here, since `matrix` is not one of the contexts a job-level `if:` can read (`github`, `inputs`, `needs`, `vars` only; `actionlint` catches a job `if:` that references `matrix`). That leg (~2.5h) was the pole every PR waited on while the maintainer merges on the Ubuntu leg (~1.5h) alone. A `push` to `main` or `dev` still gets both legs, so a macOS-only regression is caught on `dev` before it is promoted to `main` - just after merge, not before it. The `compare` job (below) follows the same rule: it needs both legs' findings, so it carries `if: github.event_name != 'pull_request'` and is skipped (not failed) on a `pull_request` run.
  A red check is therefore real information now. It is still **not** a merge gate - see the next bullet.

Read that literally, because it changes what merging means **today**, regardless of which path this file describes:

- **A pull request carries no automatic pass/fail on the parts that actually catch a regression.**
  The `ubuntu-latest` leg runs for real on a `pull_request` trigger and produces a genuine red or green check - see the bullet above. What is skipped, not run-and-ignored, on that trigger is the `macos-latest` leg (not even generated as a job, per the matrix note above) and the `compare` job, which needs both legs' findings. So a macOS-only regression, or anything the cross-userland diff alone catches, looks on GitHub exactly like a PR that breaks nothing - the Ubuntu leg passing is real information, but it is not the whole suite this file describes below.
- **A push to `main` or `dev` does run the full matrix, plus the `compare` job - but only after the commit has already landed there, not before a PR merges into it.** For catching a regression *before* it merges, nothing but the daily local run described below, and whatever you run yourself, covers the ground the `pull_request` trigger's Ubuntu-only leg leaves out.
- **Anyone merging is the check.**
  Before merging, either run `tests/run-tests.sh` against the merge result yourself, or confirm that a daily run *newer than the change* passed.
  An older green result says nothing about the commit in front of you - see "Reading a result" for why the runner reports staleness rather than letting an old PASS stand in for a current one.

That is a real loss of a real control, stated here rather than papered over.
The local runner covers the *repository over time*; the hosted workflow now covers *this pull request before it lands* on its Ubuntu leg alone - neither one gives a PR the macOS leg or the cross-userland `compare` job before merge.

### Why

GitHub Actions stopped assigning machines to this repository on 2026-08-02: every run since then failed within seconds with no machine allocated and zero steps recorded, reproduced identically on a second private repository.
That is an account-level compute-billing condition on *private* repositories, not a fault in any workflow file - a self-hosted runner was registered as a way around it and then deregistered, since it had nothing to run against either; a self-hosted runner still needs Actions itself to dispatch a job to it.

Making the repository public removes that condition: hosted Actions is free for public repositories, and does not draw on the same private-repository minutes quota that was exhausted.
That has since happened - `abhi-sama/scoursh` is public, and `.github/workflows/ci.yml` runs for real now, giving forks and contributors, who do not have the maintainer's own machine, a real check with nothing to set up.
The workflow's trigger was also part of why this account's Actions minutes were exhausted before that: it used to fire on both `push: ['**']` and `pull_request`, so every push to a branch with an open PR ran the whole matrix twice.
It became `push: [main]` plus `pull_request`, so a push to a branch with an open PR ran the matrix once, not twice, and a push to a branch with no PR ran it only if that branch was `main`.
It is now `push: [main, dev]` plus `pull_request`, with the matrix itself split by trigger (see the bullet above): `pull_request` runs the Ubuntu leg only, and `push` to `main` or `dev` runs both legs. A push to a branch with an open PR still runs the matrix once per event, not twice - it is the same event that used to run the full matrix that now runs Ubuntu-only, and the fuller `push`-triggered run only happens once that branch's commits land on `dev`.

Two things decided rather than inherited once Actions can run again:

- **The daily local runner stays.**
  It is not redundant with a public-repository Actions run: it is the only thing that keeps working if Actions billing changes again, and it is what caught the missing BSD-userland assertion in the first place (see below) - a guarantee the retired hosted-CI matrix never checked for.
- **Branch protection is still not enabled, and can't be yet.**
  Both the classic branch-protection API and the rulesets API return `403 "Upgrade to GitHub Pro or make this repository public to enable this feature."` on a Free-plan private repository.
  Admin permission and token scope were both confirmed and are not the problem.
  Making the repository public removes that blocker too, at which point turning the workflow's job names into required status checks is the natural next step.
  Until then, "changes land via PR only" is process discipline, not a server-side gate.

## What runs instead

`tools/daily-suite.sh` - a local runner, on the operator's own machine, once a day.

```
tools/daily-suite.sh                       # the daily run, on demand
tools/daily-suite.sh --status              # what the last run said
tools/daily-suite.sh --check-userland      # just the BSD-userland assertion
tools/daily-suite.sh --print-launchd       # the LaunchAgent for the schedule
tools/daily-suite.sh --help
```

A run does five things, in order:

1. **Pins the system userland and proves it is BSD.** See "The BSD-userland requirement" below.
   It aborts here rather than producing a result, if the userland is wrong.
2. **Resolves a bash at or above the frozen 4.2 minimum**, and refuses to run the suite at all otherwise.
   macOS's own `/bin/bash` is 3.2.57 and has no associative arrays.
3. **Runs `tests/run-tests.sh` in full, serially,** on the macOS/BSD userland - every suite and every linter, one process each.
   Nothing is fanned out: parallel batches starve each other on a single workstation, which is measured rather than assumed.
4. **Runs the same suite again inside a Linux container** for the GNU userland (`tools/daily-suite/gnu.dockerfile`, `tools/daily-suite/gnu-leg.sh`), which asserts *its* userland is genuinely GNU on the way in.
5. **Diffs the two legs' findings byte for byte.**
   This is `docs/FOUNDATION.md` tension 24's actual requirement: not that the suite passes on both userlands, but that they produce the same findings, the same fingerprints and the same bytes.
   It is the job the retired `compare` CI job used to do.

`tests/run-tests.sh` remains the single entry point, and `tests/run-tests.sh --list` remains the source of truth for which suites and linters exist.
A new suite or linter is picked up by the daily run automatically once it is registered there; nothing else needs editing.

### The GNU leg, and when it does not run

The GNU leg needs a working `docker`.
By default (`--gnu auto`) an absent docker, a stopped daemon, or a failed image build is **recorded as a skipped leg**, and the run's verdict becomes `PASS-PARTIAL` with exit status 5 - never `PASS`.
A run that did not check tension 24 does not get to claim it did.

- `--gnu require` turns those conditions into a hard failure instead.
- `--gnu off` skips the leg deliberately; the verdict is still `PASS-PARTIAL`, because the guarantee still was not checked.

The image is tagged with `gnu.dockerfile`'s own sha256, so it is built once per version of that file and never rebuilt - and never reaches the network again - until the file changes.
The first build needs the network.

Two things the container needs, both found by running it rather than by reasoning about it:

- **git has to resolve inside it.**
  The checkout and the result directory are mounted at their own absolute host paths, and a `git worktree` checkout's git directory (whose `.git` is a *file* holding an absolute path into the main repository) is mounted read-only as well.
  Without that, `git rev-parse --show-toplevel` fails in the container, `lib/core.sh` falls back to the resolved `--path` as the scan root, and every finding's repository-relative `loc_path` is computed from a different root than the BSD leg used - 15 `sast` and `iac` assertions failed that way, with nothing wrong in either rule pack.
  Note for anyone touching that mount: on Docker Desktop for macOS a bind whose source and destination are the *same* absolute path is silently not mounted when the `-v ...:ro` suffix form is used, and works when written as `--mount type=bind,...,readonly`.
- **Enough memory for ShellCheck.**
  About 5 GB, which the default Docker VM has.
  It used to need far more: `shellcheck -x` follows `source` directives statically, where the runtime "already sourced" guards do not exist, so `modules/sca/engine.sh` and `modules/sca/php_engine.sh` sourcing *each other* was an unbounded static cycle - 43.6 GB peak and 236 seconds on one file, which the 64 GB macOS leg survived and the container did not.
  One `# shellcheck source=/dev/null` on the back-edge (see `modules/sca/php_engine.sh`) cuts it to 4.6 GB and 16 seconds with no loss of analysis.

  **A cycle is not the only shape that does this, and the second shape is the one this tree actually has.**
  `shellcheck -x` does not memoise: it re-expands a file EVERY time it is reached, so a *diamond* in an acyclic graph multiplies just as a cycle does.
  Measured on this tree: `lib/http.sh` sources both `lib/config.sh` and `lib/findings.sh`, and both reach `lib/records.sh` -> `lib/core.sh`; `modules/dast/passive/cookies.sh` reaches `lib/http.sh` through `inject_engine.sh` *and* through `auth_engine.sh`; and `tests/suites/dast-cookies.sh` sourced `cookies.sh` six separate times on top of that.
  The compounded result was **156,852 inlined lines for that one entry point, 91% of them duplicates** - `lib/core.sh` inlined 29 times - which measured 23.42 GB and had not finished after 29 minutes, so the stage's own 12 GB watchdog killed it and `tests/run-tests.sh` could not exit 0 on any branch.
  The fix is the same one line, applied to every edge whose target the entry point already reaches another way: **47 `# shellcheck source=/dev/null` directives across 25 files**, each one *lossless* (the file is still inlined once, via the kept edge), taking that entry point to **34,881 lines**.
  Cut a duplicate edge, never a file's only edge: the second is a real loss of analysis and shows up as new SC2154/SC2034 noise in the parent.

  Count them from the tree rather than from this sentence, and count the ADDED set rather than the total - six files carried such a directive before this work:

  ```sh
  git grep -c '# -x back-edge cut:' -- '*.sh' | awk -F: '{s+=$2} END {print s}'   # 47
  git grep -l '# -x back-edge cut:' -- '*.sh' | wc -l                             # 25
  ```

  **Peak RSS varies with the host and with how much the tree has grown since, and the honest figure is the larger one.**  `tests/suites/dast-cookies.sh` measured **8.42 GB / 173 s** on one machine and **9.87 GB / 217 s** on another when those cuts landed; **re-measured later on the tree as it then stood it reached 12.99 GB**, with `tests/suites/dast-jwt.sh` at 12.96 GB (same method throughout: `/usr/bin/time -l`, one file at a time).  **`dast-cookies.sh` is the file closest to the ceiling** - it is where a regression will surface first, followed by `dast-jwt.sh`.
  Two lessons from that drift, both of which cost a ticket: these figures **go stale as the tree grows**, so re-measure rather than trusting the number written here; and the per-process budget was for a while set *below* the real worst case, which killed those two files as false failures.
  **Every figure in this bullet is historical.** A later ticket cut eleven more back-edges and re-measured the whole heavy tail; `dast-cookies.sh` is now 5.44 GB and the tree's worst file is 5.75 GB. See "The memory model" below for the current table, and read this bullet only as the account of how those earlier cuts were found.
  These directives are load-bearing.  Deleting one because it "looks unnecessary" puts the stage back over budget.

The container is ARM Linux on an Apple Silicon host, rather than the x86-64 Linux the retired hosted CI provided.
For a GNU-versus-BSD *userland* comparison that is faithful: what tension 24 checks is coreutils/grep/sed/bash behaviour, none of which is architecture-dependent.
Do not add `--platform` to force emulation.

## The BSD-userland requirement

This is the sharpest edge in the whole arrangement, and the reason the runner asserts rather than assumes.

On a developer's interactive PATH on this class of machine, `grep` can resolve to **ugrep** and `find` to **bfs**.
Neither is BSD; neither exists on any real macOS target.
A suite run under those goes **green while testing the wrong tools**, which is strictly worse than not running it: it manufactures confidence in a property nobody checked.

`docs/FOUNDATION.md` tension 24 is a register of shell facts that genuinely differ between GNU and BSD, every one of them found by *running* the command rather than reasoning about it, and `AGENTS.md` records measured behaviour of **BSD grep 2.6.0-FreeBSD** specifically - the grep at `/usr/bin/grep`.

So `tools/daily-suite.sh`:

- **Pins `SCOURSH_SYSTEM_PATH`** (default `/usr/bin:/bin:/usr/sbin:/sbin`) ahead of the inherited `PATH`, before it even sources `lib/core.sh` - which binds its pattern engine at source time and would otherwise bind the shadow.
- **Requires each of `grep`, `find`, `sed` and `awk` to resolve inside that pinned path**, so a tool that escaped the pin is a failure rather than a silent substitution.
- **Requires `grep --version` to report BSD grep**, and rejects it if it reports GNU grep - which catches a shadow that sits in the right directory but is the wrong tool.
- **Rejects a `find` or `sed` that answers `--version` at all**, since the BSD ones do not; that is how bfs and GNU findutils announce themselves.

Any of those failing aborts the run with exit 4 and a message naming what it found.
Nothing is written that could be mistaken for a result.

`tests/suites/daily-suite.sh` section B proves each of those guards *bites*, by shadowing the system grep and requiring the abort - including the case that only the version check can catch (a shadow that forwards `--version` to the real binary is caught by the resolved-path check, and one that lies about its version while sitting in the right place is caught by the version check).
It also pins the mechanism working in the other direction: a ugrep-shaped shadow that is merely early on `PATH` must be *overridden* by the pin and the run must proceed, so the suite can tell "the pin works" from "the pin is missing".

## Reading a result

Results live under `$SCOURSH_DAILY_DIR`, defaulting to `~/Library/Logs/scoursh` on macOS (`~/.local/state/scoursh` elsewhere).

```
~/Library/Logs/scoursh/
├── STATUS                       one line, overwritten each run - what --status reads
└── runs/<UTC timestamp>/
    ├── summary.txt              verdict, both legs, which checks ran, failure detail
    ├── userland.txt             exactly which grep/find/sed/awk/bash produced this result
    ├── bsd-suite.log            full output of the BSD leg
    ├── gnu-suite.log            full output of the GNU leg
    ├── checks.txt               every suite and linter that ran, and its result
    ├── bsd-findings.jsonl       normalised fixture-scan findings, per leg
    ├── gnu-findings.jsonl
    └── compare.diff             present only when the two legs disagreed
```

`tools/daily-suite.sh --status` is the thing to run.
Its exit status is the answer:

| Reported | Exit | Means |
|---|---|---|
| `PASS` | 0 | Both legs ran, both passed, and their findings are byte-identical. |
| `FAIL` | 1 | A suite, a linter, or the cross-userland comparison failed. |
| `PASS-PARTIAL` | 5 | Everything that ran passed, but a leg was skipped, so tension 24 was not checked. |
| `DID NOT FINISH` | 5 | A run started and never reached a verdict - killed, timed out, or the machine slept. |
| `STALE` | 5 | The newest result is older than the threshold (default 36h, `--max-age-hours`). |
| `NEVER RUN` | 5 | There is no result at all; most likely the schedule was never installed. |
| `UNREADABLE RESULT` | 5 | The status file is not in a format this version understands. |

**A silent absence must never read as success**, and the last four rows are how that is enforced.
A cron job that quietly stopped firing three weeks ago leaves a genuine `PASS` behind; reporting that as a pass is exactly the failure this arrangement would otherwise have, given that nothing else is watching.
So an old `PASS` is `STALE` and non-zero, and a run that started but never finished leaves `verdict=INCOMPLETE` on disk from the moment it begins - the previous run's `PASS` is overwritten *before* any work happens, not after it succeeds.

On failure the runner also raises a macOS notification (best effort; `--no-notify` suppresses it, and it can never change the exit status or the recorded result).

## Installing the daily schedule

A user LaunchAgent.
The plist is **generated, not committed**: it has to carry this checkout's path and this machine's bash, and `docs/DESIGN.md` §1 forbids a shipped file carrying either.

```sh
# from the repository root
# The results directory must exist before the agent first runs: launchd does not
# create the parent of StandardOutPath, and the plist points both of its log
# paths in there.
mkdir -p ~/Library/Logs/scoursh ~/Library/LaunchAgents
./tools/daily-suite.sh --print-launchd --hour 3 --minute 30 \
  > ~/Library/LaunchAgents/sh.scoursh.daily-suite.plist

launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/sh.scoursh.daily-suite.plist
launchctl print "gui/$(id -u)/sh.scoursh.daily-suite" | head -20   # confirm it loaded
```

`RunAtLoad` is deliberately `false`, so loading the agent does not kick off a full suite run on the spot.
To prove the wiring end to end without waiting for the slot:

```sh
launchctl kickstart -p "gui/$(id -u)/sh.scoursh.daily-suite"
./tools/daily-suite.sh --status      # a few minutes later
```

Uninstall:

```sh
launchctl bootout "gui/$(id -u)/sh.scoursh.daily-suite"
rm ~/Library/LaunchAgents/sh.scoursh.daily-suite.plist
```

Regenerate and reload the plist whenever the checkout moves, or the bash it resolved moves.
Nothing detects that for you; `--status` reporting `STALE` is the symptom.

### Prerequisites on the machine

None of these is a scoursh *runtime* dependency; they are what running its test suite needs.

| Needed | For | If missing |
|---|---|---|
| bash >= 4.2 (`brew install bash`) | the suite itself | run aborts, exit 4, message naming 4.2 |
| a genuine BSD userland at `/usr/bin` | the BSD leg meaning anything | run aborts, exit 4, message naming what it found |
| `shellcheck` (`brew install shellcheck`) | `tests/run-tests.sh`'s final linter | the suite skips it and says so; the run still passes |
| `docker` | the GNU leg | leg skipped, verdict `PASS-PARTIAL`, exit 5 |
| network, once per `gnu.dockerfile` version | building the GNU image | leg skipped, verdict `PASS-PARTIAL`, exit 5 |

`SCOURSH_BASH` overrides bash selection and is **authoritative**: if it points at something below 4.2 the run fails rather than quietly picking a different interpreter, because a result produced by an interpreter nobody asked for is not the result that was asked for.

## The repository IS public - what that changed

This section used to be written in the future tense ("when the repository goes public"). It has happened. `.github/workflows/ci.yml` needed no rewriting for it, exactly as this section predicted: it was already the shape a public repository's CI should be.

1. A matrix `suite` job over `ubuntu-latest` (GNU) and `macos-latest` (BSD), each installing a bash >= 4.2 and `shellcheck`, then running `tests/run-tests.sh` and uploading the suite log plus a normalised `findings.jsonl`.
2. A `compare` job that downloads both legs' normalised findings and `diff -u`s them - the same assertion `tools/daily-suite.sh` already makes locally, today.
3. The check names GitHub displays are the jobs' `name:` fields, not the workflow name; read them off a real run before configuring them as required status checks.

What it changed:

1. **`github.event.repository.private` is `false`**, so the `suite` job's `if:` guard stops skipping it and hosted Actions assigns machines (public repositories are free). `pull_request` and pushes to `main` produce real checks, with no workflow edit needed - and the first thing those real checks found was that the whole-tree `shellcheck` stage did not fit a hosted runner at all (see "the memory model" below). A later, maintainer-directed change split the matrix by trigger: `pull_request` runs `ubuntu-latest` only (and `compare` is skipped, since it needs both legs' findings), and `push` to `main` or `dev` runs both `ubuntu-latest` and `macos-latest` plus `compare`. The PR wait time this halves, and the macOS coverage this preserves on every commit that lands on `dev`, are both stated directly in `.github/workflows/ci.yml`'s own comments.
2. **Branch protection becomes available**, per the 403 described above. Turning the `suite` and `compare` job names into required status checks is a natural next step, but it has NOT been done: by standing maintainer instruction CI does not gate merges here, and the verification gate remains a real local `bash tests/run-tests.sh` run.
3. **"No automatic pass/fail" is no longer universally true.**
   It is now true only for pushes to non-default branches with no open PR, same as any other repository's Actions setup.

Nothing about the daily local runner changes when this happens: it keeps running, alongside hosted Actions, as the maintainer's own fast path and as the only check that keeps working if Actions billing changes again.

## Checklist: adding a new suite or linter

1. **Write it as its own script.**
   Suites live at `tests/suites/<name>.sh`; linters live at `tests/<name>.sh`.
   Each runs in its own process (`lib/core.sh` installs traps and owns a scratch directory per process; sharing a shell with another suite would not test what the tool actually does).
2. **Name the reading each pinned test fails under**, in a comment on the assertion.
   This is a standing repository rule (see `AGENTS.md`'s Tests section): a test written after the rule, with no stated failing reading, can pass under both the correct and the rejected implementation and certify a defect green.
3. **Register it** in `tests/run-tests.sh`'s `SUITES` or `LINTERS` array (`STAGES` is for the one thing that is neither - the whole-tree `shellcheck` run, which has no script of its own).
   Do not invoke it from anywhere else; `run-tests.sh` is the single entry point `pnpm test` and `tools/daily-suite.sh` both use, and `--list` must show the new name.
4. **Nothing else needs editing to make it run daily.**
   Both legs of `tools/daily-suite.sh` run `tests/run-tests.sh` in full.
5. **If it writes to `findings.jsonl` or affects fingerprints**, check it survives the cross-userland comparison: a GNU-only assumption fails on the BSD leg, not locally, and the comparison is byte-for-byte.
6. **If it needs a tool outside scoursh's dependency set**, add a capability probe (`lib/core.sh`'s pattern for `rg`, `openssl`, `aws`, GNU `parallel`) rather than assuming it exists, and add it to `tools/daily-suite/gnu.dockerfile` so the GNU leg has it too - an image missing a tool turns real coverage into a silently skipped check.
7. **Update the [test guide](../agent-docs/testing.md)** so it does not drift from `tests/run-tests.sh --list`.

## What the suite covers

Per `docs/DESIGN.md` §12 and the resolutions in `docs/FOUNDATION.md`.
`tests/run-tests.sh --list` is authoritative for the current set of names; this is what they are for.

**Suites** (`tests/suites/*.sh`), a representative selection rather than the full list:

| Suite | Purpose |
|---|---|
| `records` | The frozen block-record parser: `rules/RULE-FORMAT.md` §3-§10, all ten schemas, the §12 worked and negative examples, the §13 error codes. |
| `core` | `lib/core.sh`: scratch-dir ownership and the `EXIT` trap guard, `msleep`, exit-code validation, `erase_dir`. |
| `config` | `lib/config.sh`: the CLI > env > file > default precedence chain, fail-loud validation at every level. |
| `findings` | `lib/findings.sh`: fingerprint identity, derived/composite findings, the severity rubric, redaction vs. evidence vs. fingerprint. |
| `report` | `lib/report.sh`: hostile-evidence escaping, the no-egress properties of the HTML report, `run.json` content. |
| `http` | `lib/http.sh`: the scope-gate chokepoint end to end - tuple match, normalization, redirect handling, deny-list. |
| `e2e` | Runs `tests/e2e/fixture-scan.sh` for real: valid JSON, a self-contained HTML report, byte-reproducible output. |
| `scan` | `scan.sh`: the CLI grammar, the exit-code precedence contract, "config loads before dispatch." |
| `exit-code-matrix` | Table-driven matrix over `scan.sh`'s six documented exit codes (0-5). |
| `gate-mutation-proof` | Mutation-tests the non-bypassable safety gates by deleting the guarding line in a scratch copy and asserting the outcome actually changes - so a fixture that stopped discriminating pass from fail fails loudly instead of certifying a broken gate green. |
| `daily-suite` | `tools/daily-suite.sh` itself: that the BSD-userland assertion aborts when the system grep is shadowed, and that a missing, stale or unfinished result never reports as a pass. |
| `run-tests-stage` | `tests/run-tests.sh`'s own whole-tree `shellcheck` stage: that it prints a verdict line on every exit path (including a SIGTERM mid-run) and that a file it could not check is reported distinctly from one it checked and found clean. Drives the real stage as a subprocess against a stub `shellcheck` and a two-file fixture list, so it runs in seconds. |

**Linters** (`tests/*.sh`):

| Linter | Purpose |
|---|---|
| `lint-rules` | Record-format linter: whole-repository checks the per-record parser can't do alone - check-id namespace, contributor existence/chaining, correlation-key capability, rubric uniqueness, cross-references. |
| `lint-shell` | Enforces: no bare `grep`/`rg` outside `scan_match`, no `source`/`eval` on config/rules/data, the network chokepoint (`lib/http.sh`, plus `tools/vendor-engines.sh` as the one documented quarantined exception - tension 27), that nothing under `lib/`/`modules/`/`scan.sh` wires `tools/vendor-engines.sh` into a scan, one capability layer. |
| `lint-aws-readonly` | Enforces every AWS call goes through `aws_ro` with an operation on the frozen read-only prefix allowlist. |
| `lint-status` | The generated build-status blocks in `AGENTS.md` and `docs/FOUNDATION.md` equal a fresh `tools/gen-status.sh` run, and a hand-edited block is caught. Fix a failure with `tools/gen-status.sh --write`, never by hand-editing the block. |
| `lint-no-ai` | No AI/LLM provider hostname, SDK name, or API-key environment variable anywhere in the shipped tool. |

**`shellcheck`** runs last, over `lib/`, `tests/`, `tools/`, `modules/`, `aws/`, `scan.sh`, if the binary is present.
It is optional locally (an air-gapped host may not have it) and skipped with a notice if absent - so on a machine without it, the daily run still reports `PASS` while having linted nothing. Install it.
CI always installs it, so it is effectively required in CI even though `tests/run-tests.sh` itself treats it as best-effort.

**CI pins an EXACT shellcheck version on both legs, and the stage prints the version next to its verdict.**
`shellcheck`'s findings are not version-stable, and installing it from `apt` on Linux and `brew` on macOS meant two versions on the two legs and a third on whatever a contributor had.
The first CI run that got far enough to reach a verdict reported **56 findings across 18 files** on `ubuntu-latest` that neither `macos-latest` nor any local run could reproduce over the identical tree.
Measured, not inferred - `shellcheck -x` over 14 of those 18 files:

| version | SC2119 | SC2317 | SC2002 | SC2120 | SC2015 | total |
|---|---|---|---|---|---|---|
| 0.9.0 (Ubuntu apt) | 17 | 14 | 6 | 4 | 2 | **43** |
| 0.11.0 (pinned) | 0 | 0 | 0 | 0 | 0 | **0** |

SC2317 ("command appears unreachable") is the bulk of it, and it is exactly what this codebase provokes by design: traps, and the `SCOURSH_HTTP_TRANSPORT` / `SCOURSH_PARANOID_*` seams, invoke functions indirectly.
The workflow installs the official release tarball rather than a package manager because that is the only source that gives the *same binary* on both runners, prepends it via `GITHUB_PATH` so it beats anything the runner image ships, and asserts `version: 0.11.0` in its own step.
**Before "fixing" a finding that appears only on CI, read the version line the stage prints.**
`-x` (follow `source`) always runs, on every file, on every path below - it is what makes the check thorough, and nothing here narrows or drops it.

In CI (`GITHUB_ACTIONS=true`), the stage runs **one `shellcheck` invocation per file**, `sc_ci_jobs` of them in parallel, protected by the SAME real-resident-memory watchdog the local path uses (`_sc_run_pass`, shared between the two branches) - never a `ulimit` of any kind, and never a cgroup.

**This replaced a fixed 2-way `xargs -P` BATCH, and that batch is what made CI red on both legs.**
The batched shape handed `(files + jobs - 1) / jobs` files - 85 of them at the tree size when this was written - to a *single* `shellcheck -x` process.
`shellcheck` holds every file it is given, plus each one's whole `-x` source closure, in one heap, so that process's peak is the **sum** over its batch rather than the **max** over it.
Measured on the two runners this workflow actually targets, on run `33677872951`:

| leg | outcome |
|---|---|
| `ubuntu-latest` (16GB) | the **job** was killed: exit 143, `The runner has received a shutdown signal`, about 5.5 minutes into the stage (21:11:34 -> 21:17:06), with no stage output at all - not even the `if: always()` log-upload step ran, which is why no `suite.log` artifact exists for that leg |
| `macos-latest` (7GB) | completed, but took **41m45s** (21:24:56 -> 22:06:41) by swapping throughout |

One file per invocation makes the stage's peak the max over the tree rather than the sum over a batch, which is the number `tests/lint-source-graph.sh` actually bounds.

**A follow-up then bound each per-file invocation with `ulimit -v` (RLIMIT_AS), and that was itself a defect, since corrected.**
`ulimit -v` bounds *virtual address space*, and GHC's RTS reserves address space in an amount that scales with how much memory the *host* appears to have, not with the file being checked - so a ceiling low enough to protect a ~15GB runner rejected eight real files outright (`shellcheck` exiting 251, "out of memory") at 10, 12, 14 **and** 16GB, despite none of them needing anywhere near that much *resident* memory. A real per-process memory cgroup (`docker run --memory`, `systemd-run --scope -p MemoryMax=`) was investigated and rejected for the opposite reason: cgroup `memory.max` does not stop GHC from *reserving* however much virtual space it wants (a reservation is not a fault until the pages inside it are dirtied), so nothing gives GHC's heap-growth heuristic any earlier back-pressure - it grows exactly as it would unconstrained, right up to the moment the kernel's cgroup OOM killer SIGKILLs it, with no chance to shrink first. Measured directly: this tree's own heaviest file, run inside a container with a real 10GB memory limit on a host with ~15GB total, was killed (exit 137) after running for **over six minutes** - the same `ulimit -v 10GB` bound left that exact file finishing cleanly, because the virtual ceiling forces smaller allocations to fail fast and GHC's allocator adapts to what it is given, where a real-memory cgroup lets it commit to a doomed trajectory before anything intervenes.

The fix reuses the local path's own external, polling watchdog instead: it never constrains what GHC may *reserve* (so a large, legitimate startup reservation for a heavy `-x` closure is never mistaken for an overrun), and it acts on real, sampled RSS rather than waiting for the kernel's own OOM killer to notice - the same margin that already protects a contributor's own machine, where no `ulimit` or cgroup of any kind is available at all. One property is still deliberately **not** the local path's:

* **No `skipped` outcome.** "This host is too small for this file" is a legitimate answer about a contributor's laptop and is never a legitimate answer on CI, where the runner *is* the target. A file that cannot be checked on CI - whether the watchdog's cause was OVER BUDGET or HOST MEMORY PRESSURE - lands in `sc_unchecked` and **fails** the stage. That is what keeps a green CI run from meaning "every file we felt like checking was clean".

`sc_ci_jobs` is derived from the runner's own available memory (clamped to the core count, and to 4) rather than pinned at 2, because the two runners differ by more than 2x in RAM and one constant cannot be right for both.
The arithmetic mirrors the local model's two-pass, `reserve`/`headroom` shape exactly, because it now **is** the local model's `_sc_run_pass`: pass 1 plans wide against a **typical** footprint (`SCOURSH_SHELLCHECK_CI_WORST_GB`, default 6GB - measured worst real resident size on this tree with no virtual-space cap artificially shrinking it), and a file that exceeds it is *deferred to pass 2*, which retries it alone against the whole of the runner's real headroom rather than refusing it outright. That second tier is what the old `ulimit -v` model never had, and is why raising one fixed ceiling could never have fixed the eight-file regression without also reopening the false-pass risk `ulimit -v` was introduced to close.

| runner | total | avail | reserve | headroom | pass 1 plan | pass 1 typical budget |
|---|---|---|---|---|---|---|
| `ubuntu-latest` | 16GB | ~15GB | 2GB | 13GB | **2** x 1 file | 2 x 6 = 12GB, inside 13GB |
| `macos-latest` | 7GB | ~5GB | 2GB | 3GB | **1** x 1 file | 6GB clamped to the 3GB headroom - one file at a time is as narrow as this can be made without dropping a file, which is not on offer |

A file pass 1 defers on either shape is retried alone in pass 2 at the *whole* of that runner's headroom (13GB and 3GB respectively) before it is ever allowed to fail the stage.
Both rows are asserted, not just documented: section **M** drives the stage over each shape with `SCOURSH_SHELLCHECK_FORCE_{TOTAL,AVAIL}_GB` and checks the plan it prints.
`tests/suites/run-tests-stage.sh` section **M** covers the one-file-per-invocation contract from inside the stub `shellcheck` (via `STUB_ARGC_LOG`), because a batched run and a per-file run print the *same* verdict and nothing in the stage's own output can tell them apart; section **M2** covers the watchdog wiring on the CI path specifically - an OVER BUDGET kill and a HOST MEMORY PRESSURE kill both name their cause and both fail the stage, and neither is ever reported as `SKIPPED`.

**The `macos-latest` row above is now HISTORICAL - it no longer runs at all.**
CI run `35298522350` (`dev` @ `6c15cd7`) measured a real macOS runner at "7GB total, **2GB** available, 2GB reserved -> **1GB** headroom" - worse than the ~5GB available/3GB headroom this section's own table assumes - and every one of the ten `macos-latest` shards failed, killing ORDINARY files (`modules/image/run.sh`, `tests/suites/dast-markup.sh` - neither on `tests/shellcheck-heavy-files.txt`) under a ceiling that cannot fit even one file at the ~6GB `SCOURSH_SHELLCHECK_CI_WORST_GB` plans per file. There is no per-file tuning that fits a ~6GB-per-file plan into 1GB of headroom.
The stage now takes a **declared platform handoff** instead: on a GitHub-Actions runner where `RUNNER_OS == macOS`, `sc_stage` (`tests/run-tests.sh`) skips the arithmetic above entirely, attempts zero files, and prints so unconditionally (`DECLARED PLATFORM HANDOFF`, `0 file(s) checked on this runner`) before returning a pass - the same "declared, never silent" discipline `tests/shellcheck-heavy-files.txt`'s own CI-to-daily-suite handoff already uses. This costs no coverage: `shellcheck` is static analysis, so the identical pinned v0.11.0 binary (`.github/workflows/ci.yml` installs the same build on both legs) reading the same bytes yields the same findings regardless of host userland - unlike the *suites*, which this project genuinely runs on both GNU and BSD to catch runtime behavioural differences (`docs/FOUNDATION.md` tension 24). `ubuntu-latest` still checks the full, unfiltered file set (minus the separately-declared heavy-file handoff to `tools/daily-suite.sh`'s GNU leg), so nothing goes unchecked.
The gate is `RUNNER_OS`, the variable GitHub Actions itself sets, never `uname` - a contributor's own real Mac has real headroom and still gets a real, local `shellcheck` run.
`tests/suites/run-tests-stage.sh` section **O** proves the handoff is a true no-op (zero `shellcheck` invocations, measured via the same `STUB_ARGC_LOG` technique section M uses - never a return value) and that it is declared in the log; the union-completeness case in the `--shard I/N` section extends the same proof over the real, full-tree file list and confirms macOS contributes zero files to it.

Locally, concurrency is sized by **memory, not core count**, and each `shellcheck` invocation checks exactly one file - never a batch - so a kill or a plain finding is always attributable to exactly one file.
This exists because `-x`'s cost is dominated by how deep a file's own `source` graph goes, not by file size: a file that sources nothing can cost under 100MB, while a file that sources several `lib/*.sh` files that source further routinely measures several GB resident, and macOS offers no per-process memory ceiling to fall back on (`ulimit -v`/`-d`/`-m`/`-s` are all rejected, and shellcheck's own GHC runtime ignores `+RTS -M` in the shipped binary).
An earlier version of this stage parallelised purely by core count and kernel-panicked a 64GB/18-core host twice, at which point concurrent `shellcheck -x` processes had reached far more memory in aggregate than any one of them would need alone.

### The memory model

An earlier version of this model could not reach a verdict on **any** host - an 8GB machine, a 27GB machine and a 64GB machine all failed it, which is what showed the arithmetic rather than any host was wrong.
It had one `budget_gb` (default 12) doing two incompatible jobs at once, and it was wrong three independent, compounding ways:

1. It read macOS `Pages free` as "available memory". That is the **free list**, which Darwin holds near a low-water mark and refills lazily by reclaiming inactive pages; it does not grow with the size of the machine. Measured on a 64GB host: **6GB reported where 36GB was available**, pinned near 6GB regardless. Every number downstream inherited that 6x understatement, and the 4GB free floor built on it fired on essentially every poll - killing a healthy **1.09GB** process on a machine with 36GB free.
2. `jobs = (avail / 2) / budget` yields 0 on any host with under 24GB of headroom, clamped up to 1 - so the "memory-derived" job count was the constant 1 everywhere. And when headroom fell *below* the budget it clamped the job count and left the budget alone, promising one process 12GB on a host with 3GB to give.
3. 12GB was **below** the real worst case, so even with (1) and (2) fixed the two heaviest files would still have been killed as false failures.

**A fourth cause was not a memory bug at all, and it is the one that produced "no output whatsoever".**
The watchdog sampled each live process with `rss_kb=$(ps -o rss= -p "$pid" 2>/dev/null)`.
Written as a bare assignment, the exit status of a simple assignment *is* the command substitution's, so when a process exited in the microseconds between the `kill -0` liveness check and the `ps` call, `ps` exited 1, the assignment exited 1, and `set -e` tore the whole stage down - past the watchdog roll-up, past the verdict line, leaving a log that ended at the header.
It is a **race**, which is why no test caught it: two stub files that both sleep never lose it, and 130 real files lose it almost every run.
Measured on this tree before the fix: **9 of 130 files unmeasured, each annotated "see the message below", with no message below** - the stage had already died.
The fix is `|| rss_kb=` on that one line, and it is load-bearing rather than defensive; `tests/suites/run-tests-stage.sh` section K drives it with a stub `ps` that always fails, which is the same status the race produces without needing timing luck.

The same run showed a second, independent way to lose the explanation: those kill messages were printed inline once both passes had finished, so **any** abort before that point discarded the reason for every kill already made.
They are emitted from `_sc_verdict` instead - the one function the `EXIT`/`INT`/`TERM` traps all call - so no exit path can lose them.
Section L pins that.

Peak RSS, measured with `/usr/bin/time -l`, one file per invocation, watchdog out of the way:

**Read the provenance column before quoting a number from this table.** Only two files were cut by the ticket that produced these figures; the rest are measured here so the tree-wide *maximum* is a measured fact rather than an inference, and their earlier figures in this document had already been superseded by earlier tickets. Presenting an untouched file's stale historical figure as a "before" would credit this change with a reduction it did not make.

| file | peak RSS | provenance |
|---|---|---|
| `tests/suites/dast-methods.sh` | **5.75 GB** (hub 17) | **untouched here.** An earlier ticket already cut it and recorded 5.70 GB; this is a re-measurement, not an improvement. The `~22-41 GB` figure that stood in `tests/run-tests.sh` was stale when this ticket started. |
| `tests/suites/dast-cookies.sh` | **5.44 GB** (hub 16) | **untouched here.** Its 12.99 GB figure was likewise already stale. |
| `tests/suites/state-coverage.sh` | **5.34 GB** (hub 12) | **untouched here**; never previously measured. |
| `scan.sh` | **4.41 GB** (hub 12) | **untouched here**; 4.74 GB previously. |
| `tests/suites/dast-hosthdr.sh` | 5.90 GB → **4.07 GB** (hub 13) | **cut here** (2 edges). The 5.90 GB baseline is an earlier ticket's recorded figure, not one re-measured immediately before these cuts. |
| `tests/suites/dast-cors.sh` | **22.86 GB → 2.82 GB** (hub 13) | **cut here** (2 edges). Both ends measured back to back on one host in one session - the only row where the before and after are directly comparable. |
| `modules/sca/run.sh` | 3.46 GB | untouched; earlier ticket's figure. |
| `lib/engines.sh` | 0.11 GB | untouched; earlier ticket's figure. |

**The claim this table supports is tree-wide, not per-file: the worst file in the tree was `dast-cors.sh` at 22.86 GB and is now `dast-methods.sh` at 5.75 GB.**
That maximum is the number the CI stage's plan is sized against, and it is what lets the stage fit a 16GB runner at all.
The other seven cuts (on `dast-banner`, `dast-cmdi`, `dast-graphql`, `dast-pathtraversal`, `dast-ratelimit`, `dast-ssti`, `dast-xxe-ssrf`) were applied and verified the same way but were not separately RSS-measured: none of those files was ever the tree maximum, so the measurement would not have changed any decision.

**"There is no redundant edge left to cut" was wrong, and correcting it is what fixed CI.**
The paragraph this replaces recorded that `dast-cors.sh` and `dast-hosthdr.sh` had been confirmed - twice, by two tickets, reading every `source` line in each by hand - to carry **zero repeated source targets**, and concluded that their cost was the irreducible floor of the shared `lib/` chain.
The measurement was right and the conclusion was not.
The repeated expansions were not *direct* repeats visible in the file's own `source` lines; they were reached **transitively**, which is precisely what a by-hand read of one file cannot see and what `tests/lint-source-graph.sh`'s own walker computes in milliseconds.

`tests/suites/dast-cors.sh` reached `lib/http.sh` **three** times: once directly, once through `modules/dast/passive/cors_engine.sh`, and a third time through `modules/dast/passive/cors.sh` (which sources `cors_engine.sh` again).
Each of those pulled `lib/findings.sh` and `lib/config.sh`, which pulled `lib/records.sh`, which pulled `lib/core.sh` - hub sum 18.
Cutting the two edges whose target the file **already reached another way** took it to hub sum 13 and from **22.86 GB to 2.82 GB**.

Eleven such cuts across nine entry points took the tree's worst file from 22.86 GB to 5.75 GB.
Each one is lossless *by construction* - the target is still inlined once, via the kept edge - and each was **verified individually**: with the tree clean, a lossy cut can only ever ADD findings (it removes definitions, so `SC2154`/`SC2034` appear), so every cut was applied and then `shellcheck -x` was re-run on that entry point and required to still exit 0 with zero bytes of output. Any cut that changed that was reverted; none did.

The lesson worth keeping: **a hub expansion is a property of the transitive graph, not of the file's own source lines.** Use `tests/lint-source-graph.sh`'s walker to find them; do not read one file and conclude there is nothing to cut.

**Peak RSS is not a fixed property of a file, and this was measured rather than assumed.** `shellcheck`'s GHC runtime sizes its heap off *ambient available memory at measurement time*, not off a fixed multiple of what the check actually needs, and there is no way to tell it otherwise: re-confirmed on ShellCheck 0.11.0, `shellcheck +RTS -M2g -RTS` prints `Most RTS options are disabled. Link with -rtsopts to enable them.`, and `GHCRTS=-M2g shellcheck` is **fatal** - the binary refuses to start (exit 1) rather than warning and continuing. So an external limit (a cgroup, a container `--memory`, this stage's own watchdog) is the only ceiling available. The figures below this line are historical, from before the back-edge cuts above. Watched directly on this host (64GB total, ~52GB available, otherwise idle): `dast-cors.sh`'s RSS did not climb monotonically - it oscillated (6.1, 8.7, 6.5, 7.8 GB, ...) for 18 minutes of a mostly-idle host before spiking to its 23.79GB peak in the run's final seconds, and `dast-hosthdr.sh` oscillated between roughly 3GB and >25GB repeatedly over 40+ minutes without ever settling, its RSS visibly jumping upward the moment `dast-cors.sh`'s process exited and freed memory back to the host. This is the same non-reproducibility the sibling ticket reported for `dast-methods.sh` (22-41GB across runs), now independently reproduced rather than only claimed. The practical consequence: a worst-case figure measured on a memory-rich host is not a reliable ceiling for a memory-constrained one, and vice versa - **the `jobs * budget <= headroom` clamp below, not the absolute budget number, is what actually keeps this model safe across host sizes.** Re-measuring and hand-tuning the constant is a stopgap; see "Known follow-up" below for the structural fix.

The model separates two jobs that a single number cannot do at once, and keeps one invariant in every pass - **`jobs * budget <= headroom`** - so the stage can never commit more memory than it has established the host can give:

```
total     physical RAM
avail     obtainable now without swapping
          Linux: MemAvailable;  macOS: free + inactive + purgeable + speculative
reserve   left for the OS and everything else = max(2, total/8)
headroom  = max(avail - reserve, 1)
```

**Pass 1** plans against a *typical* footprint (`SCOURSH_SHELLCHECK_STEP_GB`, default 5GB - above `scan.sh`'s 4.74GB, so the body of the tree clears it) and runs wide.
A file that exceeds it is **not** a failure, it is **deferred**.
**On a host too small for a second pass, the two kill causes must stay apart.**
Pass 2 only exists when it can offer a *bigger* budget than pass 1; when the whole headroom is already committed to one process there is nothing to retry into and the stage short-circuits.
That branch used to file every deferred file under `skipped` - including files killed for HOST PRESSURE, which it had just reported as "its own RSS was within the budget, so this is the host's doing and not this file's", and then contradicted one line later with "needs more than the 1GB this host's headroom can give one process".
Worse, it turned a stage that **failed to measure a file** into a **pass**.
This is not a hypothetical host: `macos-latest` is 7GB total with about 3GB available, so reserve 2 leaves headroom 1 and pass 1's budget is already all of it - `tests/suites/run-tests-stage.sh` section C2 failed there and only there, on a pre-change and a post-change run alike.
The two are now split by cause, the same way they already were after pass 2: **over budget** is a host capability limit (SKIPPED, still a pass), **pressure** is this stage failing to get a result with no retry available (UNCHECKED, and it fails).
Section **N** pins both directions at that exact host shape via `SCOURSH_SHELLCHECK_FORCE_{TOTAL,AVAIL}_GB`: 4 failures against the pre-fix code, 0 after.

**Pass 2** re-runs only the deferred files against the *runaway* trip point (`SCOURSH_SHELLCHECK_MEM_BUDGET_GB`, default **50GB**), necessarily narrow.
That default is left where it was even though the tree's worst file is now 5.75 GB rather than 22.86 GB: it is a runaway trip point rather than a size estimate, peak RSS here is ambient-memory-dependent (above), and it is clamped down to `headroom` on every host anyway - so lowering it would buy nothing and could only turn a legitimate file into a false skip on a large host.
Both budgets are clamped down to `headroom`, which is what makes (2) above (from the earlier, since-fixed model) impossible to reproduce, and which also means raising the default costs nothing on a small host: it is clamped down to whatever that host can actually give, and a file too heavy for the host is **skipped**, not killed.

| host | avail | reserve | headroom | pass 1 | pass 2 | outcome |
|---|---|---|---|---|---|---|
| 8GB | 6 | 2 | 4 | 1 x 4GB | *(no gain, skipped)* | every file above ~4GB is **reported as skipped by name**, `dast-cors.sh`/`dast-hosthdr.sh` included |
| 27GB | 20 | 3 | 17 | 3 x 5GB | 1 x 17GB | every file fits (worst 5.75GB); before the cuts, three files were skipped by name here |
| 64GB | 36 | 8 | 28 | 5 x 5GB | 1 x min(50,28)=28GB | every file fits with a wide margin |

The 27GB and 64GB rows are a deliberate, honest change from the previous version of this table: raising the ceiling constant helps only on hosts with enough real headroom to use it, and on the documented reference hosts above, the two hardest files may still be skipped even now. A host with more available memory than these examples (this ticket was run on a 64GB host with ~52GB available, i.e. ~44GB headroom) comfortably measures all three.

`tests/suites/run-tests-stage.sh` section J drives multiple host shapes from one machine via the `SCOURSH_SHELLCHECK_FORCE_{TOTAL,AVAIL}_GB` test seams and checks the invariant by **parsing the numbers the stage prints**, so it cannot be satisfied by a stage that prints a plausible plan and runs something else.

**Known follow-up, filed separately rather than attempted here:** `lib/http.sh` sources both `lib/config.sh` and `lib/findings.sh`, and both of those independently source `lib/records.sh` (which itself sources `lib/core.sh`) - a real, uncut diamond, confirmed by reading every `source`/`# shellcheck source=` line in `lib/http.sh`, `lib/config.sh`, `lib/findings.sh` and `lib/records.sh` during this ticket. Every one of the ~130+ files that reaches `lib/http.sh` - which is most of `modules/dast/` and its tests - pays for `lib/records.sh` and `lib/core.sh` being inlined twice by `shellcheck -x`. Cutting the second edge (`lib/findings.sh`'s own `source lib/records.sh` line) to `# shellcheck source=/dev/null` is lossless for every consumer that reaches `lib/findings.sh` via `lib/http.sh`, because `lib/config.sh` is sourced first in that file and already inlines `lib/records.sh`. It is **not** obviously lossless for every consumer of `lib/findings.sh` directly (`lib/report.sh` and several `tests/suites/*.sh` files source it without going through `lib/config.sh` first), so verifying the cut is safe everywhere it applies needs its own pass through every consumer chain - real, scoped, structural work, not a documentation change, and is why this ticket raises the budget rather than attempting the cut. This would reduce the actual measured cost (not just move the ceiling to tolerate it), which the ambient-memory finding above argues is the more durable fix.

**A whole class of fan-out was invisible to `tests/lint-source-graph.sh`'s own walker, and it was found by watching `shellcheck -x` follow an edge the walker swore did not exist.** The walker (correctly) mirrors shellcheck's documented directive rule: a `# shellcheck source=<path>` comment applies only to the `source`/`.` line immediately after it, comments aside, and a `source "$VAR/..."` line with no such directive is not a followed edge. What it does not mirror is shellcheck's OWN heuristic: when the sourced path's directory portion is derived from `BASH_SOURCE`/`$0` (the common `ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)` idiom, or an inline `${BASH_SOURCE[0]%/*}/...`), shellcheck resolves it anyway and follows the edge for real - with no directive, no `SC1091`, and no entry in the walker's graph. A `source "$ROOT/modules/dast/run.sh"` line in `tests/suites/dast.sh`, sitting three lines below an *existing* `# shellcheck source=/dev/null` cut for the same content one call up, had exactly this shape: hub sum for the file read **0-2** (only `tests/lib/assert.sh`, since the declared edge was cut), while `shellcheck -x` itself measured **~20-22 GB** on this file and was OOM-killed past **30 GB** in a 16 GB-class Linux container. Diagnosed by bisection (`head -n N file | shellcheck -x -s bash -`, halving `N` until the run stopped taking minutes), not by reading the graph, because the graph had nothing to show. The same shape recurred five more times: a fifth, unguarded `source modules/dast/jwt.sh` call in `tests/suites/dast-jwt.sh` (its four siblings already carried the correct `/dev/null` cut - this one was just missed when it was added); `tests/suites/network-tlsport.sh` and `tests/suites/network-transport.sh`, each sourcing their own module under test once per test case (5-6 times) with zero directives anywhere, **plus** their own top-level direct edges to `lib/http.sh`, `modules/network/reachability_engine.sh`, `lib/nettransport.sh` and `modules/dast/passive/tls_engine.sh` duplicating content the module-under-test's own real edge (once made explicit) already supplies; `tests/suites/image.sh`'s one `modules/image/run.sh` call; and a **placement** bug in production code, `modules/network/transport_engine.sh`, where a real `# shellcheck source=modules/dast/passive/tls_engine.sh` directive sat before an `if [[ ... ]]; then` guard rather than directly above the `source` line one level down - never applied per the walker's own rule, and (being `${BASH_SOURCE[0]%/*}/...`-shaped) followed anyway by shellcheck's heuristic regardless. Every fix follows the existing convention exactly: name the edge with a real directive where it is the first/only occurrence, or where a directive was merely misplaced; cut it to `/dev/null` where the target is already inlined elsewhere in the same file's graph. **The fix makes the cost visible and trackable, not necessarily small.** `tests/suites/network-tlsport.sh` and `network-transport.sh` went from a falsely-clean hub sum of 13 (missing the bug entirely) to a briefly-worse 20/21 (once the real edge was named and its now-duplicate top-level siblings still stood) back down to 13/14 once those siblings were cut to `/dev/null` - the SAME hub sum as before, but now with zero duplicate expansions rather than one uncounted one. That is a genuine, provable improvement in the graph, and it is not the same claim as "now fits a 16 GB runner": a real `shellcheck -x` run on the fixed `network-tlsport.sh` (hub sum 13, no duplicates, unchanged from what this tree has carried since before this fix) was *also* observed OOM-killed at this same container's ~15 GB ceiling. `tests/suites/dast.sh` and `modules/dast/run.sh`'s own graph (hub sum 7, no duplicates once named) hit the identical ceiling. Read that as a second, separate finding rather than a failure of the fix: **shellcheck's own non-determinism (documented above - "peak RSS is not a fixed property of a file") reaches down to hub sums well below the cap**, not only to `dast-methods.sh` at the cap's own edge (whose CI comment records the identical shape - 6.43 GB on one runner, >14 GB and still climbing on a 64 GB host, same commit). A hub sum that undercounts (this bug) is always a defect to fix, and fixing it is what turns an *unbounded* cost into a *bounded, measured* one - the difference between "was OOM-killed past 30 GB" and "was OOM-killed at this container's own ~15 GB ceiling" for `dast.sh` is real and is the entire benefit fan-out reduction can offer here. But a hub sum that is already minimal and still occasionally exceeds a 16 GB-class runner is evidence of shellcheck's own ambient-memory volatility, not a remaining fan-out defect - out of this discipline's remit per its own header ("this cap is what keeps that MAX inside a runner... it adds one back-edge cut on an edge whose target the entry point ALREADY reaches another way"), and a case for the stage's existing SKIP outcome (see "Skipped is a third outcome" below) rather than for a lower cap or a further cut that does not exist.

### The two safety layers, and telling them apart

Both are watched every 0.4s against the currently-running processes:

1. **Per-process budget**: a process exceeding the current pass's budget is killed (`SIGTERM` then `SIGKILL`) and reported as **`OVER BUDGET`**, naming the file, its actual RSS, and stating that host pressure was *not* the cause.
2. **Available-memory floor** (`SCOURSH_SHELLCHECK_FREE_FLOOR_GB`, default: `reserve`): even when every process is within budget, something *else* on the machine can grow after the plan was made. The single largest active process is killed to relieve pressure and reported as **`HOST MEMORY PRESSURE`**, stating that its own RSS was within budget and this is the host's doing, not the file's. It is derived from host size rather than being the absolute 4GB constant it was - 4GB is half of an 8GB machine and 6% of a 64GB one, so as a constant it could only ever be right on one size of host.

**These two must never share a message.** An unattributable kill is the defect, not merely a symptom of it: a reader cannot act on "watchdog killed pid 19523" without knowing whether the file needs more memory than it was given or something unrelated on the machine grew.
Sections C2 and H pin the two arms and each asserts the *other's* wording is absent, so neither can be satisfied by one generic line.

A pressure kill is **not the file's fault, so it is retried** in pass 2 rather than counted against it. That retry is what turns "19 of 128 files went unmeasured" into zero unmeasured files.
A file killed for pressure in *both* passes has had its retry and fails - that is a real failure to measure, not a host size limit.

A failure is always attributable: every kill names the file directly, and a process that dies from **any** signal - including one this script did not send, such as a host-level OOM killer - is still detected (by exit status, not by output parsing) and reported with the file name and the signal number, never as a bare non-zero exit.
The branch on success/failure is on real exit status throughout, not on parsed output, so a failure in any file - the first one launched or the last - still fails the stage.

### Skipped is a third outcome, and it is not a failure

A file that demonstrably needs more memory than this host can give is **skipped**: named, counted, and carried into the run's own last line, which reads `all green (NOT a full pass: the shellcheck stage skipped N file(s) ...)` rather than a bare `all green`.
It does **not** fail the stage, because "this machine is too small for this file" is a fact about the machine - the same class as `shellcheck` not being installed at all - and a stage that can never exit 0 is what made `tests/run-tests.sh` unable to pass for anyone.
Both directions matter and each is the other's bug: report it as a failure and nobody can ever get a green run; report it as nothing and unmeasured files read as clean ones.
It is kept out of the *unmeasured* roll-up, which is for results the stage should have got and did not.

**An unmeasurable file never rounds up to a pass, and is reported separately from a real finding.**
`shellcheck`'s exit 1 is the only status meaning "I checked this file and I have something to say".
Exit 2 is "I could not process this file", 126/127 are "the linter could not be run at all", and 128+n is "died from signal n" (the watchdog, an OOM killer, an operator's `kill`).
The stage keeps those apart, prints them as two separate roll-ups, and fails on either - because "shellcheck said nothing about this file" and "shellcheck found nothing wrong with this file" are different facts and only the second one is evidence.
Collapsing them is the expensive mistake: it sends someone hunting for a defect in a file that was never analysed, or worse, lets an unanalysed file read as clean.

**The verdict line is printed on every exit path, from a trap.**
`--- shellcheck passed` / `--- shellcheck FAILED` used to sit only on the straight-line path, so a `set -E` abort, a `^C`, or a SIGTERM ended the stage after nothing but its `=== linter: shellcheck ===` header - which reads in a log exactly like a stage that ran and was happy.
bash does not run an EXIT trap for an untrapped SIGINT/SIGTERM, so INT and TERM are trapped explicitly rather than left to EXIT.
(One hypothesis about that missing verdict - that `[[ $sc_biggest_pid == "$pid" ]] && sc_biggest_pid=` aborted the script under `set -e` when the test was false - was **measured and refuted**: bash exempts a whole `A && B` list from `set -e` when `A` itself fails, at top level and inside a loop or `if` body alike.)

**The `set -E` arm of that trap is only reachable because of how `sc_stage` is CALLED, and that is the fragile part of this design.**
The stage body was top-level code before it became a function.
bash disables `errexit` for the **entire body** of a function invoked in an `A || B` list, not merely for the call, so `sc_stage || failed+=(shellcheck)` would silently strip that strictness and leave the `EXIT` trap documenting a protection that can never fire.
`sc_stage; sc_rc=$?` is not the alternative either - a function returning non-zero as a plain command *is* an errexit abort, so the runner would die on any run where shellcheck reports anything.
The shipped shape is therefore: **`sc_stage` always returns 0 and reports through the global `SC_STAGE_STATUS`**, and the caller branches on that.
Measured under the `||` spelling with a stub `mktemp` that fails: the stage continued with an empty `$sc_shard_dir`, reported two files as "checked and reported findings" when shellcheck had never run on either, and the runner then printed `all green` and exited **0**.
`tests/suites/run-tests-stage.sh` section F pins this, and goes red under exactly that spelling.

**Running the stage on its own:** `tests/run-tests.sh shellcheck`.
It is a *stage*, not a suite or a linter file - it has no `tests/*.sh` of its own - so it is listed under `stages:` in `--list` and named in `STAGES`, not `SUITES`/`LINTERS`. That named-target invocation is always unsharded and always checks the whole tree.
`SCOURSH_SHELLCHECK_FILE_LIST` overrides the file list, and now has two legitimate callers: `tests/suites/run-tests-stage.sh` (a **test seam**, driving the real stage over a two-file fixture with a stub `shellcheck` so the watchdog and the signal paths are exercised in seconds) and `tests/run-tests.sh --shard I/N` itself (a **real** caller as of the file-list sharding change below - a shard sets it internally to exactly the files it owns before making its one `sc_stage` call). It is still not a way to exclude files from an *unsharded* run: `tests/run-tests.sh` and `tests/run-tests.sh shellcheck` both leave it unset and both still check every `*.sh` in the tree.

**The stage's FILE LIST is sharded across `--shard I/N`, one `file:<relpath>` item per file, rather than the whole stage being pinned to one shard.** CI run 35167252242 (dev, ten shards, both userlands) had zero test failures - 18 of 20 jobs green - and the two shards that drew the (then-monolithic) stage were both cancelled at the 150-minute ceiling mid-way through the stage's own pass 2, while nineteen other jobs sat idle. A file's weight is its `tests/lint-source-graph.sh` hub sum (shared via `tests/lib/hubsum.sh`), cubed - real, self-updating signal rather than a hardcoded list of "today's heavy files" - so the tree's genuinely expensive files spread across shards instead of queueing behind each other on one. See `tests/run-tests.sh`'s own `--shard` header ("The shellcheck STAGE is not one item in that plan - its FILE LIST is") for the full mechanism, and AGENTS.md's `--shard` bullets for the summary.

## GNU/BSD: why the suite runs twice at all

`docs/FOUNDATION.md` tension 24 is the source of this design; the summary an operator needs:

scoursh is a shell tool that must run identically on an air-gapped Linux host (GNU coreutils) and on macOS (BSD userland), and the two disagree on facts the codebase depends on - measured on this codebase, not assumed:

- macOS ships bash 3.2, which has no associative arrays; the tool's frozen minimum is bash 4.2.
- `shred` is GNU-only and absent on macOS; the `EXIT` cleanup trap never calls it directly (that failed loudly at exit 127 on macOS during development), and `erase_dir` treats overwrite-based erasure as best effort instead.
- `sort -V` is GNU-only; the tool avoids needing it at all rather than working around it (tension 25 moves SCA version-range arithmetic off the scanning host entirely).
- `xargs -P` is used without `-r`, which BSD lacks, by checking the unit count before ever invoking `xargs` on a possibly-empty input.
- Bash's `=~` uses the system `regcomp`, which on macOS/BSD supports none of `\b \w \s \d`; `redact()` routes through `grep -E`/`rg` instead of matching in-process, because both support all four on both userlands.

Running the suite on only one of these platforms would let any of the above regress silently.
The failure mode is not "the tool crashes" - it is "the tool produces a different, wrong answer on one platform and nobody notices until an operator hits it in the field."
Running the full suite on both, then diffing byte-for-byte, turns "one capability layer, behaving identically everywhere" from a design intention into a property that is actually checked.
Which is precisely why the userland assertion exists: a BSD leg that silently ran GNU tools would leave that property unchecked *while reporting that it had been checked*.
