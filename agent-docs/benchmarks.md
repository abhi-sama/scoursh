# Benchmark harness

`bench/`, which is not part of the scanner.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## `bench/` is a benchmark harness, NOT part of the scanner

`bench/` measures scoursh's detection against other tools on neutral, pinned,
third-party corpora.  Read `bench/README.md` before changing anything in it;
what belongs here rather than there is the part that binds the rest of the
tree:

- **It is off the scan path in both directions, and that is asserted.**  Nothing
  under `lib/`, `modules/` or `scan.sh` may reference `bench/`, and nothing in
  `bench/` may `source` a scanner library - `tests/suites/bench.sh` section G
  fails on either.  That separation is what lets the harness use the network at
  all: the no-egress rule binds the tool under test, not the test rig, and
  Semgrep/Trivy/Grype cannot work without it.  Only `bench/fetch-corpus.sh` ever
  reaches the network, and it is never called by a measurement run or by the
  suite.
- **No corpus content is committed, and that is a LICENCE constraint before it
  is a size one.**  OWASP Benchmark is GPL-2.0 and this tree is Apache-2.0, so
  even its ground-truth CSV must not be vendored.  `bench/corpora/` is
  gitignored; `bench/corpus.lock` pins each corpus by full 40-hex commit and
  `bench/fetch-corpus.sh` fetches it.
- **A committed result must not embed an operator home directory.**  Every tool
  echoes back the absolute path it was given, so `bench/run-tool.sh
  --portable-paths` rewrites the scan-root prefix to `<SCAN_ROOT>` and the
  `bench/` prefix to `<BENCH>` and records in the MANIFEST that it did.
  `tests/suites/bench.sh` fails on any file under `bench/results/` carrying a
  home-shaped absolute path.
- **`tools/gen-status.sh` attributes a rule pack to the FIRST `tests/**/*.sh`
  suite naming any of its check ids, in `LC_ALL=C` order - so a new suite whose
  name sorts early can silently take over another suite's "exercised by" cell
  in three published status blocks.**  `tests/suites/bench.sh` hit this against
  `tests/suites/report.sh` for `crypto.rules`, by quoting one check id out of a
  committed fixture.  The generator was not wrong by its own stated rule; the
  resulting cell was misleading, since nothing in the benchmark suite exercises
  that pack.  The fix was to stop spelling the id in the suite at all and derive
  it from the fixture with an independent reader, which is also a stronger test.
  Any new early-sorting suite that mentions a real check id has the same
  problem - check `tests/lint-status.sh` before assuming `--write` is the right
  answer.
- **Two scoring decisions are load-bearing and each fails in the direction that
  reads as a result.**  A category a tool does not CLAIM renders as an explicit
  `no coverage` cell and is excluded from its aggregate - never a zero, which
  would accuse it of failing at something it never entered.  And an undefined
  ratio renders `n/a`, never `0.000`: a precision of zero says every finding was
  wrong, while an undefined one says there were none.
- **scoursh reports `loc_path` relative to the GIT TOPLEVEL, so a corpus checked
  out inside any repository comes back with an extra prefix.**  `run.json`'s
  `path_root` is what records it and `bench/tools/scoursh.sh` strips it.  Get
  this wrong and every case mismatches, which renders as "this tool found
  nothing" rather than as an error - the whole class of failure the harness
  exists to catch, occurring inside the harness itself.
- **A second gate configuration for an already-landed tool is a NEW adapter
  FILE with its own tool id, not an env-var flip on the existing one.**
  `bench/tools/semgrep-default.sh` (the B4 SAST leg) is the worked example:
  it sets `BENCH_SEMGREP_CONFIG='p/default'` **before** sourcing
  `bench/tools/semgrep.sh` (whose own default is `${BENCH_SEMGREP_CONFIG:-...}`,
  so a value already present wins), then re-exports the shared `semgrep_*`
  functions under `semgrep-default_*` names.  A hyphen in a tool id is a real,
  legal bash function-name character (`foo-bar() { :; }` works), and this is
  why: `bench/run-tool.sh` keys the results directory, the MANIFEST and the
  scorecard row off `$tool`, so the two gate configurations need distinct
  tool ids to sit side by side in one `results/` directory and score together
  - an env var alone would let a reader wonder which run used which ruleset.
  `_gate_line` in `bench/run-tool.sh` needs a matching case arm (or a shared
  `case A | B)` line) or the new tool's MANIFEST prints "unrecorded".
- **`bench_json_flatten` (`bench/lib/json.sh`) flattens the WHOLE document,
  including fields no normaliser reads, and a real multi-tool run's raw JSON
  is worth timing before assuming a stall means a bug.**  Semgrep's own
  `--json` output over a few thousand findings carries a `paths` array (every
  scanned file) and a per-rule `time` profiling block that can run into the
  hundreds of KB by themselves; flattening a ~3.5 MB real Semgrep document
  this way measured multiple CPU-minutes on one run (worse under contention
  from another concurrent process on the same host).  A `bench/run-tool.sh`
  call that appears to hang for minutes on `_normalise` is very likely still
  working, not stuck - confirm with `ps` for a live `awk`/flattener process
  before concluding otherwise.  This is a real, measured cost of the current
  design, not (yet) something this leg's scope included fixing.
- **A NIST Juliet slice is NOT obtainable with this harness's CURRENT scorer,
  and the reason is structural rather than licence or network.**  Every
  Juliet port checked (including the CC0-1.0 `UnitTestBot/juliet-java-test-suite`
  mirror, confirmed by fetching a real file) bundles a `bad()` method and one
  or more `good()`/`goodB2G()`/`goodG2B()` methods in ONE source file per test
  case - unlike OWASP Benchmark's one-vulnerability-per-file shape that
  `bench/lib/truth.sh` and `bench/lib/score.sh` are built around (`score_category`
  flags a CASE when a tool reports anything in that case's FILE).  Every
  Juliet file would have to carry `real: true` (it genuinely contains a real
  vulnerability), so no file could ever serve as a sanitized-trap negative
  control and Youden J - the harness's whole headline metric - could not be
  computed for it at all.  Scoring it honestly needs function- or
  line-range-level ground truth.  **That scorer-contract change has since
  landed** - `bench/score.sh --match line`, added by the B6 leg - so the
  structural blocker is gone and what remains for Juliet is the labelling
  work itself, which is a leg-sized ticket rather than an impossibility.
- **A corpus that has been FETCHED is arbitrary third-party content sitting
  inside `bench/`, so any tree-walk over `bench/` has to prune it.**
  `bench/corpora/` is gitignored and absent from a fresh checkout, which is
  exactly what makes this bite late: `tests/suites/bench.sh` section G's "only
  `bench/fetch-corpus.sh` reaches the network" check walked `bench/**/*.sh` and
  started failing the moment anyone fetched the B6 secrets corpus, because
  `Plazmaz/leaky-repo` ships a `.leaky-meta/install-test-tools.sh` that curls
  four scanners.  The check was right and its input was wrong - and the
  reported filename is one the reader then cannot find in git, which is the
  direction that wastes the most time.  `bench_scripts` in that suite prunes
  `corpora` and `results`; any new walk needs the same.

### The B6 legs: hand-authored ground truth, and line-range matching

`bench/labels/` holds ground truth **this project wrote**, for the corpora that
ship none of their own.  `bench/README.md` is the authority; four things bind
anything built on it.

- **A `corpus.lock` row reading `ground-truth: labels:<file>` names a file under
  `bench/labels/`, not one inside the corpus** - which is what distinguishes a
  corpus whose labels this project authored from one that ships its own.  Each
  label file states the rules every call was made under and carries a rationale
  beside every single case, because a benchmark whose labels nobody can inspect
  is not a benchmark.  Two rules are non-negotiable and are in each header: no
  tool's output of any kind may be consulted to produce a label (methodology
  rule R2), and a genuinely arguable call is marked BORDERLINE and re-scored
  BOTH WAYS in the leg's README, so a reader who disagrees can see what the
  disagreement is worth.  `tests/suites/bench-b6-labels.sh` enforces the
  structural half - a range on every case, no two ranges overlapping in one
  file, both real and clean cases present, a comment above every record.
- **`--match line` exists because file-granularity matching credits a tool for
  every case in a file the moment it finds any one of them.**  TerraGoat's
  `rds.tf` declares nine separate clusters; under `--match file` one finding
  anywhere in it scores nine true positives.  The granularity is chosen by the
  CALLER and printed in the scorecard, never inferred from whether the truth
  carries ranges - and `--match line` over a truth file with no ranges is exit
  2 rather than a silent demotion to the inflated reading.  `--line-window`
  defaults to **0**: the B6 ranges are real extents rather than anchors, and a
  window large enough to matter merges neighbouring cases.
- **A category whose truth carries no CWE renders strict matching as an explicit
  `no CWE in truth` cell, never as zeros.**  All three B6 label sets are in that
  position deliberately: their unit is the resource or the credential, and the
  four IaC tools share no defect vocabulary, so a rule-id-to-CWE map per tool
  would be an unauditable dial between the corpus and the result.  A row of
  zeros there would read as "every tool missed every case", which is the single
  most misleading thing the scorer could print.
- **Only the all-findings column is published for these legs, and the reason is
  the tools' output rather than a choice.**  Checkov CE, Gitleaks and TruffleHog
  each ship NO severity at all (158 of 158 Checkov failed checks carry
  `"severity": null`), so their adapters map an absent severity to `medium` by
  stated convention and a `--min-severity high` column would report all three at
  zero recall - a fact about their JSON, not their detection.  Rule R5 asks for
  the gate to be declared; declaring why the column is absent is the
  declaration.

### Three third-party-tool behaviours the B6 adapters had to work around, each of which reads as a clean result

Every one of these produced a plausible-looking benchmark number rather than an
error, which is why they are recorded rather than left in the adapters' headers
alone.

- **Checkov's Kubernetes runner discards every file whose path contains a HIDDEN
  (dot-prefixed) directory component**, silently: exit 0, empty stderr, and a
  report with no `kubernetes` block.  Measured on 3.3.10 over one identical
  tree - `/tmp/<no dot>/root` gives 253 failed checks, `/tmp/.hidden/root` gives
  none.  A checkout under a git-worktree pool, a `.cache` or a `.local/share`
  therefore scores Checkov at zero recall on Kubernetes while looking like a
  completed run.  The Terraform runner does not apply the filter.  Separately,
  the two runners DISAGREE about whether `file_path` includes the `-d`
  argument's basename.  `bench/tools/checkov.sh` `cd`s into the scan root and
  passes `.`, which fixes both.
- **KICS reports a path relative to its own working directory, not to the `-p`
  root it was handed - even when `-p` is absolute.**  All 155 findings on
  TerraGoat came back as `bench/corpora/terragoat/...`, which the harness's
  relative-path helper cannot strip, so every case scored 0 TP AND 0 FP and the
  tool read as having found nothing at all.  KICS also needs its query library
  named explicitly: with no `--queries-path` and no `KICS_QUERIES_PATH` it looks
  in `./assets/queries` relative to the cwd, finds nothing, and reports a clean
  scan.
- **`trufflehog filesystem` walks `.git/objects/` and reports every credential
  twice** - once from the working tree and once from the loose object - where
  `gitleaks dir` and scoursh read only the working tree.  Its `--exclude-paths`
  pattern is matched against the full path it walked, so an anchored `^\.git/`
  matches nothing when the scan root is absolute.

**B9 (publication) has landed: the six landed legs above (B4 SAST, B5 SCA, B6
IaC x2 + secrets, B8 honesty/egress) are now published** in
`docs/COMPARISON.md` and `docs/comparison.html`'s "Benchmark status" section,
as a two-table structure -
"where the specialists win, by how much" and "where scoursh wins, by how
much" - built on top of, not replacing, the pre-existing 192-case pilot and
its retract-and-explain narrative for the old fixture-measured numbers.
DAST (B7) was an explicit not-yet-measured row at that point; it has since
landed (`bench/results/b7-dast-juiceshop/`, scoursh vs OWASP ZAP on a local
Juice Shop) and replaced that row with its own table in the same change. Cloud
and network remain stated as out of scope for this benchmark. A future leg (a
wider SCA/secrets corpus, say) updates that published section directly - re-read
`bench/README.md`'s "what must not be published" rules before editing it, the
same four rules this landing was held to.
