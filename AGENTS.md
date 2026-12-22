# Project agent memory

This file is the project's committed home for project-intrinsic agent knowledge: build, test, release, architecture, and sharp-edge notes that should travel with the code.

## What scoursh is

`scoursh` ("scan exhaustively") is a shell-based, egress-restricted security scanner.
One tool audits three surfaces: source code (SAST plus SCA plus IaC), a running endpoint (DAST), and AWS configuration (live read-only plus IaC).

It is **target-agnostic**.
No application, company, product, environment, or endpoint name is ever baked into a script, a rule, or a document.
Every site-specific value comes from the operator's config at runtime.
Rules describe *classes* of issue, never a specific system.
This is `docs/DESIGN.md` §1 and it is a hard rule for every change.

## The no-egress rule, and why it drives everything

`scoursh` is **egress-restricted, enforced by destination** - not air-gapped; see `docs/FOUNDATION.md`
tension 28 and `docs/adr/0001-egress-model-correction.md` for the full correction and why "air-gapped"
overstates the guarantee. Exactly two kinds of outbound traffic are permitted:

1. `curl` to a host the operator authorised in `config/scope.conf`.
2. Read-only AWS API calls to the operator's own account.

Everything else is forbidden: no telemetry, no SaaS backend, no fetching rules or advisories at scan time.
DAST and live cloud scanning need real network access to do their job - the guarantee is not that the
tool never touches a network, but that it never decides on its own who to contact, and refuses anything
outside those two categories at a runtime chokepoint. SAST, SCA, and IaC need no external target at all,
so those three modules alone genuinely make zero network calls and genuinely run unmodified on an
air-gapped host.

This single constraint explains most of the architecture, so do not "improve" a design decision without checking it against this first:

- Rules, payloads, wordlists, and advisory data are **vendored in the repo** and read from disk.
- `tools/vendor-engines.sh` is the only script that touches the internet, is never called during a scan, and is quarantined and documented as such.
- Every network call goes through the single wrapper `lib/http.sh`, which refuses any host absent from the resolved allowlist.
- Every AWS call goes through `lib/awscli.sh`, which refuses any operation that is not read-only (`docs/FOUNDATION.md` tension 23).
- The HTML report is self-contained with no external assets and a strict inline CSP, because a report that fetches a font is egress.
- Version-range arithmetic for SCA is done on the networked box and shipped pre-expanded, so the scanner only does table lookups (`docs/FOUNDATION.md` tension 25).

Two later modules sit under the same rule: declared network listeners (`modules/network`) and local container images (`modules/image`).
Raw connections are allowed only to operator-authorised listeners, and pass the same scope gate in `lib/http.sh` that HTTP does.

## Documents, and which one wins

| Document | Role |
|---|---|
| `docs/DESIGN.md` | The handoff spec. **Preserved verbatim**; its wording is load-bearing. Do not rewrite, re-order, summarise, or "improve" it. |
| `docs/FOUNDATION.md` | The design-tension register. 29 tensions, each with a committed RESOLUTION. **Where it contradicts the letter of `docs/DESIGN.md`, it wins**, and it says so explicitly at each point. |
| `rules/RULE-FORMAT.md` | The **FROZEN** on-disk record format. Normative and self-contained. |

Read all three before changing anything structural.
`docs/FOUNDATION.md` exists so that decisions are not re-litigated; if you disagree with a resolution, change the register deliberately and cost the change, do not quietly diverge in code.

## The frozen record format

`rules/RULE-FORMAT.md` defines blank-line-separated `key: value` block records.
It replaces the pipe-delimited rule format sketched in `docs/DESIGN.md` §6.2, because any regex containing `|` silently corrupts a pipe-delimited field split, and the §6.3 rule catalog is full of such regexes.
The rule **catalog** in §6.3 is unchanged; only the on-disk encoding is.

It is used by **every human-authored file**: all `*.rules` packs, `rules/derived.rules`, `rules/redaction.rules`, `modules/<m>/checks.rules`, and every `config/*.conf` including `config/scope.conf`.
Machine-generated files use JSON or the frozen TSV instead (`findings.jsonl`, `run.json`, `state/*.json`, `config/baseline.json`, `data/advisories.db`).

Key properties, so you do not have to re-read the spec to avoid breaking it:

- Values carry **no escaping at all**; the bytes after the first `": "` to end of line are the value.
- Comments are whole-line only (first byte `#`), so `#` is free inside values.
- A blank line separates records; a whitespace-only line is an **error**, not a separator.
- CRLF and BOM are errors, because a stray `\r` would silently end up inside every regex.
- Prose fields get multiple lines via two-space continuation lines; `pattern` is always single-line.
- Regexes declare a `dialect`, defaulting to a frozen portable ERE subset that behaves identically under `rg` and `grep -E`.

**The format is FROZEN.**
Every later module depends on it, and check ids feed the finding fingerprint, so a change invalidates `state/` and `config/baseline.json` and breaks the "fail only on new findings" CI mode.
The full cost is enumerated in `rules/RULE-FORMAT.md` §14, and a change requires a `format_version` bump and a `state/` migration.

## Guides

Read the matching guide before changing that area.
Each one records defects that already shipped once.

| Before you touch | Read |
|---|---|
| `scan.sh`, `lib/core.sh`, `lib/parallel.sh`, locks, subshells, operator prompts, anything performance-sensitive | [`agent-docs/shell-runtime.md`](agent-docs/shell-runtime.md); for preflight, dispatch or worker shards also [`agent-docs/state-and-reporting.md`](agent-docs/state-and-reporting.md) |
| `modules/sast`, `modules/sca`, `modules/iac`, any `*.rules` pack, secret redaction | [`agent-docs/static-scanning.md`](agent-docs/static-scanning.md) |
| `modules/dast`, `lib/http.sh`, crawling, importers, sessions | [`agent-docs/dast.md`](agent-docs/dast.md); for scope ceilings, session handling or raw transport also the DAST and Step 8 entries in [`agent-docs/build-history.md`](agent-docs/build-history.md) |
| `lib/findings.sh`, `lib/report.sh`, `state/`, fingerprints, coverage, any report format | [`agent-docs/state-and-reporting.md`](agent-docs/state-and-reporting.md) |
| Network checks | [`agent-docs/network.md`](agent-docs/network.md) |
| `lib/awscli.sh` or cloud posture checks | [`agent-docs/aws.md`](agent-docs/aws.md) |
| Container image scanning | [`agent-docs/image.md`](agent-docs/image.md) |
| `tools/build-release.sh` or the installed layout | [`agent-docs/release.md`](agent-docs/release.md) |
| `bench/` | [`agent-docs/benchmarks.md`](agent-docs/benchmarks.md) |
| Tests, lints or the hosted workflow | [`agent-docs/testing.md`](agent-docs/testing.md) |
| Why an earlier step was built the way it was | search [`agent-docs/build-history.md`](agent-docs/build-history.md) |

## Sharp edges that are easy to get wrong

These are resolved decisions, not open questions.
Each has a full entry in `docs/FOUNDATION.md`, and the longer ones are in the guides above.

- **An unauthorised target is refused, never scanned.** Preflight is one accumulating gate that runs before the first dispatch; keep new fatal checks in it.
- **A check counts as run, and a finding as `fixed`, only where it was really evaluated.** Report anything skipped as reduced coverage, never as clean.
- **An unusable diff fails closed.** Missing or incompatible comparison state is never a clean result.
- **Detected secrets are redacted by provenance in `finding_emit`, before anything is written.** Cleartext output needs an explicit operator opt-out.
- **Never put a line number in a fingerprint** (tension 5). It would make every finding `new` after any unrelated edit, destroying the diff, the baseline, and the CI gate. Repeated byte-identical matches in one file are told apart by an `occurrence` ordinal, not a line.
- **`fixed` is inferred only inside a covered (check, scope-cell) pair** (tension 12). Check-id-alone coverage lets a `--regions` or `--target` run report every unvisited region's or target's findings as remediated.
- **Never call `grep` or `rg` bare** (tension 4). `set -Eeuo pipefail` is mandatory and grep exits 1 on no-match, which is the normal case. Use `scan_match`, which distinguishes no-match from engine failure.
- **The scratch dir holds only genuinely transient data** (finding F12): `scan_match` line files, the mutexes, and the rate, budget and breaker state. Finding shards live under `reports/<run>/` unconditionally. The unit-journal/`--resume` and `--keep-shards` portions of tension 17/18 remain resolved design, not shipped CLI behavior: `reports/<run>/units/` is currently empty and no `--keep-shards` flag exists.
- **`msleep` reads a FIFO the process holds open read-write, and is chosen by MEASUREMENT** (tension 24, finding F14). `read -t </dev/null` returns at EOF instantly and does not sleep, and `read` returns non-zero for EOF and timeout alike, so an exit-status probe cannot tell them apart.
- **The mutex reclaim is single-winner and identity-bound** (tension 16, finding F15). A bare `rm -rf` of a stale lock can delete a *live* one and put two processes in the critical section. `lock_is_stale` needs BOTH age and non-liveness; requiring both is what bounds pid reuse.
- **Nothing exits outside 0-5** (tension 14, finding F16). `die` validates its code. `shred` is GNU-only and absent on macOS; it sits behind `erase_dir`, and overwrite-based erasure is best effort - `scratch-dir` on a tmpfs is the real control.
- **Shared state across `xargs -P` workers goes in files under an atomic-`mkdir` mutex** (tension 16). The rate limiter, request budget, circuit breaker, and AWS cache are all per-process otherwise, so `--jobs 8` means 8x the request rate and a breaker that never trips.
- **Workers write to their own shard file, never a shared `findings.jsonl`** (tension 17). Appends above `PIPE_BUF` interleave.
- **Never `source` a config file** (tension 26). It is a code-execution vector that would run before the scope gate is consulted.
- **The scan root is a defined term** (tension 12): the git toplevel of the resolved `--path`, else the resolved `--path`. Every "repository-relative path" means scan-root-relative. scoursh's own install root is a different thing (tension 26).
- **A secret is never a command-line argument and never touches disk raw** (tension 9). `sha256_of` reads stdin only.
- **Evidence is untrusted target output** (tension 10). It goes through `finding_set_evidence` and is escaped per emitter; the HTML report contains no `<script>` at all.
- **`SCOURSH_DAST_ENDPOINTS` is refreshed after crawl inventory is written.** Consumers see the same discovered surface through the export and `reports/<run>/inventory/endpoints.json`; this closed the first-run ordering gap described by the historical landing text.

## Build order and where we are

**`dev` is the integration branch; `main` is the release branch.** Work lands on `dev` first and reaches `main` in batches, so target `dev` and check its remote tip before deciding a dependency has not landed.
Shipping a `docs/DESIGN.md` section 13 step updates [`agent-docs/build-history.md`](agent-docs/build-history.md) and its mirror in `docs/FOUNDATION.md`'s "Where the build currently stands" in the same change.
Never cite a ticket's own landing sha; the squash merge creates it afterwards.
The block below is written by `tools/gen-status.sh`; never edit it by hand.

<!-- BEGIN GENERATED STATUS -->
<!--
  GENERATED by tools/gen-status.sh.  Everything between these two markers is
  machine-written from the repository tree and docs/DESIGN.md's own catalog.

  Do not hand-edit inside the markers: run `tools/gen-status.sh --write`.
  `tests/lint-status.sh` (run by `tests/run-tests.sh`) fails when a committed
  block differs from a fresh generation, so an edit here is a broken build.

  A MERGE CONFLICT INSIDE THIS BLOCK IS NEVER RESOLVED BY HAND.  Take either
  side of the conflict, then re-run `tools/gen-status.sh --write`.
-->

### Module status inventory (generated)

What is PLANNED is parsed from `docs/DESIGN.md`'s own catalog (§6.3 SAST, §6.5
SCA, §6.6 and §8.2 IaC).  What has LANDED is read off the repository tree.  What
REMAINS is the difference, computed rather than typed - which is why no sentence
in here has to be rewritten when a module lands, and why two branches landing
different modules cannot conflict over it.

**Landed** means both halves hold, and both are checked on every run:

1. the artifact exists at its path under `modules/`, and
2. the test tree exercises it - for a rule pack, at least one check id the pack
   itself declares appears in a `tests/**/*.sh` suite; for a script, its
   basename does; for an SCA ecosystem, every manifest `docs/DESIGN.md` §6.5
   names for it is parsed under `modules/sca/` and at least one has a real
   fixture file under `tests/fixtures/`.

A file that is present but that no suite names is **present, untested** - its own
state, never rounded up to landed.  Artifacts are identified by PATH and never by
a commit sha: a ticket cannot know its own landing sha, and invented ones have
shipped here before.

#### SAST - `docs/DESIGN.md` §6.3 catalog -> `modules/sast/`

| Artifact | Status | Checks | Exercised by |
| --- | --- | --- | --- |
| `modules/sast/rules/crypto.rules` | landed | 5 | `tests/suites/report.sh` |
| `modules/sast/rules/go.rules` | landed | 5 | `tests/suites/sast.sh` |
| `modules/sast/rules/injection.rules` | landed | 8 | `tests/suites/sast.sh` |
| `modules/sast/rules/java.rules` | landed | 7 | `tests/suites/sast.sh` |
| `modules/sast/rules/javascript.rules` | landed | 7 | `tests/suites/report.sh` |
| `modules/sast/rules/ldap.rules` | landed | 3 | `tests/suites/sast.sh` |
| `modules/sast/rules/nosql.rules` | landed | 4 | `tests/suites/sast.sh` |
| `modules/sast/rules/python.rules` | landed | 7 | `tests/suites/report.sh` |
| `modules/sast/rules/secrets.rules` | landed | 9 | `tests/suites/agent-format.sh` |
| `modules/sast/history.sh` | landed | - | `tests/suites/sast-history.sh` |

Landed 10 of 10.  Outstanding: none.

#### SCA ecosystems - `docs/DESIGN.md` §6.5 catalog -> `modules/sca/`

| Manifests | Status | Parsers | Exercised by |
| --- | --- | --- | --- |
| `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | landed | 3 of 3 parsed | `tests/fixtures/sca-precision/npm-alias/package-lock.json` |
| `requirements.txt`, `poetry.lock`, `Pipfile.lock` | landed | 3 of 3 parsed | `tests/fixtures/sca-precision/python-false-marker/requirements.txt` |
| `go.mod`, `go.sum` | landed | 2 of 2 parsed | `tests/fixtures/sca-precision/go-positive/go.mod` |
| `pom.xml`, `build.gradle` | landed | 2 of 2 parsed | `tests/fixtures/sca-precision/maven-comment-safe/pom.xml` |
| `Gemfile.lock` | landed | 1 of 1 parsed | `tests/fixtures/sca-precision/ruby-patched-negative/Gemfile.lock` |
| `composer.lock` | landed | 1 of 1 parsed | `tests/fixtures/sca-precision/php-canonical-positive/composer.lock` |

Landed 6 of 6.  Outstanding: none.

#### IaC rule packs - `docs/DESIGN.md` §6.6 and §8.2 -> `modules/iac/`

| Artifact | Status | Checks | Exercised by |
| --- | --- | --- | --- |
| `modules/iac/cloudformation.rules` | landed | 8 | `tests/suites/iac.sh` |
| `modules/iac/docker-compose.rules` | landed | 4 | `tests/suites/iac.sh` |
| `modules/iac/dockerfile.rules` | landed | 6 | `tests/suites/agent-format.sh` |
| `modules/iac/helm.rules` | landed | 3 | `tests/suites/iac.sh` |
| `modules/iac/kubernetes.rules` | landed | 8 | `tests/suites/agent-format.sh` |
| `modules/iac/terraform.rules` | landed | 7 | `tests/suites/agent-format.sh` |

Landed 6 of 6.  Outstanding: none.

#### Totals

- Pattern packs on disk: **15** (`modules/sast/rules/` 9, `modules/iac/` 6).
- Module directories present: `modules/cloud/`, `modules/dast/`, `modules/iac/`, `modules/image/`, `modules/network/`, `modules/sast/`, `modules/sca/`.

<!-- END GENERATED STATUS -->

## Tests

Run the suites locally with `tests/run-tests.sh`, and report what was skipped as well as what passed.
The hosted workflow runs but does not gate merges, so a green tick is not proof that the suite ran.
Details: [`agent-docs/testing.md`](agent-docs/testing.md).

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project, and keep it under 25,000 bytes: Codex stops reading project instructions at a fixed size (32 KiB by default), and every byte is paid for in every session.
Put subsystem detail in the matching guide above and keep only a rule and a link here.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
