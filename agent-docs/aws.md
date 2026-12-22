# AWS module

`lib/awscli.sh` and the live, read-only posture checks.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## AWS module: what exists ahead of step 6, and why

**Historical snapshot, from early in step 2, before `modules/cloud/` or `scan.sh` existed at all.**
Step 6 has since landed in full - see "Step 6 (Cloud) is COMPLETE for the live-checks half" in "Build
order and where we are" above for the current state. This section is kept for the reasoning behind
`lib/awscli.sh`'s chokepoint design, which still applies unchanged.

A credential-less pass (no AWS account was available, and none of §13 step 2's other work was
blocked on it) advanced the part of step 6 that needs no account: the chokepoint, its runtime
guard, and the test infrastructure around both.
**Nothing in `docs/DESIGN.md` §8.1's check catalog was built** - no `modules/cloud/aws/live/*.sh`
script exists, `scan.sh` still does not exist, and this work does not change "current position:
step 2 is next" above.

**What exists now:**

- `lib/awscli.sh` - `aws_ro`, tension 23's chokepoint, exactly as specified: the prefix allowlist
  enforced at runtime (exit 3, not just a lint), `--cli-input-json`/`--cli-input-yaml`/`--output`
  refused outright, and **finding F17 closed**: `AWS_PAGER=''` rather than `--no-cli-pager`, which
  is CLI-v2-only and fails argument parsing on a v1 host before the call is even attempted.
  `tests/suites/awscli.sh` reproduces F17's failure mode against a real AWS CLI v1 install
  (`aws-cli/1.44.x`, measured) in `tests/localstack/run.sh`, not just a stub - the flag really does
  reject at parsing, and `AWS_PAGER` really does not.
- **`aws_ro` now CLASSIFIES its failures, and that is the honesty-critical half of the chokepoint
  rather than a convenience.** It used to exec the CLI and return its status, classifying nothing:
  a read-only role missing one permission produced an `AccessDenied`, the check saw no resources,
  and the run reported CLEAN - the exact shape of the `data/advisories.db` defect this project
  already paid for once, and WORSE here, because a least-privilege role legitimately lacks
  permissions and an opt-in region legitimately refuses, so the misleading run is the ORDINARY one.
  Every call now leaves a frozen outcome in `SCOURSH_AWS_RO_OUTCOME` (`SCOURSH_AWS_RO_OUTCOMES`
  is the whole list), and `aws_ro_outcome_is_coverage_loss` is the ONE predicate that separates
  "we looked" from "we did not" - do not re-derive that judgement at a call site.  Four things
  about it a caller will otherwise get wrong:
  - **`not_found` is an ANSWER, not a coverage loss.** `NoSuchBucketPolicy` means the bucket has no
    policy, which is exactly what was asked; `truncated` IS a loss, because a partial list reported
    as complete is the same lie by a different route.
  - **The AWS error CODE decides, never a substring of the message.** The message quotes back
    caller-supplied resource names, so a substring reader calls a `NoSuchBucket` on a bucket named
    `access-denied-logs` a permission failure, and the mirror image hides a real denial whose
    message happens to contain `NoSuchBucketPolicy`. Both directions are pinned in
    `tests/suites/awscli.sh`, and the naive spelling was measured taking 21 assertions red.
  - **`region_not_enabled` and `endpoint_unreachable` are kept apart deliberately.** A non-enabled
    opt-in region can present as either, and labelling a genuine network failure "region off" is a
    confident wrong answer where an honest "could not reach it" is available.
  - **A failure returns 1, never the CLI's own 252-255**, which are outside tension 14's frozen
    0-5 contract; the raw status is kept in `SCOURSH_AWS_RO_STATUS`.
- **Never write `body=$(aws_ro ...)`.** A command substitution is a subshell, so every outcome
  global is set in a process that then exits and the caller reads the values from before the call -
  which reintroduces the whole gap above through the calling convention alone. Use `aws_ro_into
  FILE ...` or a plain `aws_ro ... >file`. Same subshell hazard `core_capture` documents for `die`.
- **A truncated `list-*` must never read as a complete one.** `--output json` hands back one page
  plus a continuation token for any operation the CLI has no paginator for; `aws_ro` detects that
  and reports `truncated`, and `aws_ro_paged DIR TOKEN_FLAG SERVICE OP ...` walks the pages into
  one file each. Three readings fail in the direction that reads as a pass and are each pinned:
  `"NextToken": null` is the LAST page (AWS emits it there), `"IsTruncated": false` is not
  truncation, and a bare `"NextToken"` string ELEMENT of an array is content - detection is on a
  quoted key FOLLOWED BY A COLON, which is what tells the two apart. `TOKEN_FLAG` is the caller's
  because which flag resumes an operation is a fact about that operation, and nothing here merges
  page JSON, because which key holds the list is another such fact.
- **The response cache is `$SCRATCH/awscache/<sha256(service|region|account|op|args)>.json`**
  (tension 16's fourth piece of state): mktemp-then-`mv` in the same directory, a per-key mutex with
  a RE-CHECK inside it, and **only successful responses are cached** - caching a throttle would
  replay a transient condition as a permanent hole for the rest of the run. `aws_ro_identity_forget`
  drops the cache, and that is required for correctness rather than tidiness: identity resolution is
  the one call whose key cannot carry an account (the account is what it resolves), so after an
  assume-role the new principal's `sts get-caller-identity` hashes identically to the old one's and
  is served straight back. Measured; the `account` key component is belt-and-braces beside it.
- **A fixture-driven check test that varies the response for an IDENTICAL call must reset the
  cache, and `tests/lib/aws-fixtures.sh`'s `aws_fixture_response_set` is where that lives.** The
  stub `aws` deliberately does not inspect service/operation/args - one fixture file is one canned
  response - so the fixture's identity is the `AWS_FIXTURE_RESPONSE` variable, while the cache keys
  on `sha256(service|region|account|op|args)`, which is byte-identical across a known-bad and a
  known-good case calling the same operation. Setting the variable alone serves the second case the
  FIRST case's body, so a known-good fixture is judged against known-bad bytes and the check reports
  a finding its own fixture does not contain - measured, `tests/suites/aws-fixtures.sh`'s known-good
  case went red the moment the cache landed. That is not a cache defect (in a real run two identical
  calls genuinely have one answer, which is what tension 16 is for); it is a property of a harness
  whose response varies under a fixed key, which is why the reset sits in the harness every step-6
  check's own suite copies from rather than in one suite. `SCOURSH_AWS_CACHE=0` disables the cache
  outright, but prefer the setter: a suite that wants to prove the cache itself still can.
- **`--profile` and `--region` are now REACHABLE and still not WIRED.** `aws_ro_use_profile` /
  `aws_ro_use_region` set the ambient values and `aws_ro` applies whichever the caller did not
  supply, never duplicating a flag the caller passed (two `--region`s makes the winner a property of
  the CLI's argument parser). `scan.sh`'s `SCAN_FLAGS[profile]` still has zero readers, so
  `--profile staging` end to end is `modules/cloud/aws/run.sh`'s to close - the defect is narrowed
  to one wiring site, not fixed. (**Closed since:** `modules/cloud/aws/run.sh` now reads
  `SCAN_FLAGS[profile]` and calls `aws_ro_use_profile` before the identity call, and the region pass
  calls `aws_ro_use_region`.)
- **`sts get-caller-identity` needs NO entry in `data/aws-readonly-allow.txt`** - the frozen `get`
  prefix already admits it, and an entry no code needs is what the lint's check 4 exists to reject.
  That file is still deliberately absent and is seeded by the `--assume-role` PR, not before.
- `tests/lint-aws-readonly.sh` gained an optional scan-root and allow-file override (used only by
  its own meta-test) and three real fixes, found while proving it fails on a planted mutating call:
  check 3 used to accept ANY `readonly`-declared variable regardless of what its literals were,
  so `readonly OPS=(list-users delete-user); aws_ro iam "${OPS[1]}"` passed clean; checks 2 and 3's
  allow-file lookup required the operation to be the last byte on the line, so the file's own
  documented style (`service operation # reason`) could never match; check 4's stale-entry
  detector had the same trailing-space-before-comment bug, which silently marked every entry for a
  service "used" the moment any call to that service existed anywhere. All three are fixed with a
  test that fails under the original reading, in `tests/suites/aws-lint.sh`.
- `tests/lib/aws-fixtures.sh` + `tests/fixtures/aws/` - the fixture harness for §8.1: a stub `aws`
  serves a recorded/synthetic JSON response, so a check's own logic can be unit-tested against
  known-good and known-bad inputs offline. Proven against one reference check
  (`tests/suites/aws-fixtures.sh`), explicitly labelled as a template, not a shipped check -
  `tests/fixtures/aws/README.md` says why.
  **The stub now ROUTES on `(service, operation)`**, closing the gap the README used to admit: the
  original single-response mode (`aws_fixture_response_set`, one `AWS_FIXTURE_RESPONSE` file for
  every call) cannot test a check that calls `aws_ro` more than once per run - which is essentially
  every real §8.1 check (s3 alone is `list-buckets` then six more calls per bucket) - because it
  cannot tell one call apart from another. `aws_fixture_route_reset` / `aws_fixture_route_add SVC OP
  PATH` build a table the stub consults on its own `$1 $2`, serving `PATH` for that exact pair and
  refusing LOUDLY (a distinct stub exit code, `SCOURSH_AWS_RO_ERROR` naming the unmatched pair) on
  any call the test did not register - never silently falling back to another row's file, which is
  the property a multi-call check's own test needs most. The two modes clear each other (and the
  `aws_ro` response cache) on entry, so a suite mixing single-response and routed cases across test
  cases never leaks state between them - see `aws_fixture_response_set`'s own header for why clearing
  the cache is required for correctness, not tidiness. `tests/fixtures/aws/<check>/<operation>.json`
  is the routed-mode layout, alongside the existing `<check>/{good,bad}.json` single-call one;
  `tests/fixtures/aws/README.md` documents both and `tests/suites/aws-fixtures.sh`'s "routed mode"
  section is the worked example, unblocking every later cloud-service PR's own multi-call tests.
- `tests/localstack/run.sh` - brings up LocalStack (docker), seeds a bucket via the real `aws` CLI
  directly (creation is mutating, so it deliberately does not go through `aws_ro`), then proves
  `aws_ro` against a real API shape: two read calls return the seeded bucket, and a mutating call
  is refused with exit 3 before it ever reaches the endpoint - verified independently by listing
  buckets again afterward. **Opt-in only**, not part of `tests/run-tests.sh`, requires docker and a
  real `aws` CLI (neither is a scoursh runtime dependency); confirmed by running the full suite
  with `docker` removed from `PATH`.
- `data/aws-readonly-allow.txt` was **deliberately absent at this point** - no code called `sts
  assume-role` yet, and seeding the file then would have tripped the lint's
  own check 4 (confirmed empirically before deciding this). It has since been seeded, by CLOUD-02, with
  exactly one entry (`sts assume-role`) once `modules/cloud/aws/regions.sh`'s `cloud_assume_role`
  landed - see "Step 6 (Cloud/AWS)" above.

**What is NOT proven, and should not be read into any of the above:** none of this has run against
a real AWS account. LocalStack's S3 implementation is close to real but not identical - it does not
reproduce IAM policy evaluation, real service quotas or throttling, cross-account behaviour, or
every service's edge cases, and only S3 was exercised. `aws_ro`'s multi-account `sts assume-role`
path is unused and untested beyond being allow-listable. The read-only guarantee is proven against
a stub and against one emulated service, not against the full breadth of read operations §8.1's
catalog will eventually call. Do not describe any of this as "verified against AWS."

**A naming lesson worth keeping:** for `list-buckets`, `get-bucket-acl`, and the rest of the
low-level S3 API, the AWS CLI service name is `s3api`, not `s3` - `aws s3 <verb>` is a distinct
high-level command set (`ls`, `cp`, `mb`, `sync`, ...) with different verbs entirely. A first draft
of the fixture/stub examples got this wrong; it only surfaced once `tests/localstack/run.sh` ran
against a real CLI, since a stub that ignores the service name never would have caught it.
