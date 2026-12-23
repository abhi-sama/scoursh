# Container image scanning

The IMAGE module.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## Container image scanning (the IMAGE module): what exists so far, and why

A new scanner surface - built container images: offline installed-package enumeration (apk/dpkg/rpm) and
CVE matching against an operator-supplied `docker save` tarball or OCI image layout, reusing
`data/advisories.db`'s schema and `db_lookup_exact` - never a registry pull, and never a new version
comparator borrowed from `modules/sca/semver.sh` (measured that comparator 7/12 wrong,
including a false negative, against real OS package versions - a NEW, differential-tested comparator
is owed per distro). It amends `docs/DESIGN.md` §1's three-surface framing rather than contradicting
any prior decision; §1 never named built images as out of scope, only silent about them. The
staged plan is IMG-01 through IMG-14, staged (not fanned out) for the identical reason the
cloud module's 13-writers-one-file incident (`git show c9f0e80`) argues against a wide parallel launch
into one shared registry file.

**IMG-01 - the module-foundation ticket - has landed.** It is the ONLY shared-file ticket for this
module: it registers `IMAGE` across every frozen table and shared list so IMG-02 onward (offline
acquisition, the apk/dpkg distro enumerators, their comparators) add only their own files, never
touching `scan.sh`/`lib/records.sh`/`lib/report.sh`/`rules/RULE-FORMAT.md` again. `modules/image/run.sh`
is a declared no-op, byte-identical in shape to `modules/network/run.sh` (NET-04): it resolves the
operator-declared `--image` id (`scan.sh image --image <id> [--source <path>]`), writes the `image-id`
coverage cell (rules/RULE-FORMAT.md §9.5.1 - the operator's own STABLE id, deliberately never the
volatile digest or tag, so a rebuild or a retag does not reset coverage), and records
why nothing was examined (`no_distro_enumerator_on_disk_yet`), since no acquisition code, distro
enumerator or comparator exists on disk yet. `--source` is accepted (the docker-save tarball or OCI
layout path) but genuinely unread until IMG-02 teaches this module to open one.

**One necessary addition beyond IMG-01's original file list: `lib/findings.sh` gained an `image`
fingerprint profile** (`_fp_profile_for`/`_fp_components_for`: `image_id ecosystem package
advisory_id`, SCA's three components plus the image id, "Not the version" for the
identical reason SCA's own profile excludes one) and `loc_image_id` joined `_finding_known_field`'s
allowlist. Without this, `finding_fingerprint` dies (`SCOURSH_EXIT_INCOMPLETE`) the instant any
`module: image` finding is ever emitted - `_fp_profile_for` has no fallback, by design, the same way
every other module's profile is looked up. `lib/report.sh` also gained an `image` arm in
`report_locations`/`_sarif_result_location`'s `dast | cloud | posture | derived` case (an IMAGE finding
has no source file, so it needs the same generated-artifact `locations/image.txt` location those four
modules use) and in `_agent_module_of_check` (`IMAGE-*` -> `image`, for `--format agent`'s
`modules_reported`). `tests/suites/image.sh` proves all of this with a synthetic
`IMAGE-PKG-VULNERABLE_OS_PACKAGE-01` finding round-tripping through findings.jsonl/findings.json,
report.md, report.html, report.sarif, report-audit.html and agent-fix.json, plus a control case proving
an unrelated SAST finding still fingerprints unchanged (§14's additive-enum guarantee, verified rather
than assumed).

**Deliberately NOT touched, and why:** `lib/state.sh`'s `_STATE_VALID_SCOPES` (still `path-root target
account-region scope-key`) does not yet list `image-id` - inert until a real check calls
`state_add_covered ... image-id ...`, which cannot happen before IMG-04+ - and `tests/lint-rules.sh`'s
`module_can_supply` (§9.2.2's `correlate-on` capability table) gained no `IMAGE` arm, because
`image-id` is not one of that frozen table's four keys (`target`/`account`/`account-region`/`file`);
correlating `IMAGE-*` with `IAC-DOCKER-*` is its own future ticket, IMG-14, and would
need a register change to that table, not a quiet addition here. `--image`/`--source` are not wired
into `--guided`: `modules/network/run.sh` (the peer this ticket mirrors) never joined the guided-mode
G1 menu either, so this follows the actual precedent rather than the ticket brief's own assumption -
verify against the tree, not against a design doc's prose, whenever the two disagree.

**IMG-02 (`config/images.conf` schema + offline acquisition) has since landed, and this section is
corrected here to say so - it previously listed IMG-02 under "what remains" after it had already
merged, exactly the staleness this file's own process-rule paragraphs elsewhere warn against.**
It ships `modules/image/acquire.sh`: `image_tar_members`/`image_tar_listing_set` (the `scan_match` of
`tar` - `tar`'s own exit-1-means-either-"absent"-or-"corrupt" hazard, resolved by listing
the WHOLE archive once and matching member names in bash, never a bare `tar -xf`), member-name
validation refusing `..`, a leading `/`, and a symlink-escape target BEFORE ever calling `tar`
(defence in depth on top of, never instead of, tar's own containment), `image_open`
(the one door for both offline shapes: a `docker save` tarball and an OCI image layout directory),
layer ordering with OCI whiteouts applied (`.wh.<name>` and `.wh..wh..opq`, later-layer-wins), and
`image_collect_metadata` - the module's one acquisition entry point, extracting ONLY the caller's
named metadata paths rather than ever materialising a rootfs (a deliberate design invariant). A
fifth byte-identical copy of the project's own JSON flattener lives here too
(`image_json_flatten`/`image_json_unescape`/`image_json_leaf`), asserted leaf-for-leaf against
`modules/cloud/aws/engine.sh`'s copy the same way `tests/suites/cloud.sh` already does for that one -
never a fifth, DIFFERENT parser. `config/images.conf` (rules/RULE-FORMAT.md §9.6.8) resolves an
operator-declared id to a `(kind, path, reference)` triple; a `--source` override with no config
record infers the kind from the filesystem (a directory is an OCI layout, a file is a docker-save
tarball) rather than asking the operator to declare what their own file already is. **At landing, none
of this was wired into `modules/image/run.sh` yet, deliberately** - acquire.sh's own header explained
why (wiring it would have meant IMG-02 changing IMG-01's just-landed coverage records for a run that
still enumerates no packages), and named IMG-03 as the first real consumer. `tests/suites/image-acquire.sh`
proves every piece of this directly, including the three classic archive escapes refused in bash with a
canary planted outside the extraction root, and the hostile fixtures are built at test time (never
committed) because a well-behaved `tar -cf` cannot even write the shapes this module has to refuse.

**IMG-03 (advisory ecosystem plumbing) has also landed - the first ticket to actually wire acquire.sh
into `modules/image/run.sh`'s real dispatch, distro-release detection, and the
`data/advisories.db` reuse's exit-4 gate.** Three pieces:

- **`tools/vendor-engines.sh advisories alpine`** - a SEVENTH advisory importer, alongside the six SCA
  ecosystems and `banner`, writing `Alpine:vX.Y` rows to `data/advisories.db` (`banner` writes
  `data/versions.db` only). When this landed the Alpine rows were written to both files under tension
  25's "same shape, same rule"; the 2026-09-21 advisory-data split amendment to that tension moved every
  non-banner namespace to `data/advisories.db` alone, and a refresh now prunes them out of
  `versions.db`. It needed a THIRD
  ecosystem-matching shape in `_veng_advisories_osv_extract_py` (section 3) beyond exact-match and
  `banner`'s bare `*` wildcard: OSV.dev keys Alpine advisories PER RELEASE
  (`Alpine:v3.18`, `Alpine:v3.19`, ...), so the `alpine` sentinel (`Alpine:*`) is a PREFIX match, and -
  uniquely among every namespace this script writes - the row itself carries its own matched ecosystem
  string, because one imported advisory can legitimately name several different Alpine releases at
  once. That in turn needed a sibling writer, `_veng_advisories_write_db_prefix`, since
  `_veng_advisories_write_db`'s own replace-scope is an ecosystem EQUALITY test and Alpine's replace-scope
  has to be the whole `Alpine:` namespace decided once, not one release NEW_ROWS happens to name.
  Like `banner`, `alpine` is reached from its own named command in `veng_advisories_main`
  (`advisories alpine`, `SCOURSH_ADVISORY_ALPINE_IDS`) rather than joining `VENG_ADVISORY_REGISTRY` -
  `advisories bulk` assumes one fixed ecosystem per import and writes with the equality-matched writer,
  neither of which holds for this namespace, so a bulk path for it is a stated future gap rather than a
  reuse of machinery built for a different shape.
- **Distro-release detection** (`modules/image/engine.sh`): `image_os_release_parse` is a bash-only
  `KEY=VALUE` reader for `/etc/os-release` (never `source`d - tension 26's rule applies with equal
  force to attacker-adjacent target content, not only scoursh's own config files), and
  `image_distro_ecosystem_resolve` maps `ID`+`VERSION_ID` to the `Alpine:vX.Y` key - MAJOR.MINOR only,
  the patch component dropped, matching OSV.dev's own per-release granularity. v1 is Alpine-only (D2),
  so a recognised-but-unsupported `ID` (`distro_not_yet_supported`) is a DIFFERENT, more specific
  reason than a genuinely missing os-release (`no_os_release`) or an unparseable `VERSION_ID`
  (`os_release_version_unparseable`) - all three still land on the ONE `distro_release_unknown`
  `coverage_reduction` reason the ticket brief names, since from an operator's
  chair the three answer "was an ecosystem found" identically, but the sub-reason stays in the
  human-readable detail text. Never a guess: guessing "latest"
  produces a false NEGATIVE on an older image, the direction that reads as a pass.
- **`IMAGE-COV-NO_ADVISORY_DB-01` + the exit-4 gate** (`modules/image/engine.sh`'s
  `image_ecosystem_known`/`image_report_no_advisory_db`, called from `modules/image/run.sh`), mirroring
  `modules/sca/run.sh`'s own no-advisory-db gate almost verbatim but PER ECOSYSTEM rather than
  per-database: the gate asks whether `data/advisories.db` has any row for THIS image's own resolved
  release (`Alpine:v3.18`), never "does a database exist at all" - a db that covers `Alpine:v3.19` says
  nothing about an `Alpine:v3.18` image. `IMAGE-COV-NO_ADVISORY_DB-01` is registered in the module's
  OWN `modules/image/checks-advisories.rules` (this module's own binding per-ticket-own-file rule, the
  fix for the cloud-wave incident `c9f0e80` cites) - a genuine departure from `modules/sca/`'s own
  `SCA-COV-NO_ADVISORY_DB-01`, which is never registered anywhere, because unlike SCA the image module
  already has a real, wired check-registry gate (`_scan_apply_profile_filter image`) for it to belong
  to. Landing this registry file is also what makes `_scan_apply_profile_filter image`'s own
  `no_check_registry_on_disk_yet` reduction stop firing for the first time since IMG-01 - a real,
  intentional behaviour change `tests/suites/image.sh`'s own `run-ok` case had to be updated for in the
  same change, since that case's `--source /tmp/myapp.tar` now resolves and fails at
  `image_open` (a real, now-reachable acquisition failure) rather than stopping at "no acquisition code
  exists yet".

`modules/image/run.sh` calls, in order: `image_source_resolve` (declared `image_source_unresolved` gap
on a miss - no config/images.conf record and no `--source`), `image_open` (declared
`image_source_unreadable` gap on a miss, carrying tar's own refusal reason), `image_collect_metadata`
for ONLY `etc/os-release`/`usr/lib/os-release` (never the full default path set - apk/dpkg enumeration
is still IMG-04/IMG-07's scope, and extracting those paths now would claim a coverage this module does
not have), `image_distro_ecosystem_resolve`, then the advisory-db gate. Every branch that stops short
records its own `coverage_reduction` and `coverage_gap`, ending with the docs/DESIGN.md §15
"absence of a test, not the absence of a problem" sentence every other honestly-declared no-op in this
module already carries; a run that resolves an ecosystem the database DOES cover still ends in the
original `no_distro_enumerator_on_disk_yet` reduction, since IMG-04/IMG-05 do not exist yet.
`tests/suites/image-advisories.sh` proves distro-release parsing unit-level, both directions of the
exit-4 gate unit-level against a hand-built scratch `data/advisories.db`, and both directions again
end-to-end through a real `scan.sh image` subprocess against synthetic docker-archive fixtures built
at test time (one alpine-shaped, one carrying no os-release at all) - never this repository's own
(absent) `data/advisories.db`. `tests/suites/vendor-engines-advisories.sh` gained its own section D3
for the alpine importer, proving one advisory spanning two Alpine releases writes two rows, a
same-package entry under a different ecosystem is excluded, and a re-run replaces the WHOLE `Alpine:`
namespace (every release) while leaving an unrelated SCA ecosystem's rows untouched.

**IMG-04 (apk enumeration) has also landed - the first tier-1 (Stage 1) ticket, and the first ticket
to ship anything under `modules/image/distro/`.** It ships `modules/image/distro/apk.sh`
(`apk_installed_enumerate FILE`, a pure reader with no `finding_emit`/`run_record` calls of its own -
recording is left to whichever caller has the run context, the identical
`image_os_release_parse`/`image_tar_members` precedent) and its own
`modules/image/checks-apk.rules` (this module's per-ticket-own-file rule, never an append to
`checks-advisories.rules`). Five things about it are worth carrying here:

- **The apk `installed` DB's blank-line-separated `K:value` blocks are read with a bash `case`
  matching only `P:*`/`V:*`**; every other real, legal key (checksum, arch, size, description, url,
  license, origin, maintainer, build time, commit, depends, provides, ...) falls through to a no-op
  rather than a diagnostic, which is what "handle a malformed/partial block sanely" turns out to mean
  in practice - there is no such thing as a corrupt LINE here, only an unrecognised one.
- **A block with no `P:` at all is dropped; a block with `P:` but no `V:` is still enumerated, with an
  empty version string.** There is no such thing as a nameless installed package, but "no version on
  record" is a real fact worth handing to a future comparator rather than a parse failure to hide.
- **`[[ ! -f $file || ! -r $file ]]`, never `-r` alone.** A directory commonly reports `-r` true too
  (the execute/search bit tracks with the read bit on most setups), so `-r`-only refusal lets a
  directory path fall through into `<"$file"` and fail INSIDE the read loop with bash's own "Is a
  directory" read error instead of this function's clean, declared refusal - measured by this
  ticket's own suite (`tests/suites/image-apk.sh` section C), which is what caught it.
- **Two parallel arrays (`APK_INSTALLED_NAMES`/`APK_INSTALLED_VERSIONS`), never one associative array
  keyed by name** - an associative array would silently keep only the LAST of two same-named `P:`
  blocks, which apk's own tooling would never produce but a hand-edited or corrupt database might, and
  parallel arrays preserve both for a caller to notice rather than collapsing them before anyone looks.
  A SETTER, never a `$(f)` printer, for the same reason `image_tar_listing_set`'s own header gives.
- **`IMAGE-PKG-VULNERABLE_OS_PACKAGE-01` IS APK-SPECIFIC despite its generic-sounding name** -
  its own title names it exactly this way ("apk package ... Alpine release"), and a check id names
  one owning file under §9.1.1's uniqueness rule (E019), so IMG-07's dpkg ticket adds its OWN id in its
  own `checks-dpkg.rules` rather than reusing this one. The record is registered and UNREACHABLE today
  - `distro/apk.sh` ships an enumerator and no comparator, and nothing in `modules/image/run.sh` calls
  it yet - the identical "registered, not yet wired" shape `checks-advisories.rules` was in before
  IMG-03 wired its own emitter; `checks_registry_load` globs every `*.rules` file with no reachability
  requirement, so this costs nothing today and is already correct the day IMG-05/IMG-06 land.

`tests/suites/image-apk.sh` is the proof (unit-level only, no acquisition, no `scan.sh image`
subprocess): a real-shaped multi-package fixture, the malformed/partial-block fixture above, a missing
DB, a directory in place of a file, a DB with no trailing blank line, an empty-but-present DB, and
`checks-apk.rules` parsing clean and appearing alongside `checks-advisories.rules` under the same glob.

**IMG-05 (the apk version comparator) has also landed**, as `modules/image/distro/apk_version.sh`
plus its committed differential corpus `tests/fixtures/image/apk-version-corpus.tsv` and
`tests/suites/image-apk-version.sh`.  Read that file's own header before changing anything in it - it
is written to be the authority - but four things bind callers and future distro comparators and so
belong here:

- **An apk version is NOT a semver, and the two comparators must never be merged.**  Measurement
  found `modules/sca/semver.sh` at 5 correct / 7 wrong on OS versions, `1.2.3-r4` vs `1.2.3-r10`
  among them, in the FALSE-NEGATIVE direction the project's frozen tension-25 standard already rules
  disqualifying (`_sv_split` splits on the first `-`, so it compares the pkgrels `"r4" > "r10"`
  lexically and reports an actually-vulnerable package SAFE).  The inverse temptation is equally
  wrong: the two genuinely disagree on cases both consider ordinary - `1.0` vs `1.0.0` is EQUAL under
  SemVer and LESS under apk - so a merged `version_cmp` is necessarily wrong for one of its callers.
  `tests/suites/image-apk-version.sh` section B asserts the DISAGREEMENT itself, not only the correct
  answer, so a later "simplification" into a semver wrapper goes red rather than passing every case
  semver happens to get right.
- **The comparator's ONE deliberate divergence from apk-tools is its structural tie-break, and it is
  divergent in the only safe direction.**  When two versions diverge into different FIELDS of the
  grammar (`1.0-r5` against `1.0.1-r0`; `1.0_git-r0` against `1.0_git1-r0`) apk-tools' own comparison
  falls through to EQUAL - its ordering is a preorder, not an order.  EQUAL means "not below" means
  "reported safe", the disqualifying direction again, so this file applies a field-order rule instead
  (the side that advanced FURTHER through the grammar passed the earlier field with no content, and an
  absent field sorts low).  Every pair it decides is a pair apk called EQUAL, so the divergence can
  only ever turn a silent SAFE into a reported finding - a false positive at worst.  A live
  `apk version -t` differential WILL flag these; that is expected and is not a defect to "fix".
- **The offline-corpus limit is real and is named rather than papered over.**  scoursh is
  egress-restricted and no development host here has apk-tools, so `apk version -t` could not be run
  and NO row of the corpus was harvested from the tool - both references (the committed corpus and the
  suite's independent Python reference) are spec-derived.  The corpus's `<`/`=`/`>` column is
  deliberately `apk version -t`'s own output vocabulary so the deferred live differential is a direct
  column diff, in the same shape as the GNU-tar cross-check `tools/daily-suite.sh` already defers.
  The fractional-component rule (`1.01 < 1.1`) and `1.0 < 1.0-r0` are the two rows to scrutinise first.
- **No arithmetic on an untrusted digit run, anywhere.**  A version string comes out of a scanned
  image's package database.  `$(( 10#$run ))` silently wraps at 64 bits, so two runs differing by
  exactly 2^64 evaluate EQUAL and a wrapped run can invert an ordering outright - measured, and pinned
  in section C.  Digit runs are compared by stripped LENGTH first and bytes second, which is exact at
  any width and forks nothing.  IMG-08's dpkg comparator and IMG-12's rpm one want the same rule.

**IMG-06 has landed - the end-to-end Alpine slice, and it COMPLETES v1.** It wires IMG-04's enumerator
and IMG-05's comparator into `modules/image/run.sh`'s real dispatch, replacing the
`no_distro_enumerator_on_disk_yet` placeholder with real matching, and ships the two remaining v1
coverage checks plus the one distro-agnostic config check this module names
(`IMAGE-COV-UNKNOWN_DISTRO-01`, `IMAGE-COV-LAYER_UNREADABLE-01`, `IMAGE-CFG-RUNS_AS_ROOT-01`). `scan.sh
image` now actually reports vulnerable apk packages - the whole point of the module.

- **`lib/state.sh`'s `_STATE_VALID_SCOPES` needed `image-id` added, and finding this was not
  optional.** IMG-01's own paragraph above already named the gap ("inert until a real check calls
  `state_add_covered ... image-id ...`, which cannot happen before IMG-04+") but the value itself was
  never patched - `modules/image/run.sh`'s `_image_record_coverage` has called `state_add_covered`
  with scope `image-id` since IMG-01/IMG-03, just never for a check that actually appeared in
  `checks_run`, so the call was live code with a value it could never actually reach. The moment
  IMG-06 puts `IMAGE-PKG-VULNERABLE_OS_PACKAGE-01` into `checks_run` for real, `state_write` persists a
  `covered_checks` entry whose scope is `image-id`, and `_state_validate` REJECTS THE WHOLE STATE
  FILE on the very next load (`_state_valid_scope` had no such value) - not only image's own coverage,
  every module's. That is exactly STATE-01's own acceptance criterion working as designed (a malformed
  file is rejected wholesale, never half-loaded), applied to a file this codebase itself was about to
  make malformed. Caught by a real two-scan differential (`state/latest.json` genuinely held run 1's
  data; run 2 still reported "This is the first recorded run"), not by inspection - a
  `_STATE_VALID_SCOPES` unit assertion would have to know to test the exact scope this ticket newly
  exercises to catch it, and none did until now.
- **The matching rule is a DELIBERATE, documented departure from tension 25's exact-match resolution,
  not an oversight.** Tension 25 freezes `data/advisories.db` matching as an exact
  `(ecosystem, package, version)` lookup for pypi/maven/Go/RubyGems/composer, with `fixed_versions`
  "carried as opaque display text and never compared" - correct there because the database is
  pre-expanded to name every affected version explicitly. Alpine cannot use that shape: an OSV Alpine
  advisory names ONE recorded affected version per release branch, while a real image carries an
  arbitrary REBUILD of that branch (`-r4` vs `-r10`), and only a real ordering comparison can tell
  whether a given rebuild has reached the fix - the whole measured argument for building
  IMG-05 at all, and `apk_version.sh`'s own header states outright that an exact-match reading of this
  schema would make that ticket dead code. So `modules/image/distro/apk.sh`'s new
  `apk_scan_installed`/`_apk_row_still_vulnerable` look up EVERY row sharing `(ecosystem, package)` via
  `db_lookup_prefix` (never an exact three-field prefix, which would silently miss every rebuild OSV
  did not happen to record) and compare the installed version against the LARGEST `fixed_versions`
  token that parses, conservative on purpose (a false positive is "noisy, survivable"; a false negative
  is the disqualifying direction tension 25 already names). An empty or all-unparseable
  `fixed_versions` is treated as still-vulnerable, mirroring `modules/sca/engine.sh`'s own
  `accept_risk` convention for an unfixed advisory. One finding per `(package, advisory_id)`, deduped
  within one package's own matching loop.
- **This was tension 4's trap, THIRD instance, and it is now FIXED - do not reintroduce it or read the
  paragraph this replaces as still accurate.** An earlier ticket here measured `db_lookup_prefix`
  logging a spurious `command failed (status 1) ... LC_ALL=C look`/`grep` line on the ordinary "this
  package has no advisories" case and, at the time, shipped it anyway as "harmless, pre-existing,
  consistent with established precedent." An operator later reported exactly this from a real scan (~20
  consecutive lines on a clean dependency set), which is what "harmless" actually costs: scoursh's whole
  pitch is reporting honestly what it did and did not check, and a scan flooding its own stderr with
  `error` lines it cannot tell apart from a real failure defeats that. The fix has TWO parts and both are
  required - fixing only one reintroduces either this bug or its mirror-image (a swallowed real failure):
  `db_lookup_exact`/`db_lookup_prefix` (`lib/core.sh`) now route the `look`/`grep -F` call through a
  shared `_db_lookup_exec` that captures `rc` the way `scan_match` already does for the pattern engine,
  and `die`s (`SCOURSH_EXIT_INCOMPLETE`) on `rc > 1` - a real engine/file failure stays loud. That alone
  is NOT sufficient: bash trips `errexit`/the ERR trap on ANY untested command whose exit status is
  nonzero, including a plain `return N` (N != 0) propagating up through nested, otherwise-untested
  function calls - measured directly (`if myfn; then` fully suppresses it for the whole nested call
  tree; a bare/`$(...)`-command-substitution use of a function returning 1 does NOT, even though `$(...)`
  itself does not inherit `errexit` by default) - so the ordinary "no match" return (1) STILL trips the
  trap from inside a process substitution's own subshell unless the CALL SITE tests it too.
  `modules/sca/engine.sh`'s `sca_lookup_range` therefore also changed its `done < <(db_lookup_prefix
  "$prefix" "$db")` to `... || true` - safe now specifically BECAUSE a genuine failure already `die`s
  (`exit`, not `return`) before that `|| true` ever gets a chance to see it. **Still open, out of that
  fix's stated scope**: `modules/image/distro/{apk,rpm,dpkg}.sh` each read `db_lookup_prefix` through
  the identical untested `done < <(...)` shape for OS-package matching and were not touched - same
  hazard, unfixed there. Also still open, unrelated: two PRE-EXISTING instances of the *same* trap class
  in test-only code, `tests/suites/sca.sh`'s bare `$(cat FILE 2>/dev/null)` used directly as an
  `assert_eq` argument (no `|| true`) - cosmetic stderr noise in a suite that still exits 0.
- **`IMAGE-COV-UNKNOWN_DISTRO-01`'s name is about the PACKAGE DATABASE, not the distro release**,
  despite reading that way: it fires when the ecosystem WAS resolved (a real, covered `Alpine:vX.Y`)
  but no `lib/apk/db/installed` member exists in ANY layer - a scratch or distroless final stage - which
  is the `no_package_db_found` row given a real check id. It is registered in its OWN
  `modules/image/checks-coverage.rules`, a semantic split from `checks-advisories.rules` (which stays
  scoped to the advisory-DB-ecosystem gate) rather than one file per literal ticket - the
  binding rule is about avoiding an add/add conflict class, not literally one file per PR.
- **`IMAGE-CFG-RUNS_AS_ROOT-01` (`modules/image/config.sh`, its own `checks-config.rules`) is
  distro-agnostic and runs UNCONDITIONALLY once `image_open` succeeds**, independent of whether an
  ecosystem or apk database is ever resolved - it reads the EFFECTIVE
  runtime user across every merged base layer from the image's CONFIG blob, which
  `IAC-DOCKER-ROOT_USER-01` (one Dockerfile's own `USER` instruction) structurally cannot see. Absence
  of a `User` key is treated as root, matching `IAC-DOCKER-ROOT_USER-01`'s own trigger (the common
  case, not only an explicit `USER root`). `modules/image/acquire.sh` gained
  `image_config_blob_read` for this - the config is a member of the OUTER tar for a docker-archive
  (never a layer) and already a real blob on disk for an oci-layout - going through the same
  `image_extract_member` security gate every other extraction in that file does, since a config blob is
  exactly as attacker-controlled as a layer.
- **A test-suite trap, worth remembering for any future suite mixing `run_init` with real `scan.sh`
  subprocesses in one process:** `run_init` (`lib/core.sh`) does `: "${SCOURSH_RUN_ID:=...}"` and
  EXPORTS it, so a raw unit-level `run_init "$D"` call earlier in a suite leaks its own run id into
  every `scan.sh` subprocess launched later in that SAME process - `scan.sh`'s own `run_init` call then
  finds `SCOURSH_RUN_ID` already set and never derives a fresh one from `--out`'s basename, so two
  real scans meant to be run-id-distinct (a "does this diff read the patched CVE as fixed" test) both
  write and read `state/<the-leaked-id>.json` and appear to diff against the WRONG prior run (or, if the
  leaked id came from a run with no coverage of its own, against nothing at all - the first-run report
  text on what should be a second scan). `tests/suites/image.sh` avoids this by ordering its real
  subprocess calls before its own raw `run_init` section; `tests/suites/image-e2e.sh` resets
  `SCOURSH_RUN_DIR=''`/`SCOURSH_RUN_ID=''` (empty, not `unset` - `:=` treats empty the same as unset)
  immediately after its own unit-level section finishes, before section C's two real scans.

`tests/suites/image-e2e.sh` is the proof: unit-level `apk_scan_installed`/`_apk_row_still_vulnerable`
(the numeric-not-lexical pkgrel comparison, quiet at/above the fixed version, an unparseable version
counted rather than dropped) and `image_config_user_get`/`_image_user_is_root` (absent/root/non-root,
both archive shapes), then two real `scan.sh image` subprocesses against the SAME `--image` id built
from `tests/fixtures/image/mkustar.sh` (the first with `openssl@3.1.4-r1` and no config `User` -
vulnerable and root; the second with `openssl@3.1.4-r2` and `User: appuser` - both checks quiet) proving
the finding's location carries `image_id`/`ecosystem`/`package`/`advisory_id` and NOT the version, that
it round-trips through findings.jsonl/json, report.md/html, SARIF (including the generated
`locations/image.txt` artifact `report_locations` writes for this module) and `agent-fix.json`, and
that the second run's report.md renders the first run's now-fixed finding under "Fixed since last
scan" - the whole point of choosing the operator-declared image id as the coverage cell
rather than the volatile digest or tag. `tests/suites/image-advisories.sh`'s own section C was updated
in the same change: its "gate does NOT fire" fixture image carries no apk database at all, so it now
exercises `IMAGE-COV-UNKNOWN_DISTRO-01`'s real path instead of the retired placeholder reduction, and
both of its fixture images now also produce a real `IMAGE-CFG-RUNS_AS_ROOT-01` finding (neither
fixture's config blob declares a `User`), asserted explicitly rather than left to collide silently with
the older assertions.

**IMG-07 (dpkg enumeration) has landed - the first Stage 2 ticket, and the first ticket to ship
anything under `modules/image/distro/` for a manager other than apk.** It ships
`modules/image/distro/dpkg.sh` (`dpkg_installed_enumerate`, reading the blank-line-separated
`Key: value` blocks of an already-extracted `var/lib/dpkg/status` file into three parallel arrays -
name, version, and RESOLVED source name) and `modules/image/checks-dpkg.rules` (its own per-owner
registry file, per this module's binding rule and `checks-apk.rules`' own precedent, registering
`IMAGE-PKG-VULNERABLE_OS_PACKAGE-02` - apk's own `-01` id stays in `checks-apk.rules` untouched, the
identical "one owning file per check id" reasoning `checks-apk.rules`' header already gave for why a
future dpkg ticket would need its own id rather than reusing apk's).
`var/lib/dpkg/status` has been in `IMAGE_METADATA_PATHS` (`modules/image/acquire.sh`) since IMG-02,
named for this ticket explicitly, so no acquisition change was needed; `modules/image/run.sh` still
does not call this enumerator and does not list `var/lib/dpkg/status` in its own explicit wanted-path
set - the identical "registered, not yet reachable" shape `checks-apk.rules` itself was in from IMG-04
through IMG-05 - since a future dpkg version comparator (IMG-08, epoch + tilde, differential-tested at
`semver.sh`'s own standard) and the Debian/Ubuntu advisory-ecosystem ticket (IMG-09) are what wire
matching and finding emission, mirroring how `distro/apk.sh` shipped a pure enumerator at IMG-04 with
matching landing only at IMG-06 once IMG-05's comparator existed.

Two BINDING correctness traps this module's design names, both enforced INSIDE the enumerator rather than
left to a caller:

- **The Status gate.** Only a package whose `Status:` is EXACTLY `install ok installed` is enumerated.
  `Status: deinstall ok config-files` means the package has been removed and only its conffiles remain
  - reporting it is a false positive on nearly every Debian/Ubuntu image - and the match is exact, not
  a substring test: `Status: install reinst-required installed` also contains the word "installed" (as
  its third token) and must be excluded too, which is why `tests/fixtures/image/dpkg/status` plants
  both shapes (`perl-base` and `half-broken-pkg`) rather than only the first.
- **`Source:` vs `Package:`.** Distro advisories are published against the SOURCE package (binary
  `libssl3` comes from source `openssl`), so `DPKG_INSTALLED_SOURCES` always carries the RESOLVED name:
  `Source:` when present - with any parenthesised version override (`Source: glibc (2.31-13)`) stripped
  down to the bare name - else an EXPLICIT fallback to `Package:` itself (the common case: most Debian
  source packages build exactly one same-named binary, so `Source:` is simply absent from the block).
  The fallback is applied inside `_dpkg_flush_block`, never deferred to a caller that would otherwise
  have to re-derive "absent means equal to Package" itself.

`tests/suites/image-dpkg.sh` (43 assertions) is the proof: the real-shaped multi-package fixture
(including a multi-line `Description` with a period-only continuation line, and a `Conffiles:` stanza,
both correctly ignored rather than mistaken for a new block), the malformed/partial-block fixture (no
`Package:` at all - dropped; `Package:` with no `Status:` - dropped by the same gate; `Package:` and a
passing `Status:` but no `Version:` - kept, with an empty version, mirroring `apk_installed_enumerate`'s
identical recovery for a `P:`-only block), a missing/directory database, no trailing blank line at EOF,
and the new registry file parsing clean alongside the module's other four per-owner registries.
`tests/suites/image-apk.sh`'s own section E was updated in the same change: its "every per-owner image
registry is discoverable" assertion now names five files, not four.

**IMG-08 (the dpkg version comparator) has also landed - `modules/image/distro/dpkg_version.sh` -
though it landed without this section (or its own "AGENTS.md not updated" note) being added at the
time, the same process-note gap this file's own "Build order" section names for `history.sh`; it is
corrected here in the same change that lands IMG-09, which is what actually consumes it.** It is
`deb-version(7)`'s own `verrevcmp` transcribed into pure bash - epoch first (numeric, width-exact, no
`$(( ))` on an untrusted digit run), then the upstream part, then the revision, each via the identical
modified-ASCII-order table (`~` sorts BELOW the end of a string; letters sort before every other
non-alphanumeric) - and it is the piece that makes `1.0~beta < 1.0` (a pre-release ranks below the
release it precedes) and `5:1.0-1 > 10.0-1` (an epoch beats any upstream comparison) order correctly,
both of which `modules/sca/semver.sh` gets backwards (measured 5-correct/7-wrong
result). Malformed input is UNORDERABLE, never silently "equal" or "less" - `dpkg_version_cmp_v` returns
rc 1 with `_DPKGV_REASON` set rather than inventing an ordering, the identical discipline
`apk_version.sh` (IMG-05) already established. It is a LEAF (sources nothing, adds no
`shellcheck -x` source-graph edge) and is differential-tested against a committed corpus
(`tests/fixtures/image/dpkg-version-corpus.tsv`) plus an independent Python sweep - both derived from
`deb-version(7)`'s documented algorithm rather than a real `dpkg` binary, since none exists on this
egress-restricted development host; replaying the corpus through a real `dpkg --compare-versions` on a
networked box is the stated follow-up hardening, the identical shape the GNU-tar cross-check in this
file's own "Sharp edges" section already defers.

**IMG-09 completes the dpkg (Debian/Ubuntu) slice end to end - the second distro after Alpine (IMG-06)
to reach a real, reportable finding - by adding the Debian/Ubuntu advisory ecosystems and wiring
IMG-07's enumerator plus IMG-08's comparator into the vulnerable-package finding path.** Three things
change, mirroring IMG-06's own shape for apk exactly:

- **`tools/vendor-engines.sh` gains `advisories debian`/`advisories ubuntu`**, the eighth and ninth
  advisory importers, siblings to `advisories alpine` (IMG-03) in every respect but the sentinel string:
  `Debian:*`/`Ubuntu:*` instead of `Alpine:*`. The one shared mechanism generalised rather than
  triplicated: the Python OSV extractor's `eco == "Alpine:*"` branch became `eco.endswith(":*")`, so all
  three per-release-distro sentinels walk one code path. Debian's own OSV.dev namespace is the bare
  MAJOR version (`Debian:11`, `Debian:12` - never a point release); Ubuntu's is major.minor
  (`Ubuntu:20.04`, `Ubuntu:22.04`), identically shaped to Alpine's own key. Neither is one of
  `VENG_ADVISORY_REGISTRY`'s six entries, for the identical reason `alpine` is not (no bulk path, and a
  single import can span several releases at once).
- **`modules/image/engine.sh`'s `image_distro_ecosystem_resolve` widens from Alpine-only to also resolve
  `ID=debian`/`ID=ubuntu`** to their own ecosystem keys, and `image_report_unknown_distro` gains an
  explicit `MANAGER` argument (`apk` or `dpkg`) so the two package managers share one emitter with
  manager-specific wording rather than the apk-only prose it used to carry unconditionally.
- **`modules/image/run.sh` widens the metadata wanted-set to also request `var/lib/dpkg/status`, and its
  ecosystem-match branch now dispatches on the resolved `_IMAGE_OS_RELEASE_ID` (`alpine` vs
  `debian`/`ubuntu`)** to `apk_scan_installed` or the new `dpkg_scan_installed`
  (`modules/image/distro/dpkg.sh` section 2, IMG-09's own addition on top of IMG-07's enumerator) -
  mirroring `apk_scan_installed`'s exact matching/emission shape (`db_lookup_prefix` on
  (ecosystem, package), `fixed_versions` compared via the version comparator rather than treated as
  opaque text, one finding per (package, advisory)), with one deliberate difference: **the lookup key,
  and the emitted `loc_package`, is the RESOLVED SOURCE package name
  (`DPKG_INSTALLED_SOURCES[i]`, IMG-07's own Source:-vs-Package: fallback), never the binary package
  name** - distro advisories are published against source packages (a known trap: binary
  `libssl3` comes from source `openssl`), so a matcher keyed on the binary name would miss most
  advisories. The binary package name is still recorded, in the finding's evidence only, for
  traceability without corrupting the fingerprint identity `loc_package` feeds.
`IMAGE-PKG-VULNERABLE_OS_PACKAGE-02` (registered by `checks-dpkg.rules` at IMG-07, unreachable until
now) is the check id this wiring makes real; `tests/suites/image-debian.sh` (new) is the end-to-end
proof, deliberately exercising a binary-name-!=-source-name package (`libssl3`/`Source: openssl`) so the
Source: fallback is a real test rather than an accident of a same-named package, and
`tests/suites/vendor-engines-advisories.sh` sections D4/D5 are the importer-side proof, mirroring
section D3's own alpine coverage. rpm remains the only distro left, and - unlike apk and dpkg, which
each landed as a two-ticket enum-then-matching pair - it is split into its own enum -> comparator ->
advisories+e2e sub-chain, mirroring dpkg's IMG-07/08/09 split one ticket further, matching the
"apk ≪ dpkg < rpm" difficulty ranking.

**IMG-12 (rpm enumeration) has landed - the first ticket of that sub-chain, and Stage 2's second
distro after dpkg.** `modules/image/distro/rpm.sh` (`rpm_installed_enumerate`) and
`modules/image/checks-rpm.rules` (`IMAGE-PKG-VULNERABLE_OS_PACKAGE-03`, `requires-cmd: sqlite3`,
registered and unreachable, the identical "correct the day it becomes reachable" shape
`checks-dpkg.rules` was in from IMG-07 through IMG-08/09) ship enumeration only - no comparator, no
advisories, no finding, exactly as this module's design scopes it. `modules/image/acquire.sh`'s
`IMAGE_METADATA_PATHS` gains all three of the rpm database's on-disk shapes
(`var/lib/rpm/rpmdb.sqlite`, `var/lib/rpm/Packages`, `var/lib/rpm/Packages.db`), deliberately absent
from that list since IMG-02 pending exactly this ticket.

**An earlier measurement read "sqlite3 present" as "the modern rpm backend is thereby
text-readable"; RE-MEASURED while landing this ticket, it is not, and the correction matters for every
future rpm ticket in this sub-chain.** `rpmdb.sqlite`'s own native `Packages` table is
`(hnum INTEGER PRIMARY KEY, blob BLOB)` - two columns, full stop, confirmed against rpm.org's own
db_recovery.html and the Fedora "Sqlite Rpmdb" change proposal. `blob` is the SAME serialized RPM
header structure (a binary tag/type/offset/count index over a second binary data segment) the
Berkeley-DB and ndb backends store under the identical key; the per-tag index tables sqlite also ships
(`Name`, `Providename`, `Requirename`, ...) map an indexed string to the `hnum`(s) that carry it - real
plain text, but names/capabilities only, never a package's own version/release/epoch/arch, which live
solely inside the opaque per-row `blob`. Confirmed against how the two scanners that already solved
this actually read it: anchore/syft's `rpm/sqlite` package and quay/claircore's own equivalent both
query `Packages` for `(hnum, blob)` and then run a real RPM HEADER DECODER over `blob` - the exact same
decoder they run against a Berkeley-DB or ndb row. Nobody gets NEVRA out of this format with a bare
`SELECT`, and writing a general RPM-header decoder in pure bash is exactly the "unverifiable blob"
tension 25 already rejects for OS version algebras.

**So this ticket does not attempt one, and the consequence is that all three of rpm's on-disk shapes
map to the SAME declared `rpm_db_binary_format` reduction against a real image, not only the two
already-known-binary ones.** `rpm_installed_enumerate` still queries `Packages` for a plain
`(name, epoch, version, release, arch)` projection - the shape `requires-cmd: sqlite3` was written for,
and real, exercised, working code (`tests/suites/image-rpm.sh` section A) rather than a stub - but run
against an unmodified native-schema database that query fails (`no such column: name`) and this file
maps that failure to `rpm_db_binary_format` exactly like the Berkeley-DB and ndb branches
(`tests/suites/image-rpm.sh` section F proves this empirically, against a fixture built with the real
two-column schema, sqlite3 genuinely present and genuinely able to open the file - it is the SQL query
against the file's real shape that fails, not the tool). The result: every real rpm-based image gets
ONE honest, consistent answer today regardless of which of the three shapes it carries, never a silent
zero-package "clean" scan. A future ticket that lands a real header decoder most plausibly does it as a
vendored engine adapter (docs/ADAPTERS.md, mirroring how the `gitleaks`/`trivy` adapters already wrap a
real binary rather than a bash reimplementation of one) and writes rows into a real sqlite database
this same query already reads correctly, rather than reshaping this file's contract.

**IMG-10 adds the two remaining `IMAGE-CFG-*` config-blob checks this module's design names for it -
`IMAGE-CFG-EXPOSED_PORTS-01` (informational) and `IMAGE-CFG-MUTABLE_BASE_REF-01` - both in
`modules/image/config.sh` alongside IMG-06's `IMAGE-CFG-RUNS_AS_ROOT-01`, and both distro-agnostic and
run unconditionally from `modules/image/run.sh` the moment `image_open` succeeds, exactly like
RUNS_AS_ROOT.** Two things worth knowing before touching either:

- **`config.sh` gained a SECOND, DISTINCT JSON reader, `image_json_object_keys`, and it is not a sixth
  copy of the byte-identical `image_json_flatten` this tension already governs (acquire.sh's own
  header).** `image_json_flatten` reports one line per SCALAR leaf, so a docker/OCI config's
  `map[string]struct{}` fields (`config.ExposedPorts` - port numbers live entirely in the KEYS, every
  value is a structurally EMPTY object) emit NOTHING under it, whether the image declares zero ports or
  five: there is no scalar to report either way. Enumerating an object's own keys regardless of what
  each key's value is is a genuinely different task from leaf extraction (not a divergent copy of the
  same one), so it lives as its own small, `fail()`-guarded recursive-descent walker next to its one
  caller in `config.sh`, not as a `lib/`-hub edge for a need nothing else in the tree has yet. See that
  file's own section-2 header for the full reasoning and `tests/suites/image-config.sh` section A for
  the proof, including that a same-named key at the WRONG structural depth must not bleed into the
  wanted path, and that malformed JSON must fail (rc=1) rather than hang - the config blob is
  attacker-controlled content exactly like a layer is.
- **`IMAGE-CFG-MUTABLE_BASE_REF-01` only ever fires when the image's own config carries the OCI
  image-spec 1.1 `org.opencontainers.image.base.name` label under `config.Labels` (buildkit's own
  opt-in provenance annotation) - which most built images do NOT carry, since it is optional and
  buildkit-specific, and classic (non-buildkit) `docker build` leaves no trace of the base image at
  all.** When the label is absent (or holds buildkit's own `unknown` placeholder, written for a
  multi-stage build referencing an earlier stage rather than a real registry image), this is a
  DECLARED `reason=base_reference_not_recorded` coverage_reduction, never a guess rendered as a clean
  pass and never a fabricated finding - the brief's own words for this ticket. Do not widen this to
  infer a base reference from `History[].created_by` text or any other heuristic: classic `docker
  build` history carries no reliable marker for which entry was the `FROM` line at all (the base
  image's own history is simply concatenated in), so a heuristic there produces exactly the overstated
  coverage `docs/DESIGN.md` §15 forbids.

**The rpm VERSION COMPARATOR has now landed too - `modules/image/distro/rpm_version.sh` - the second
ticket of the rpm sub-chain IMG-12's enumerator opened, and the last of the three OS comparators.**
It carries no IMG number of its own: IMG-13 and IMG-14 are the docs and
`rules/derived.rules` correlation tickets, and the difficulty ranking is "apk << dpkg < rpm".
It is `rpmvercmp` transcribed into pure bash - epoch first (numeric, width-exact, no `$(( ))` on an
untrusted digit run), then the version, then the release, each by rpm's segmentation rule (maximal
runs of digits vs ASCII letters; a digit run beats a letter run whenever the two ALIGN; every other
byte except `~` and `^` is a weightless separator, which is why `2_0 == 2.0` and `+ == _`).  It is
the piece that makes `1.0~rc1 < 1.0` (the tilde rule: below everything, INCLUDING the end of the
string) and `1.0^20230101 > 1.0` (the caret rule: above the version it follows, below the next real
segment) order correctly, plus `2:1.0-1 > 3.0-1`, all three of which `modules/sca/semver.sh` gets
wrong - and two of those three it answers `0`, EQUAL, which a caller asking "is the installed version
below the fixed-in version" reads as "not vulnerable" with no diagnostic at all.  Malformed input is
UNORDERABLE, never silently "equal" or "less" - `rpm_version_cmp_v` returns rc 1 with `_RPMV_REASON`
set - the identical discipline `apk_version.sh` and `dpkg_version.sh` already established, and it is
a LEAF (sources nothing, adds no `shellcheck -x` source-graph edge).  Five things about it are worth
knowing before changing it.

- **The caret's FOUR tests are ORDERED, and swapping the first two inverts a real
  case.** The ENDED side must be tested BEFORE the non-caret side: `if one ended -> A loses`, `if two
  ended -> A wins`, only then `if A is not at ^ -> A wins`, `if B is not at ^ -> A loses`.  Test the
  non-caret pair first and `1.0` vs `1.0^20230101` returns -1 for the wrong reason and `1.0^git1` vs
  `1.0.1` inverts.  Measured: that single reordering takes `tests/suites/image-rpm-version.sh` from
  202 passed to 7 failed.  It is also the one asymmetrically-written step in the algorithm, which is
  why that suite's antisymmetry case says so by name.
- **A segment comparison is by CODE POINT, never `[[ $a < $b ]]`, and the alphabet gate spells its
  set out character by character rather than as `[0-9a-zA-Z]`.** rpm's own comparison is `strcmp`,
  where every uppercase letter is below every lowercase one; bash's `<` uses LC_COLLATE, which under
  a UTF-8 locale interleaves the cases and inverts `1.0A < 1.0a`.  A bracket RANGE has the same
  problem one level down - its membership is collation-defined.  Both are invisible on this macOS
  host, whose collation is already byte-ordered: the collation mutation's only failures are the
  suite's own two forced-locale assertions, which exist because otherwise only the GNU leg of
  `tools/daily-suite.sh` would ever see the bug.
- **Three DELIBERATE STRICTNESSES, all refusals where rpm answers, and none the other way round.**
  rpm's `rpmvercmp` never fails - it orders any byte string - so every divergence here turns an
  answer into a `coverage_reduction`, never a finding into silence.  A NON-ASCII byte is refused
  where rpm skips it as a separator and so calls `1.1.<alpha>` EQUAL to `1.1.<beta>` (rpm's own
  vector file carries those rows under a comment calling them "arguably buggy behaviors"); an
  out-of-alphabet ASCII byte is refused; and a colon that is not a well-formed epoch separator is
  refused, where rpm's `parseEVR` silently folds it into the version and reads `a:1.0` as a version
  containing a colon.  The one place this file is LOOSER is a huge epoch, which rpm cannot store
  above UINT32_MAX and this file orders width-exactly - also the safe direction.
- **There are TWO public comparison entry points and they differ in exactly one place, on purpose.**
  `rpm_version_cmp_v A B` takes the `[epoch:]version[-release]` STRING; `rpm_evr_cmp_v EA VA RA EB VB
  RB` takes the three columns `modules/image/distro/rpm.sh` actually returns (five parallel arrays,
  one of which is "commonly the empty string" because most rpm packages carry no epoch).  An EMPTY
  epoch or release FIELD is an ABSENT field and is accepted; the STRINGS that would encode them,
  `:1.0` and `1.0-`, are dangling separators and are refused.  A NULL database column and a malformed
  version string are different facts, and collapsing them in either direction loses one.  The suite
  asserts the two forms agree on every committed corpus row, because a later ticket will reach for
  whichever is closer to hand.
- **The corpus is offline and says so.** `tests/fixtures/image/rpm-version-corpus.tsv` is 133 rows,
  61 of them transcribed from librpm's own `rpmvercmp.at`, and the suite adds an independent
  key-based Python reference over 75,855 generated pairs - both spec-derived, since this
  egress-restricted host has neither `rpm` nor `rpmdev-vercmp`.  The `<`/`=`/`>` column maps
  one-for-one onto `rpmdev-vercmp`'s exit codes (0/11/12), so replaying it on a networked box is a
  column diff rather than a translation; that replay is the stated follow-up hardening, the same
  shape as the deferred `dpkg --compare-versions` and GNU-tar cross-checks.

**What this ticket deliberately did not build**, so the boundary is not rediscovered: any advisory
lookup, any `IMAGE-PKG-VULNERABLE_OS_PACKAGE-03` finding, any `data/advisories.db` read, and any
`modules/image/run.sh` wiring.  `checks-rpm.rules` stayed registered and unreachable, exactly as
`checks-dpkg.rules` did between IMG-07 and IMG-09; the rpm equivalent of IMG-09 has since landed - see
below - and closes that gap.

**IMG-11 has landed - language dependencies (npm/RubyGems/Composer/PyPI/Maven/Go) shipped inside the
image rootfs, found by reusing the existing `modules/sca/` tree-walkers against a bounded, declared
extraction rather than a new parser.** It ships `modules/image/langdeps.sh` (`image_langdeps_scan`,
called from `modules/image/run.sh` unconditionally once `image_open` succeeds, alongside and
independent of the three `IMAGE-CFG-*` checks and the os-release/ecosystem/apk-or-dpkg branch - the
identical "distro-agnostic, runs regardless" reasoning IMG-06's/IMG-10's own config-blob checks already
give, and the more important case here: a distroless final stage with no package database at all is
exactly where a copied-in `requirements.txt` is this module's only hope of seeing anything) and
`modules/image/checks-langdeps.rules` (two ids: `IMAGE-LANGDEP-VULNERABLE_DEP-01`, the finding, and
`IMAGE-COV-LANGDEPS_NOT_SCANNED-01`, the honesty check). `tests/suites/image-langdeps.sh` (48
assertions) is the proof, including a real `scan.sh image` subprocess round-trip through every report
format.

The report's own §2.2 names two binding caveats, and this ticket's whole design is answering both:

- **Caveat 1 - a bounded, DECLARED extraction, never a rootfs dump.** `IMAGE_LANGDEPS_DIRS` (six
  conventional WORKDIR locations: image root, `app`, `usr/src/app`, `srv`, `opt/app`, `home/app`) times
  `IMAGE_LANGDEPS_FILENAMES` (the twelve manifest names the four SCA walkers already glob for) is a
  fixed 72-path cross product, extracted through the SAME `image_collect_metadata` acquire.sh already
  uses for `etc/os-release`/`lib/apk/db/installed`/`var/lib/dpkg/status` - never a directory LISTING of
  an unbounded layer. A manifest outside this declared set is genuinely invisible, and that is a stated
  limitation rather than a bug: when literally nothing in the cross product exists in the image, this is
  a declared `IMAGE-COV-LANGDEPS_NOT_SCANNED-01`/`detail=no_manifests_found` reduction, never a silent
  clean scan - the brief's own words. A missing/unreadable `data/advisories.db` gets the same check id
  under `detail=no_advisories_db`, mirroring `image_report_no_advisory_db`'s identical reasoning one
  check id over (deliberately its OWN id and OWN file rather than reusing
  `IMAGE-COV-NO_ADVISORY_DB-01`, which the "one registry per owner" rule reserves for the
  DISTRO-ecosystem family in `checks-advisories.rules`, even though both ultimately read the same
  physical file).
- **Caveat 2 - re-emission under `IMAGE-LANGDEP-VULNERABLE_DEP-01`, never a raw `module=sca` finding
  with a host path-root cell.** The four SCA walkers (`sca_scan_tree`, `sca_scan_python_tree`,
  `sca_scan_java_tree`, `sca_go_scan_tree`) are called UNMODIFIED against the bounded destroot, but with
  `SCOURSH_RUN_DIR` pointed at a private, meta-less SHADOW run directory - `run_record` (lib/core.sh)
  requires a real `meta/` directory to exist and silently no-ops without one, so every `run_record` call
  inside the reused walkers becomes a harmless no-op, and every `finding_emit` call lands only in the
  shadow's own shard files. `_image_langdeps_transform_shard` is the ONLY path a shadow-run finding ever
  reaches this run's REAL output through: it decodes each one via `lib/findings.sh`'s public
  `finding_decode`/`finding_adopt_decoded` reader (never a hand-rolled parse of that format, the
  identical discipline the gitleaks adapter's own dedup pass already uses against ITS run's shard), and
  only a `SCA-{NPM,PY,JAVA,RUBY,PHP,GO}-VULNERABLE_DEP-01` finding is re-minted - under
  `check_id=IMAGE-LANGDEP-VULNERABLE_DEP-01`, `module=image`, `cell=$image_id`,
  `loc_image_id=$image_id` - with every `loc_ecosystem`/`loc_package`/`loc_version`/`loc_advisory_id`/
  `path` field kept VERBATIM from the original: `path` in particular is already destroot-relative, which
  for a destroot rooted at this image's own bounded extraction IS the correct in-image relative path
  (`app/requirements.txt`, never the host scratch directory's own absolute path). The `image`
  fingerprint profile (`image_id ecosystem package advisory_id`, tension 5's frozen table) is reused
  UNCHANGED rather than needing its own - it was already general enough, `loc_ecosystem` differing
  between a distro release string (`Alpine:v3.18`) and a language ecosystem (`pypi`) is exactly what the
  component already discriminates on. `sca_rollup_begin`/`sca_rollup_flush` bracket all four walker
  calls (mirroring `modules/sca/run.sh`'s own `_sca_run_module`), so the one possible
  `SCA-COV-UNKNOWN_VERSION-01` roll-up the shadow run might emit is folded into a single, plain
  `coverage_reduction reason=langdeps_unknown_version` line rather than re-minted as its own finding -
  giving it a dedicated check id here would need its own fingerprint-safe location profile for a record
  that, by construction, names no specific dependency, which is precisely the `SCA-COV-*` collision
  AGENTS.md documents at length (every instance would hash identically and `findings_merge` would keep
  only one), one check id over.

Three sharp edges this ticket hit, each worth knowing before touching the file again:

- **`SCOURSH_PATH_ROOT` is genuinely UNBOUND, not merely empty, on an `image` run - the `image` command
  never sets it at all (it scans an `--image`, not a `--path`).** The reused SCA walkers' own
  `finding_set cell "$SCOURSH_PATH_ROOT"` calls therefore `die` under `set -u` unless
  `image_langdeps_scan` saves/defaults it (via `${SCOURSH_PATH_ROOT+x}` to detect "was it set at all",
  since the shape has to restore true UNSET-ness afterward, not merely restore an empty string) around
  the walker calls - its actual value is irrelevant either way, since the shadow-run redirection
  discards every finding that reads it.
- **`modules/sca/engine.sh` is sourced via `modules/sca/go_engine.sh` under a deliberate `# shellcheck
  source=/dev/null` cut, not a real edge.** `modules/image/engine.sh` already reaches the
  `lib/report.sh`/`lib/config.sh` subtree through `modules/sast/engine.sh` (sourced there for
  `sast_evaluate_gate`), so a second, real edge into the same subtree via `modules/sca/engine.sh` is
  exactly the diamond `tests/lint-source-graph.sh` (cap 17, snug against the tree's own current worst)
  exists to catch - and did, before the cut was added. The cut is lossless: `modules/sca/run.sh` remains
  a real, unguarded entry point of its own, so the subtree is still checked in full at least once.
- **Every array expansion, even one provably non-empty by construction (a fixed six-element literal
  directory list) or already guarded by a preceding length check three lines above it, still needs the
  `"${arr[@]+"${arr[@]}"}"` idiom.** `tests/lint-shell.sh`'s tension-24 check is purely textual - it has
  no control-flow awareness at all - so a bare `"${arr[@]}"` anywhere in an engine file fails the lint
  regardless of whether the surrounding code makes emptiness impossible.

**The rpm slice is now COMPLETE end to end - the last rpm ticket adds the Red Hat advisory ecosystem
and wires `rpm.sh`'s enumerator plus `rpm_version.sh`'s comparator into the real vulnerable-package
finding path, mirroring IMG-09's identical completion of the dpkg (Debian/Ubuntu) slice.** ("Complete" means the matching and emission path is wired and tested; because no real rpm database
is readable as text - see IMG-12 above - a real rpm image still reports `IMAGE-COV-UNKNOWN_DISTRO-01`
(`rpm_db_binary_format`) rather than package matches. Decoding binary RPM headers is open work, listed
in `ROADMAP.md`.) It ships
`modules/image/distro/rpm.sh`'s own section 2 (matching + `_rpm_emit_vulnerable_package`, emitting
`IMAGE-PKG-VULNERABLE_OS_PACKAGE-03` - registered by `checks-rpm.rules` at IMG-12 but unreachable until
now) and a new `tools/vendor-engines.sh advisories redhat` importer. Four things about it are worth
knowing before touching either file again.

- **OSV.dev's own Red Hat namespace is a single FLAT ecosystem string, `Red Hat`, with NO per-release
  suffix - unlike Alpine/Debian/Ubuntu, whose ecosystem KEY is built from the image's own release.**
  the ecosystem keys are `Alpine:v3.18`, `Debian:12`, `Ubuntu:22.04`, `Red Hat` - the
  last one carries no colon. A real Red Hat advisory's own `versions`/`fixed` entries carry the RHEL
  STREAM inside the rpm RELEASE field itself (`...el8`, `...el9`), so `image_distro_ecosystem_resolve`
  (modules/image/engine.sh) maps every one of `rhel`/`centos`/`rocky`/`almalinux`/`fedora` to the
  IDENTICAL `Red Hat` key regardless of `VERSION_ID` - the one distro branch in that function that does
  NOT gate on a parseable release, since there is no per-release key to fail to build. Consequently
  `veng_advisories_redhat` (tools/vendor-engines.sh) is NOT alpine/debian/ubuntu's third sibling - it
  reuses `_veng_advisories_run`/`_veng_advisories_write_db` (the SIX SCA ecosystems' own exact-match
  driver) rather than their `:*` prefix-sentinel/`_veng_advisories_write_db_prefix` machinery, and needs
  no change to `_veng_advisories_osv_extract_py`'s python walk at all - the existing exact-match branch
  (`elif eco != "*" and pkg_eco != eco: skip`) already does the right thing for a flat ecosystem string.
- **The lookup key is the PLAIN rpm package name, never a resolved source name.** dpkg's own IMG-09
  ticket had to resolve `Source:` vs `Package:` because Debian/Ubuntu advisories are published against
  the source package and a binary package's own name is routinely different from it. rpm has no
  equivalent trap: `modules/image/distro/rpm.sh`'s IMG-12 enumerator queries only
  `(name, epoch, version, release, arch)` - there is no second, source-rpm identity in that projection
  to resolve - and Red Hat's own OSV.dev advisories are keyed by the installed package's own name
  directly, so `rpm_scan_installed`'s lookup key and `loc_package` are both `RPM_INSTALLED_NAMES[i]`
  verbatim.
- **The version comparison joins the enumerator's three parallel-array fields into `rpm_version.sh`'s
  own `[epoch:]version[-release]` STRING form, rather than reaching for the FIELD-form
  `rpm_evr_cmp_v` directly.** `data/advisories.db`'s `fixed_versions` column is a plain,
  comma-separated list of strings (the identical shape `_apk_row_still_vulnerable`/
  `_dpkg_row_still_vulnerable` already compare against), so a second parse path for that column would
  buy nothing; `_rpm_evr_join` (three lines) builds the joined form once per installed package instead,
  and `rpm_version_valid`/`rpm_version_cmp_v` (the STRING-form public entry points) do the rest. An
  empty epoch or release joins to the identical shape `rpm_version.sh`'s own string-form parser already
  treats as an absent field (epoch 0, a release that orders below any present one) - not a new rule
  invented here, just the join.
- **`image_report_unknown_distro` (modules/image/engine.sh) gained a DETAIL-AWARE branch, not merely a
  third `manager` case.** apk's and dpkg's own callers only ever pass `detail=no_package_db_found`
  (their enumerators recognise no other refusal), but rpm's own enumerator can ALSO refuse with
  `rpm_db_binary_format` - a database WAS found, but this scanner cannot read it as text (`sqlite3`
  absent from PATH, a genuinely binary Berkeley-DB/ndb file, or the real sqlite backend's own
  two-column native schema, per `rpm.sh`'s own header). Reusing the generic "no $manager package
  database in any layer" wording for that case would misreport a found-but-unreadable database as an
  absent one - a distinct fact this module's own honesty doctrine says must not be collapsed into a
  different reason's prose - so `rpm_db_binary_format` gets its own title/remediation string, checked
  against `detail` rather than `manager` alone; apk and dpkg never set that detail, so their own
  behaviour is byte-for-byte unchanged.

`tests/suites/image-rpm-e2e.sh` is the proof - `image_distro_ecosystem_resolve` unit tests for every
one of the five RHEL-family `ID`s (including that `VERSION_ID` plays no role in the resolved key, and
that a missing `/etc/os-release` still refuses with the ordinary `no_os_release` reason) plus real
`scan.sh image` subprocesses against a synthetic RHEL image carrying a real sqlite `rpmdb.sqlite` (built
at test time with `sqlite3`, never a committed binary blob, mirroring `tests/suites/image-rpm.sh`'s own
fixture discipline): an epoch-carrying vulnerable package fires, is quiet once the installed release
segment reaches the fixed one, the run-over-run diff reads the patched CVE as `fixed`, and BOTH honesty
branches - no rpm database at all, and a real database with `sqlite3` removed from PATH - each report
their own distinct `IMAGE-COV-UNKNOWN_DISTRO-01` detail rather than a silent clean scan.
`tests/suites/vendor-engines-advisories.sh` section D6 is the importer's own proof, mirroring D3-D5's
alpine/debian/ubuntu coverage - including that a same-advisory `Debian:12` entry never bleeds into the
exact-match `Red Hat` rows, and that re-running `redhat` replaces the WHOLE `Red Hat` namespace without
disturbing a same-named package under a different ecosystem.

**IMG-14 (correlating `IMAGE-*` with `IAC-DOCKER-*`) has landed, closing out the
module's own ticket list - the LAST rpm ticket above completed the check set, and this is the
last plumbing ticket.** It seeds four composites in `rules/derived.rules`:
`COMPOSITE-IMAGE-EFFECTIVE_ROOT` (`IAC-DOCKER-ROOT_USER-01` confirmed by
`IMAGE-CFG-RUNS_AS_ROOT-01` - the Dockerfile's missing `USER` line confirmed by the built image's own
effective runtime user) and one `COMPOSITE-IMAGE-STALE_BASE_*` per package manager (APK/DPKG/RPM: an
unpinned base, `IAC-DOCKER-LATEST_TAG-01` `any-of` `IAC-DOCKER-UNPINNED_DIGEST-01`, shipping a known-
vulnerable installed package). Split per manager because `requires`/`any-of` on one composite record
can express (ALL `requires`) AND (>=1 of `any-of`), and there is no way to express (>=1 of group A)
AND (>=1 of group B) on one record - the package side is one fixed `requires` entry per record
instead, with the two independent IAC signals in `any-of`.

Per `rules/RULE-FORMAT.md` §9.2's own rule ("not scanner scripts"), no `modules/image/` script mints
a composite id - each side only populates a `corr_file` correlation value on its own finding.
`IAC-DOCKER-*` gets it for free, from `lib/findings.sh`'s `path` fingerprint-profile default (no code
in `modules/iac/` changed). `IMAGE-*` gets it via the new optional `dockerfile` key on
`config/images.conf` (§9.6.8, an additive optional key per §14 - trips item 2 alone, no
`format_version` bump), threaded through `image_source_resolve` and `modules/image/run.sh` into the
three emitters that correlate (`config.sh`, `distro/apk.sh`, `distro/dpkg.sh`; rpm's own emitter was
seeded as a `requires` contributor in the same change, ahead of the rpm ticket that made it reachable
- report.md's own "registered, not yet reachable" precedent, already established for the check id
itself). An image with no declared `dockerfile` simply has no correlation value and cannot join -
never a guessed pairing. `IMAGE` also joined `rules/RULE-FORMAT.md` §9.2.2's correlation-key
capability table (`file`, conditional on the declared key) and `tests/lint-rules.sh`'s
`module_can_supply` (E053), the identical pairing NET's own addition to that table already
established. `tests/suites/image-iac-correlate.sh` proves both directions against the real check ids
and the real `rules/derived.rules`.
