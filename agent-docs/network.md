# Network module

The NET tickets and what each one settled.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## Network module (NET): COMPLETE - Tier 0 (NET-01 through NET-04), Tier 1 (NET-05), all of Tier 2
## (NET-06 through NET-09), and all of Tier 3 (NET-10, NET-11) have landed. NET-12 (this docs sweep)
## closes the module out.

A new scanner surface - declared-listener verification, service/version identification and transport
posture over an operator-declared port set, never port discovery - is being built as `modules/network/`
with a `NET` check-id prefix, staged as dependency-ordered tickets the same way DAST and Cloud were
(NET-01 through NET-04 are Tier 0,
strictly serial, because each touches a file a later NET ticket would otherwise conflict on).
**NET-01 through NET-04 (Tier 0: shared-file preparation, the `NET` module identity, the transport
primitive, module scaffold + dispatch) have all landed, and this is where the paragraphs below them in
this section stop - they describe Tier 0 only.** Tier 1 (NET-05, the declared listener set) and every one
of Tier 2's four peer probes - NET-06 (`reachability.sh`, three-state listener verification), NET-07
(`banner.sh`, read-on-connect service identification, `NET-SVC-BANNER_DISCLOSURE-01`), NET-08
(`tlsport.sh`, TLS identification on a non-base-url listener) and NET-09 (`httpport.sh`, a `safe-active`
HTTP GET against a declared non-standard HTTP port, reusing `modules/dast/passive/banner_engine.sh`'s
product normalisation) - have since landed on top of Tier 0, followed by all of Tier 3: NET-10
(`transport.sh`, transport posture on non-HTTP listeners) and NET-11 (the version→vulnerability lookup
folded into NET-07's own `banner.sh`, `NET-SVC-OUTDATED_COMPONENT-01`). Their own paragraphs are below
Tier 0's for NET-05/NET-06/NET-08/NET-10/NET-11; NET-07 and NET-09 landed without this section being
updated for either - the same process-note failure this file warns about at length elsewhere - and are
corrected here rather than backfilled with a full paragraph each, since neither ticket's own detail is
this correction's to reconstruct. Do not read the Tier 0 paragraphs alone as "the network module has no
check" - `modules/network/` now reads real bytes off a target's declared listeners and emits real
findings across all 15 `NET-*` check ids; see the paragraphs below Tier 0's for what.
**Every ticket in the module's staged plan has now landed except
Tier 4 (NET-13 the optional `nmap` adapter, NET-14 a `rules/derived.rules` composite correlating
`NET-*` with `CLOUD-EC2-*`/`IAC-TF-OPEN_CIDR-01`, and NET-15 a local authorised network test target -
all filed, none scheduled). NET-12, this paragraph's own change, is the
docs-sweep ticket that brings `README.md`, `docs/CHECKS.md`, `ROADMAP.md`, `docs/COMPARISON.md`,
`docs/USAGE.md`, this file, and `docs/FOUNDATION.md`'s own mirror in line with the fact that the module
sends real traffic and is no longer a dispatch skeleton.**

Two shared files changed, both pure preparation with zero new scanner behaviour:

- **`lib/report.sh`** now has one `_RPT_MODULES=(sast sca iac dast cloud)` array (declared near the top,
  section 0a) instead of the same five-module literal spelled out at ten separate call sites across every
  emitter (JSON, Markdown, HTML, report-audit.html, SARIF). A module added to the scan surface changes
  this one line instead of ten. Every usage is the guarded expansion
  `"${_RPT_MODULES[@]+"${_RPT_MODULES[@]}"}"`, matching the array-guard convention every other array in
  this file already follows (tension 24). `_RPT_CAT_ORDER` (report-audit.html's own category vocabulary)
  is `("${_RPT_MODULES[@]+"${_RPT_MODULES[@]}"}" derived)` - `derived` stays hand-appended, since it is a
  real `module` value with no place in the five-module scan surface itself. Confirmed behaviour-identical
  by running `tests/e2e/fixture-scan.sh` against both the old and new `lib/report.sh` and diffing every
  emitted artifact byte-for-byte after normalising timestamps - all identical. `scan.sh:209`'s own
  `SCAN_COMMANDS=(sast sca iac dast cloud all diff report)` literal is a *different* list (it also
  carries `all`/`diff`/`report`, which are not scan modules) and is deliberately untouched here; it is a
  later NET ticket's file, not this one's.
- **`tests/lint-shell.sh`** gained a second check in the tension-19 "no bypass" section:
  `no bypass: no /dev/tcp or /dev/udp outside the network transport primitive`, pattern `/dev/(tcp|udp)/`.
  A bash redirection like `exec 3<>/dev/tcp/host/port` never goes near curl/wget/nc, so the existing
  no-bypass check could not see it - a gap latent until now, but no longer once a real caller exists. **Exactly two
  path exemptions**, by exact path (never by pattern, never a directory prefix - the `check()` helper
  this file already uses only supports exact-path exemptions, and every other exemption in this file
  follows that same convention): `lib/paranoid.sh` (already opens `/dev/udp/127.0.0.1/9` as its own
  loopback control socket for the tension-20 connection sampler - real, pre-existing, unrelated to any
  scan target) and `lib/nettransport.sh` (the network module's own future transport primitive - not yet
  landed; exempted ahead of it so the exemption list is written when there is exactly one caller rather
  than retrofitted once several `modules/network/` scripts depend on it). **No `modules/network/`
  exemption exists or is planned**: every probe script the module eventually gains is expected to reach
  the network by calling `lib/nettransport.sh`'s primitive, never by opening `/dev/tcp` itself, so no
  further exemption should be needed - if a later NET ticket finds it does need one, that is itself worth
  double-checking against this design before widening the list. `tests/suites/net01-lint.sh` (registered
  in `tests/run-tests.sh`) is the meta-test, in the `tests/suites/dast35-lint.sh` shape: a planted
  violation in a disposable fixture tree must fail the lint, removing it must pass, and each of the two
  exemptions must pass at its real path and fail at any other.

**`tests/run-tests.sh lint-shell` was already red on `dev` before this ticket, for reasons unrelated to
either change above** - a pre-existing `array expansion is unguarded for bash 4.2` failure on
`lib/report.sh` (a different array, `_CIS_ORDER`, not `_RPT_MODULES`) and on several
`modules/cloud/aws/live/*.sh` files. Confirmed pre-existing by stashing this ticket's changes, running the
lint against a clean `origin/dev` checkout, and observing the identical set of failures at the
(unshifted) line numbers. Do not read a red `lint-shell` run as evidence this ticket broke something
without first diffing against `origin/dev` the same way - the standing project rule for a
suite-wide red already recorded elsewhere in this file for the shellcheck stage applies here too.

**NET-02 (`rules/RULE-FORMAT.md` §9.1.1/§9.2.2/§9.5.1, `lib/records.sh`, `lib/findings.sh`,
`lib/checks.sh`) has landed - the `NET` module identity, no module or probe.** It is purely additive per
§14 (item 2 only: no `format_version` bump, no `state/` migration - the ticket's own third worked
example proves it): `NET` joins the `MODULE` enum, `correlate-on: target` is its §9.2.2 correlation-key
row, and its §9.5.1 coverage-scope/owning-module rows land alongside the cloud/dast ones they mirror.
`lib/findings.sh` gains the `net` fingerprint profile - `target host port transport` -
the whole reason a new module was chosen over extending DAST:
DAST's fingerprint profile has no port slot. `tests/lint-rules.sh`'s E053 `module_can_supply` table
carries the matching NET row so the frozen table and its one enforcer stay in sync.

**NET-03 (`lib/nettransport.sh`, `tests/suites/nettransport.sh`) has landed - the pure-bash TCP connect
primitive, still no module, dispatch, probe or finding.** `net_connect_probe HOST PORT [DEADLINE_MS]`
prints exactly one of `open`/`not-open`/`filtered` (a binding classification: `rc=0`
-> open, deadline fired -> filtered, anything else -> not-open - the connect's own strerror text is
evidence only and is never the discriminator, because it is locale-dependent under glibc and
`lib/core.sh:34`'s `export LC_ALL=C` is what makes that safe). The deadline is FORK-POLL-KILL
(`timeout(1)` is absent on macOS): the connect runs in a background subshell, this function polls with
`msleep`, and kills the subshell on deadline. **Authorization is deliberately not in this file** - it
takes an address the caller already gated through `lib/http.sh`'s `http_authorize_raw_connection`, the
same division of labour `modules/dast/passive/tls.sh` already uses for a raw TLS handshake.
`SCOURSH_NET_PROBE` is the swappable test hook, the same `SCOURSH_HTTP_TRANSPORT`/`SCOURSH_TLS_PROBE`
idiom applied here, so `tests/suites/nettransport.sh` never opens a real socket.

**One non-obvious fix landed inside NET-03, and it is the sharp edge a later NET ticket calling this
primitive would otherwise rediscover the expensive way: the `/dev/tcp` capability memo cannot live in
only an in-process shell variable, because the natural way to consume this function is
`state=$(net_connect_probe "$host" "$port")` - a command-substitution subshell - and a subshell's writes
to a shell variable are discarded the instant it exits (AGENTS.md "Things measured on this codebase":
the same reason `occurrence_next`/`worker_id_set` set a variable rather than printing one).** An
in-process-only memo would silently re-probe, and re-emit the `net_probe_cmd_absent` coverage_reduction,
on every single call a real caller makes. The fix mirrors tension 16's own shared-state-across-workers
pattern: the capability decision is memoized in a scratch file
(`$SCOURSH_SCRATCH/nettransport-capability`), written once under `mutex_acquire`/`mutex_release`
(`nettransport-capability`), so the memo and the one-time reduction record both survive across
subshells and across `xargs -P` workers racing to probe for the first time. `tests/suites/nettransport.sh`
pins this by mutation: defeating the scratch-file check (while leaving the in-process one intact) turns
the "record only once" and "probe only once" assertions red, which is what proves the in-process cache
alone was insufficient rather than merely different.

**NET-04 (`modules/network/{run.sh,engine.sh}`, `scan.sh` wiring, `lib/report.sh`) has landed - the
module scaffold and dispatch entry point, DAST-02's shape applied to network.** `_NET_PHASES`
(`modules/network/engine.sh`) transcribes the module's own staged plan's Tier 1-3 file names
(`inventory.sh` NET-05 at `passive`; `reachability.sh`/`httpport.sh` NET-06/09 at `safe`;
`banner.sh`/`tlsport.sh`/`transport.sh` NET-07/08/10 at `passive`) - none exist on disk yet, and
`net_run_phase` (byte-identical shape to `dast_run_phase`) treats an absent script as a clean no-op, so
the table is complete now rather than grown one ticket at a time. `modules/network/run.sh`
(`_net_run_module`) resolves `--target`, re-asserts `config_scope_require` a second, independent time
(`scan.sh`'s own `network)` dispatch arm already calls it once, mirroring `dast)` exactly), walks the
phase table once per target, and writes the `target` coverage cell (rules/RULE-FORMAT.md §9.5.1, NET-02).
With zero phase scripts on disk, every run records `reason=no_phase_scripts_on_disk_yet` plus a
`coverage_gap` naming the target - the same honest no-op DAST-02 shipped before DAST-03 landed.

**`scan.sh` gained `network` as a real command: `SCAN_COMMANDS`, `_SCAN_FLAG_KIND`
(`network:target`/`network:intensity`/`network:i-own-target`, reusing `dast`'s own affirmation logic in
`_scan_check_affirmation` rather than a second copy), `_SCAN_REQUIRED_FLAG[network]=target`, a `network)`
dispatch arm byte-identical in shape to `dast)`, and a `network` block inside `all)` that runs alongside
`dast` under the same `--target` (a deliberate design decision: "network runs under `all` whenever dast does" - one
shared `_scan_record_authorization` call, not two, since a second call would double every
`authorization_*` fact in run.json for the same target/intensity/affirmation).** `--guided` is
deliberately NOT wired to offer `network` at G1 (docs/STEP-GUIDE-PLAN.md's own menu is a fixed-cardinality
list scoped to that plan, not this one) - a stated, deliberate gap for a future ticket, not an oversight.

**`lib/report.sh`'s `_RPT_MODULES` (the NET-01 refactor) gained `network`, and three things needed
correcting alongside it, in the same change, because each one fails in the direction that reads as a
pass:** (1) `_RPTC_RANSEM[network]`/`_RPTC_RANSEM_TEXT[network]` follow the cloud (CLOUD-04) precedent exactly -
`strong` from the moment the dispatch is real, not from the moment a check exists, because the field
names the PREDICATE a future check will use, and the `Checks available`/`Checks run` columns beside it
already say nothing ran. (2) `_rptc_prefix_grep`'s default `${cat^^}-` mapping would look for
`NETWORK-`-prefixed check ids, which do not and never will exist - `NET-` is the frozen prefix
(rules/RULE-FORMAT.md §9.1.1, NET-02) - so `network` needed its own case arm, the identical shape
`cloud`'s own `CLOUD-|POSTURE-` alternation already has. (3) **`lib/nettransport.sh` (NET-03) shipped its
own `net_probe_cmd_absent` coverage_reduction under `module=net` (the finding-module-field short form),
not `module=network` (the SCAN_COMMANDS/`checks_module_dir`/`_RPT_MODULES` token every other module's
own `module=` free text uses) - a real, pre-existing inconsistency this ticket found and fixed (plus its
own `tests/suites/nettransport.sh` assertion), because a `module=net` line is invisible to
`_html_audit_category`'s `grep "module=$c "` and would never have rendered under the Network category
in `report-audit.html`.**

**Two functions from `modules/dast/engine.sh` were deliberately FORKED rather than lifted into a shared
`lib/` home, and this is a stated, revisit-when-a-second-caller-exists choice, not an oversight** (a
lift is preferred "ideally", not required): `net_endpoint_in_scope`/
`net_endpoint_keep`/`net_scope_record_skips`/`net_scope_safe_text`/`net_scope_skips_reset`
(`modules/network/engine.sh`) are byte-identical in shape to `dast_endpoint_in_scope`/`dast_endpoint_keep`/
`dast_scope_record_skips`/`dast_scope_safe_text`/`dast_scope_skips_reset`, implementing the same
non-fatal "a tuple lifted out of an artifact this scanner did not author degrades to a counted
coverage_reduction" rule (the fatal "an operator-configured tuple dies exit 3" half needs no wrapper at
all - a future phase calls `lib/http.sh`'s `http_authorize_raw_connection` directly, exactly as
`modules/dast/passive/tls.sh` already does). The fork follows the cloud (CLOUD-04) precedent
(`modules/cloud/aws/engine.sh`'s own byte-identical copy of `lib/state.sh`'s `_state_json_flatten`, kept
local "to protect tests/lint-source-graph.sh's hub budget") rather than the DAST tree's own
`response_engine.sh` lift (which consolidated four pre-existing, already-drifted copies - a different
problem from "avoid writing a first network copy" for a function this ticket ships ZERO real callers
of). `tests/lint-source-graph.sh`'s hub-sum cap (17, unchanged by this ticket) is the number to
re-measure before ever lifting these; a real second caller - a future NET-05+ phase, or a second module -
is the trigger to revisit it, not a hypothetical one.

**NET-05 (`modules/network/inventory.sh`) has landed - the declared listener set, this module's
`crawl.sh` equivalent, and the one artifact every Tier 2+ phase reads.** It writes
`reports/<run>/inventory/listeners.json` (one `{role, scheme, host, port}` row per
`config/scope.conf` tuple for the run's `--target` - `role: base-url` for the first, `role: extra-host`
for each declared listener beyond it), gating every tuple through `http_authorize_raw_connection`
directly (an operator-configured tuple is refused fatally, exit 3, except a transient DNS failure,
which degrades to one counted `coverage_reduction` rather than aborting every sibling listener - the
identical softening `modules/dast/passive/tls.sh` already uses). A target whose declared set holds
only its base-url - the ordinary case today - writes NO file at all; `modules/network/engine.sh`'s
`net_inventory_read` gives that absence a name (`absent`, distinct from `empty`) so a later phase never
mistakes "nothing declared" for "the producer never ran."

**NET-06 (`modules/network/reachability.sh` + `reachability_engine.sh`) has landed - the THREE-STATE
listener verification (`open`/`not-open`/`filtered`) and the `NET-PORT-*` checks, at tier `safe`.** One
TCP connect per declared listener (base-url included) via `lib/nettransport.sh`'s `net_connect_probe`,
on the address `http_authorize_raw_connection` re-gates and re-resolves at probe time (never trusting
NET-05's earlier pass, for the same anti-TOCTOU reason `modules/dast/passive/tls.sh` re-authorizes
immediately before its own raw connection). `filtered` is never folded into `not-open` and is never a
finding - only a counted reduction. Two check ids: `NET-PORT-DECLARED_NOT_ANSWERING-01` (info; a
declared listener that did not accept a connection) and `NET-PORT-UNEXPECTED_LISTENER-01` (high; an
`open` listener a `config/posture.conf` `expect: absent` expectation, keyed
on the new `scope-key` shape `<target>:<port>` - names as one that should be closed). An absent
`config/posture.conf` makes the expect-closed half a declared skip (`net_check_not_applicable`), never
exit 4.

**NET-08 (`modules/network/tlsport.sh`) has landed - TLS identification on a non-`base-url` listener,
the `NET-TLS-*` checks (six ids, mirroring `DAST-TLS-*` one-for-one), at tier `passive`.**
`modules/dast/passive/tls_engine.sh` is reused VERBATIM (sourced, not forked) for every parser, every
predicate, and the one `openssl s_client` invocation - `tests/lint-shell.sh`'s tension-19 exemption for
that file and `modules/dast/passive/tls.sh` needed no edit, since this ticket added no second call
site. Because `tlsport.sh` sits at `passive` and `reachability.sh` (NET-06) sits at `safe`, a
`--intensity passive` run executes `tlsport.sh` and SKIPS `reachability.sh` entirely
(`net_intensity_permits` fails for a `safe`-tier phase under a `passive` run) - so "reuse NET-06's
open-state classification" cannot mean trusting an artifact from a same-process NET-06 pass (none
exists; NET-06 emits findings and reductions, not a listener-state file). It means calling the SAME
mechanism NET-06 calls - `net_connect_probe`, on the gate-pinned address, with the identical
`open`/`not-open`/`filtered` vocabulary - a second, independent classification, exactly as NET-06 itself
re-classifies rather than trusting NET-05's earlier authorization pass. Only `role: extra-host` rows
from NET-05's `listeners.json` are probed; the `base-url` row is skipped outright, because
`modules/dast/passive/tls.sh` (`DAST-TLS-*`) already assesses it - probing it again under `NET-TLS-*`
would double-report one listener under two module namespaces. Skip categories (`filtered`,
`net_check_not_applicable` for not-open, `tls_probe_failed` for open-but-no-transcript,
`tls_handshake_failed` for open-with-a-transcript-but-no-session) are AGGREGATED into one
`coverage_reduction` per reason per target - never one line per port - matching
`reachability.sh`'s own "do not flood run.json" discipline; `checks_run` is likewise recorded once per
check id per target, gated on whether ANY listener produced a session (the two protocol/cipher checks)
or a recovered certificate (the four cert-dependent checks), not once per listener. One sharp edge worth
keeping: every `coverage_reduction` naming multiple check ids here uses `checks=[...]` (PLURAL), matching
`modules/dast/passive/tls.sh`'s own `_nc`/`checks=[$_nc]` convention - `modules/network/run.sh`'s
`_net_record_unaccounted` backstop scans `coverage_reduction` facts for the literal substring
`checks=[` (plural) to mark a `NET-*` id accounted for; `reachability.sh`'s own
`_reach_capability_reduction` uses the singular `check=[...]` instead, which that substring scan does
not match - a real, pre-existing inconsistency this ticket noticed but did not touch (out of this
ticket's scope, and fixing it risks changing `reachability.sh`'s own already-tested output), so a
future NET ticket editing either function should not assume the two spellings are interchangeable.
`tests/suites/network.sh`'s hardcoded phase-count assertions (`phases_present=`/`phases_ran=`/the
`coverage_gap` line count for a base-url-only target) were updated in this same change, since
`tlsport.sh` landing on disk is exactly the kind of fact those counts are a real `-f` test on - the
identical maintenance NET-05 and NET-06 themselves needed and did not always get in the same change
(see this section's own header correction above).

**NET-10 (`modules/network/transport.sh` + `transport_engine.sh`) has landed - transport POSTURE on
non-HTTP listeners, `NET-TRANSPORT-PLAINTEXT_SERVICE-01` and `NET-TRANSPORT-STARTTLS_NOT_REQUIRED-01`,
`DAST-TRANSPORT-*`/`DAST-TLS-*` reasoning applied one port over, at tier `passive`.**
This ticket's own scope names THREE transport-posture cases,
and only two become new check ids here: an expired or self-signed certificate on a non-web listener is
ALREADY NET-08's own coverage (every non-base-url listener's certificate is assessed unconditionally
there, and "non-base-url" already means "non-web" for this module), so a third id here would collide
onto the identical fact NET-08 already reports under a different check id at the same location -
`modules/network/transport_engine.sh`'s own header records this explicitly rather than leaving it to
look like a missed case. Neither NET-07 nor NET-08 persists any per-listener artifact to disk (both
emit findings and coverage records directly from their own process), so "reuse NET-07/NET-08" means
what it means for every peer in this module: call the SAME shared primitives those two files call
(`lib/nettransport.sh`'s `net_connect_probe`/`net_read_banner`,
`modules/dast/passive/tls_engine.sh`'s `tls_probe`/`tls_parse_session`) on a second, independent
connection, never invent a fourth way to classify a socket or read a banner.
NET-TRANSPORT-PLAINTEXT_SERVICE-01 fires when a listener sits on one of five well-known ports whose
protocol has a standard encrypted variant (FTP 21, SMTP 25, POP3 110, IMAP 143, LDAP 389 - a static
table, port-number identification only, which is why both ids report `confidence: medium` rather than
`high`) and a native TLS handshake against THAT port produces no completed session.
NET-TRANSPORT-STARTTLS_NOT_REQUIRED-01 is evaluated only for a listener check 1 already confirmed
genuinely cleartext, and only for the subset of that table this scanner can read an unprompted STARTTLS
signal for without authenticating - SMTP and IMAP (whose command is the literal word `STARTTLS`) and
POP3 (RFC 2449's distinct `STLS` spelling). **LDAP and FTP are both excluded from the second check, for
two different reasons, and "fixing" this by adding FTP back is the trap a later ticket should check
against this paragraph first**: LDAP's StartTLS is a binary extended operation with no unprompted
greeting to read at all, while FTP's equivalent (RFC 4217) is the command `AUTH TLS` - a different token
this check does not match, and one FTP daemons essentially never volunteer unprompted in their `220`
greeting anyway (it is discovered via `FEAT`, an explicit query this passive probe never sends, per
this module's own "no protocol conversation" boundary). This scanner never issues STARTTLS itself and
never authenticates, so the finding's own evidence is deliberately narrower than its title might suggest:
it reports that the unauthenticated protocol exchange proceeded in cleartext while STARTTLS was
advertised, not that mandatory-TLS enforcement was tested and found absent - real-world recall is
correspondingly limited to servers that advertise capability inline in their greeting (Dovecot-style
IMAP is the common case) rather than only after an explicit EHLO/CAPA/FEAT this scanner never sends.
A private, NUL-safe banner-text reader (`net_transport_banner_read_text`) is a deliberate copy of
`modules/network/banner_engine.sh`'s own `net_banner_read_text`, not a shared call, for the same
`tests/lint-source-graph.sh` hub-budget reason `reachability_engine.sh`'s own private JSON-flattening
copy already states - the shared version drags in `modules/dast/passive/banner_engine.sh` for a
product/version identifier this file has no use for. `tests/suites/network-transport.sh` (71
assertions) is the proof, using the identical direct-source phase-env/listeners.json harness
`tests/suites/network-tlsport.sh` established rather than the heavier real-`scan.sh`-subprocess shape,
reserving only two real dispatch-chain runs for the end of the file.

**NET-11 (the version→vulnerability lookup for banner disclosures, `NET-SVC-OUTDATED_COMPONENT-01`)
has landed - inside NET-07's own `modules/network/banner.sh`/`banner_engine.sh`, not as a peer
script.** This lookup belongs on the same disclosure NET-07 already
reads, so a second phase script would re-probe the identical connection for no new bytes; it is one
more check id (`checks-banner.rules`) alongside `NET-SVC-BANNER_DISCLOSURE-01`, sharing that check's
`passive` tag (zero bytes sent) rather than earning its own tier. `banner_emit_outdated` (network's own
`banner_engine.sh`) fires only after `modules/dast/passive/banner_engine.sh`'s own `banner_db_match` -
sourced, never reimplemented - has already matched, so the lookup itself is `db_lookup_exact` (never
range arithmetic - the identical tension-25 discipline `DAST-BANNER-OUTDATED_COMPONENT-01` already
established, one port over), and
`confidence` is hardcoded `medium`, never `high` - the same backport problem DAST's own version-lookup checks carry: the version came
from what the service volunteered unprompted, and a distribution that backports a security fix leaves
that string unchanged, so an exact match can name an already-patched host as vulnerable, and the
finding's own `remediation` states the caveat in words rather than leaving it implicit in the
confidence field alone. Three absences are each their own declared reduction rather than folded into
one: `versions_db_absent` (the file itself is missing - a fresh clone, since nothing vendors it during
a scan), `versions_db_no_banner_rows` (the file exists but carries no `banner`-namespace rows), and
`net_check_not_applicable` (a declared listener was not open, so nothing was read to look up in the
first place) - `NET-SVC-BANNER_DISCLOSURE-01` is still checked and still reported in every one of
those three cases, since an absent version list says nothing about whether a listener discloses a
banner at all. `tests/suites/network-outdated.sh` is the proof - its own file, reusing
`network-banner.sh`'s test seam (`SCOURSH_NET_PROBE`/`SCOURSH_NET_BANNER_PROBE`, the resolve stub, the
`scan.sh network` subprocess shape) verbatim rather than duplicating it, since both suites exercise the
same phase script.
