# Build order and history

What landed in each step of `docs/DESIGN.md` section 13, and why. Search it; do not read it whole.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## Build order and where we are

`docs/DESIGN.md` §13 gives the build order, in ten steps, starting with `lib/core.sh` / `lib/findings.sh` / `lib/report.sh` and ending with SARIF plus the compliance report plus docs.

**Process rule: shipping a §13 step updates this section, and its mirror in `docs/FOUNDATION.md`'s
"Where the build currently stands," in the same change.**
Step 3e (`modules/sast/history.sh`, commit `18c4c3f`) landed without either doc being updated, so its
existence was rediscovered a ticket downstream by an agent working on unrelated doc staleness, which is
exactly the failure mode this file exists to prevent (see "`main` can lag `dev`" below for the earlier,
sibling instance of the same pattern). Do not repeat it: a ticket that lands a `docs/DESIGN.md` §13
sub-step is not done until this paragraph's "Current position" and the FOUNDATION.md section it mirrors
both say so.
This paragraph and `docs/FOUNDATION.md`'s "Where the build currently stands" are part of the deliverable
for every step ticket, not follow-up work: filing a separate documentation ticket to update them later
is not an acceptable substitute, however small the wording change looks. A step landed without this
paragraph and its FOUNDATION.md mirror updated in the same commit range is not done, full stop - close
the gap in the step ticket itself.

**The inventory half of that rule is now mechanical; the prose half is what is left of it.**
`tools/gen-status.sh` regenerates the status block in the root [`AGENTS.md`](../AGENTS.md) - and its byte-identical copies in
`README.md` and `docs/FOUNDATION.md` - from the repository tree and `docs/DESIGN.md`'s own catalog, and
`tests/lint-status.sh` (run by `tests/run-tests.sh`, so by the daily local run) fails when any committed block differs
from a fresh generation.
A ticket that lands a module therefore runs `tools/gen-status.sh --write` and commits the result; it
never types a pack count, a "still open" list, or a "the next task is" sentence about a module, because
those are the sentences that went stale three times and that made every branch alive for more than a
few minutes conflict on these files.
**A merge conflict inside a generated block is never resolved by hand.**
Take either side of the conflict and re-run `tools/gen-status.sh --write`: both sides are machine
output, neither is more authoritative than a fresh generation, and hand-merging two generated tables is
exactly how a wrong count gets committed with a straight face.

**Current position, headline (updated 2026-09-24): every numbered `docs/DESIGN.md` §13 step has landed as scoped; the
separate follow-on Cloud posture work (POSTURE-02 through POSTURE-04) remains outstanding as stated below. Two
surfaces outside the ten-step catalog - network/host scanning (`modules/network/`) and built-container-image
scanning (`modules/image/`) - are also complete. The packaging surface (installed-copy layout, release
build and gate, dormant release workflow, Homebrew template) has landed too - see "Release and packaging"
below - while a published release, container image, `install.sh`, engine setup/pinning (`engines.lock`),
and rpm package-database decoding remain unbuilt. `ROADMAP.md`'s own "Landed"/"Not yet started" sections
are the terse, always-current mirror of this fact; if anything below this paragraph ever reads as
contradicting it, `ROADMAP.md` and this headline win.** The paragraphs below walk through how each step
got there, in landing order, for the detail a terse summary cannot carry.

**Current position: §13 steps 1, 2, 3 and 4 are done - step 4 landed out of step order and in slices,
and step 3's §6.3 rule-pack catalog is complete now that `nosql.rules` and `ldap.rules` have landed -
step 5 (DAST) has its whole TIER 0 complete: DAST-01 (the tension-16 rate limiter, per-run request
budget and circuit breaker), DAST-02 (`modules/dast/run.sh`, the `scan_dispatch dast` entry point), and
the safety half DAST-31/32/33/34 (the identifying `User-Agent`, the conservative ceilings plus the
`--i-own-target` affirmation, the `run.json` authorisation record, and an unrestricted run stated on
stderr and in the report); and **TIER 1 IS NOW COMPLETE** - DAST-03 (`auth.sh`, §7.0 authentication and
session acquisition) and DAST-04 (`modules/dast/crawl.sh`) have both landed, so the endpoint and
parameter inventory that all twenty-seven tickets in tiers 2-5 consume exists, and it can be built
against an authenticated session.
Tiers 2-5 are now COMPLETE - every DAST ticket from DAST-01 through DAST-36 has landed, and nothing in
this step remains outstanding. tier 4's
DAST-14 (`active/sqli.sh`), DAST-15 (`active/xss.sh`), DAST-16 (`active/cmdi.sh`),
DAST-17 (`active/pathtraversal.sh`), DAST-18 (`active/ssti.sh`),
DAST-19 (`active/openredirect.sh`), DAST-20 (`active/xxe_ssrf.sh`),
DAST-21 (`active/nosqli.sh`, the §7.3 NoSQL-injection error/boolean differential), DAST-22
(`active/ldapi.sh`, the §7.3 LDAP-injection error/boolean differential - it landed earlier without a
note in this section or its own landing paragraph; both are corrected here in the same change that adds
DAST-21), DAST-23 (`active/crlf.sh`, the §7.3 encoded CR/LF header-split detection), DAST-24
(`active/hosthdr.sh`, the §7.3 Host-header injection family - see its own paragraph below), and DAST-25
(`active/protopollution.sh`, the §7.3 `__proto__`/`constructor.prototype`-shaped JSON parameter
probe), tier
5's DAST-26 (`jwt.sh`), DAST-27 (`graphql.sh`, the §7.4 GraphQL introspection & key-exposure check),
DAST-28 (`ratelimit.sh`, the §7.4 missing-throttling burst probe),
DAST-29 (`authz.sh`, the §7.4 object-level authorization and
data-exposure family) and DAST-30 (`passive/transport.sh`, the §7.4 plaintext-exposure and
mixed-content family - a tier-5 ticket that RUNS at tier `passive` and lives under
`modules/dast/passive/`, see its own section below), tier 2's
DAST-06 (`passive/cookies.sh`), DAST-05 (`passive/headers.sh`, the §7.1 security-header family),
DAST-07 (`passive/tls.sh`, the §7.1 transport-security family - the ticket that made tension 19's
single documented exception real, see its own section below),
DAST-08 (`passive/cors.sh`, the §7.1 CORS origin-reflection family),
DAST-09 (`passive/banner.sh`, the §7.1 server/framework/version-disclosure family),
DAST-10 (`passive/leakage.sh`, the §7.1 information-disclosure family) and
DAST-11 (`passive/markup.sh`, the §7.1 HTML-markup family),
and tier 3's DAST-12 (`active/discovery.sh`, §7.2 content discovery - the first safe-active phase; no
wordlist ships in this repository by design, see `modules/dast/wordlists/README.md`) and DAST-13
(`active/methods.sh`, §7.2 HTTP method enumeration - the second safe-active phase, which completes
tier 3)
have landed, out of tier order, since the tiers are peers rather than a sequence once tier 1 is in.
DAST-06, DAST-05, DAST-09, DAST-10, DAST-11 and DAST-30 each originally appended their own block to a
shared `modules/dast/passive/checks.rules`; that file is now SPLIT six ways, one
`checks-<name>.rules` per owner, per `docs/FOUNDATION.md` tension 29 - DAST-08 landed after that split
and so was seeded directly into its own `modules/dast/passive/checks-cors.rules` rather than ever
touching a shared file, and DAST-09's own ids sit in `modules/dast/passive/checks-banner.rules` for the
same reason.
**DAST-07 landed carrying the PRE-split shape, and that has since been corrected.** It was written and
reviewed before tension 29, so its six `DAST-TLS-*` ids originally shipped in a generic
`modules/dast/passive/checks.rules` - legal rather than a defect (`rules/RULE-FORMAT.md` §9's path
table still admits the `checks.rules` basename and tension 29's own RESOLUTION leaves it, "nothing is
required to move"), but the one file in that directory a future passive peer could still collide on.
A later fix (filed while resolving a DAST-07 merge conflict, alongside the `tls.sh` exit-3 correction
below) renamed it to `modules/dast/passive/checks-tls.rules`, matching every other per-owner file in
the directory; `tests/suites/dast.sh`'s "modules/dast/passive/ ships FIVE per-owner registries" case is
what had been asserting the shared file's absence all along and is what caught it still present.
`modules/dast/active/checks.rules` is the tier-3/tier-4 equivalent and is under the identical
append-only rule - DAST-15, DAST-16, DAST-19, DAST-20 and tier 3's DAST-13 all appended to DAST-14's
file rather than adding a sibling, because `rules/RULE-FORMAT.md` §9's path table reserves the
`checks.rules` BASENAME
repository-wide and makes a per-ticket `openredirect-checks.rules` an `E070`.
**DAST-15 is the first ticket to consume `modules/dast/active/inject_engine.sh` WITHOUT extending
it**, which is what makes DAST-14's shared half demonstrably shared rather than sqli-shaped - it
added no line to that file, and appended its three `DAST-INJ-XSS_REFLECTED_*` checks to the shared
`modules/dast/active/checks.rules` the same append-only way the passive peers share theirs.
**DAST-16 (`active/cmdi.sh`) has also landed**, tier 4's second injection probe: bounded time-based
blind command injection (CWE-78), reusing DAST-14's shared `inject_engine.sh` and time-based mechanism
verbatim - the injected sleep is clamped into 1..10s BEFORE substitution so the probe can never become
a DoS (see `docs/STEP5-DAST-PLAN.md`'s DAST-16 landing note).
**DAST-17 (`active/pathtraversal.sh`) has also landed**, tier 4's third injection probe: it reuses
DAST-14's shared `inject_engine.sh` unchanged and is the first probe to fall back to reading
`$SCOURSH_RUN_DIR/inventory/{endpoints,parameters}.json` directly when the
`SCOURSH_DAST_ENDPOINTS`/`SCOURSH_DAST_PARAMETERS` exports are empty (a declared no-crawl state, not a
first-run ordering condition - see `docs/STEP5-DAST-PLAN.md`'s DAST-17 landing note).
**DAST-18 (`active/ssti.sh`) has also landed**, tier 4's fourth injection probe: arithmetic-only
server-side template injection (CWE-1336), reusing DAST-14's shared `inject_engine.sh` with no line
added to it and DAST-17's run-directory inventory fallback verbatim.
**DAST-20 (`active/xxe_ssrf.sh`) has also landed**, tier 4's fifth injection probe and the §7.3
XXE/SSRF family: three check ids (`DAST-INJ-XXE_ENTITY-01`, an internal-entity reflection with no
network component at all; `DAST-INJ-XXE_SSRF-01`, an external entity naming the in-scope sentinel,
confirmed by a content signature this run independently fetched from that exact URL; and
`DAST-INJ-SSRF_PARAM-01`, the identical sentinel sent as a plain parameter value via DAST-14's
`inject_send`, method-agnostic unlike the two XML techniques). **The sentinel is never invented**: it
is read directly out of `lib/http.sh`'s own already-loaded scope-tuple set
(`_HTTP_SCOPE_ID`/`_HTTP_SCOPE_HOST`/...) for the current target - an `extra-host` when the operator
declared one (the "operator-declared sentinel" docs/DESIGN.md §7.3 calls for), else the target's own
`base-url` (a safe, self-referential fallback so the probe still runs on the ordinary scope.conf that
declares no extra-host). No flag or config key ever substitutes a different host; the two techniques
that fetch the sentinel do so through the ordinary `http_request` chokepoint like every other probe's
traffic, and the ACTUAL SSRF/XXE connection remains something only the target itself makes. The two
XML-body techniques run only against POST/PUT/PATCH endpoints (a full body override, not a parameter
substitution - RFC 7231 leaves GET/HEAD/DELETE body semantics undefined); the per-parameter technique
has no such restriction, which is why its own fixture deliberately probes a GET endpoint.
`tests/suites/dast-xxe-ssrf.sh` (34 assertions, registered) is the proof.
**DAST-21 (`active/nosqli.sh`) has also landed**, tier 4's sixth injection probe and the §7.3
NoSQL-injection family, matching that section's own wording ("operator/object injection ... and
syntax-error differentials; boolean/response-diff detection") with the same two-technique shape
`active/ldapi.sh` (DAST-22) already established: `DAST-INJ-NOSQLI_ERROR-01` (a syntax-breaking value -
an unbalanced quote/brace, a bare `$`-operator key - provokes a MongoDB driver/ODM or `$where`-JS
parse/runtime error the baseline did not) and `DAST-INJ-NOSQLI_BOOLEAN-01` (an always-matching
condition behaves like the baseline while an otherwise-impossible one does not, confirmed on retest).
CWE-943 (not CWE-89/CWE-90) is the correct mapping - MITRE's dedicated "Improper Neutralization of
Special Elements used in a Data Query Logic" id for NoSQL/OQL injection, distinct from SQLi's CWE-89
and LDAP's CWE-90.
There is deliberately NO time-based technique, for the same reason `active/ldapi.sh` gives: claiming a
third technique the probe cannot actually exercise across its full surface would be the overstated
coverage `docs/DESIGN.md` §15 forbids (MongoDB's `$where` COULD sleep via arbitrary JS, but the
comparison-operator-object shape - the more common real-world NoSQL API surface - has no such
primitive, so a time-based check would test a narrower slice than the other two while claiming parity
with them).
**The boolean-pair payload file carries two genuinely different row shapes, and that split is the part
most worth knowing before touching it.** Rows 1-2 of `modules/dast/payloads/nosqli-boolean-pairs.txt`
are `%B`-anchored, AND-based `$where` JS string-context tautologies - the identical safety discipline
`sqli-boolean-pairs.txt` documents (narrows nothing, never an OR-true that widens the result set),
applied to MongoDB's server-side JS evaluation instead of SQL. Rows 3-4 carry **no** `%B` at all: each
column is a whole, standalone comparison-operator object literal (`{"$gte":""}` vs
`{"$eq":"scoursh-no-such-value-zq"}`) that **replaces** the parameter's value outright, for an
application that deserialises the raw parameter string as a query/filter fragment - the "object
injection" half of §7.3's own wording, and a shape `inject_engine.sh` already supported (DAST-18's
`ssti-expressions.txt` established the precedent of a payload file with no `%B` placeholder at all).
Both shapes are tried by the same `_nosqli_try_boolean` loop, in the same order the file lists them, so
the safer AND-based rows are attempted before the broader operator-object rows.
**A parameter-NAME injection technique (`param[$ne]=1`, the bracket-notation object injection several
real NoSQL scanners lead with) is NOT implemented, and cannot be with the shared engine as it stands**:
`inject_send` composes a request from a FIXED parameter name plus a substituted VALUE
(`modules/dast/active/inject_engine.sh` section 3), so nothing in this probe can rename a key to
`name[$ne]`. Widening `inject_send` to vary the NAME is a shared-engine change every sibling probe
would need to tolerate, not a one-file fix, and is left as a stated gap rather than worked around
locally.
`tests/suites/dast-nosqli.sh` (29 assertions, registered) is the proof, including a case that
specifically confirms the boolean technique fires from BOTH payload shapes on two different parameters
- proving the probe is not `$where`-only.
**DAST-23 (`active/crlf.sh`) has also landed**, tier 4's seventh injection probe and the §7.3 encoded
CR/LF header-split family. It reuses DAST-14's shared `inject_engine.sh` unchanged and additionally
sources `modules/dast/passive/headers_engine.sh` for its response-header reader
(`hdr_parse_capture`/`hdr_present`) rather than growing a second one - that file's own header invites
exactly this lift.
**The signal needs no baseline, for the identical per-run-random reason `active/openredirect.sh`'s own
sentinel needs none**: the probe generates a fresh header-name marker and a fresh body sentinel once per
run (`_crlf_marker_set`) and asks only whether that EXACT string reached the response, so a single
confirmed response is sufficient evidence.
**Two check ids, not two independent sinks - this is one root cause observed at two possible
strengths, and they are MUTUALLY EXCLUSIVE per parameter, unlike `openredirect.sh`'s two genuinely
independent sinks that both fire together.** `DAST-INJ-CRLF_HEADER_INJECTION-01` (high) fires when the
marker header alone survives into the response's header block; `DAST-INJ-CRLF_RESPONSE_SPLITTING-01`
(critical) fires when it ADDITIONALLY forges a full second status line and a body sentinel lands at the
true front of the response body - proof the header/body boundary itself moved, which is the escalated,
cache-poisoning-capable case. The probe always tries the bare payload first and escalates to the
full-split payload only after the bare one already confirmed a signal, so a parameter that is not even
bare-vulnerable never receives the second, stronger payload.
**A `header`-location parameter is the one candidate location this probe must never inject into, and
that is a correctness requirement, not a style choice**: `inject_send` routes a `header`-location value
straight to `http_request_header`, which `die`s the WHOLE PROCESS the instant a value carries a CR or
LF (refused there as request smuggling against this scanner's OWN outbound request - a different,
unrelated protection from the one this probe tests for on the target). Every other §7.3 probe can send
that location fine because its payloads never contain a raw CR/LF byte; this one specifically excludes
it before ever calling `inject_send`, and `tests/suites/dast-crlf.sh` proves the exclusion by mutating
it away and observing the whole suite process abort with exit `4` (`SCOURSH_EXIT_INPUT`) rather than
merely failing one assertion.
`modules/dast/payloads/crlf-payloads.txt` ships exactly two templates and carries no raw CR or LF byte
on disk - see that file's own header for its `%NL`/`%H`/`%K` placeholders and why the marker is
generated rather than vendored. `tests/suites/dast-crlf.sh` (51 assertions, registered) is the proof,
including a mock transport that locates the header/body boundary the same way a real HTTP client does
(the first CRLFCRLF), so an injected blank line really does move it in the fixture exactly as it would
against a real server.
**DAST-25 (`active/protopollution.sh`) has also landed**, tier 4's eighth injection probe and the
§7.3 prototype-pollution family. It reuses DAST-14's shared `inject_engine.sh` unchanged and DAST-17's
run-directory inventory fallback verbatim. Two techniques, matching the ticket's own "detection via
differential; no destructive payload" wording, and each its own check id for the same reason every
sibling probe's techniques are (the DAST location profile carries no component naming which technique
fired):

- **`DAST-INJ-PROTOPOLLUTION_ERROR-01` (error-based, high/high)** sends a `__proto__`- or
  `constructor.prototype`-shaped JSON value that replaces the parameter's value outright (the same
  whole-value "object injection" shape `nosqli-boolean-pairs.txt` rows 3-4 already use) and looks for a
  JS-runtime/merge-library error signature (a write onto a frozen `Object.prototype` property, a
  recursive-merge stack overflow, ...). **The signal is a DIFFERENTIAL against a SHAPE-MATCHED CONTROL,
  never a bare 500**: `modules/dast/payloads/protopollution-error-pairs.txt` pairs each pollute template
  with a control of the IDENTICAL nesting depth and an ordinary key in place of the special one, so a
  response difference between the two isolates the special key as the cause rather than "this endpoint
  errors on any nested object" - the control alone is what a bare-500 check could never distinguish. A
  benign baseline that already matches one of `protopollution-error-signatures.txt`'s signatures marks
  the endpoint noisy and skips it for this technique, the identical discipline
  `modules/dast/active/nosqli.sh`'s own `_nosqli_try_error` already applies.
- **`DAST-INJ-PROTOPOLLUTION_MARKER_REFLECTED-01` (marker-reflection, critical/high)** is the stronger,
  directly-confirmed signal: a poisoning value carries a unique, per-run-random property name and value
  (`_pp_marker_set`, the identical `$RANDOM`/`$$` idiom `modules/dast/active/crlf.sh`'s own
  `_crlf_marker_set` uses), and a SEPARATE, entirely benign follow-up request to the SAME parameter -
  one that never itself sends the marker - is asked whether that exact marker now appears in ITS OWN
  response. **The check reads the FOLLOW-UP's response, never the poisoning request's own response** -
  reading the immediate response would flag any endpoint that merely echoes its input, which proves
  nothing about cross-request state. Confirmed with a SECOND, independent marker before being reported,
  the identical retest discipline `modules/dast/active/nosqli.sh`'s own boolean technique already
  applies, so a one-off coincidence (an echo endpoint, request-id logging) cannot fire it alone.

CWE-1321 ("Improper Filtering of Special Elements") is MITRE's dedicated id for this class, distinct
from the generic injection CWEs sibling probes use; OWASP mapping stays A03:2021, the same uniform
choice every §7.3 injection check in this catalog makes. `tests/suites/dast-protopollution.sh` (50
assertions, registered) is the proof, including a mutation-tested case that isolates the baseline-noise
skip specifically (an endpoint whose benign baseline already matches ONE signature while the pollute
value 500s with a DIFFERENT one and the control is clean - a shape that would look like a real
differential if the baseline check alone were removed, even though the redundant control comparison
also guards it) and a case proving a same-request-only echo is not mistaken for cross-request
contamination.
**DAST-24 (`active/hosthdr.sh`) has also landed**, docs/DESIGN.md §7.3's "Host-header injection"
bullet - spoof `Host`/`X-Forwarded-Host` and flag reflection into the response body or into a
redirect's `Location` authority.  It is the first tier-4 probe that does NOT build on
`active/inject_engine.sh`: the check varies a request HEADER on an endpoint the crawler already
inventoried, not a discovered parameter, so it reuses `passive/cors.sh`'s own
candidate-list/dedupe/one-request-per-route shape instead.  It ships
`modules/dast/active/hosthdr_engine.sh` (the sentinel, a duplicate - not a shared call, since
`openredirect.sh` is a phase script with no engine-only file to source - of `openredirect.sh`'s own
proven URL-authority parser for the `Location` sink, a plain-substring body-reflection sink, and
finding emission) and `modules/dast/active/hosthdr.sh` (the phase script).  Two check ids,
`DAST-HOSTHDR-REFLECTED_BODY-01` and `DAST-HOSTHDR-REFLECTED_LOCATION-01`, one per SINK rather than per
header technique - the DAST location profile's `loc_param_name` already carries `Host` or
`X-Forwarded-Host`, exactly as `cors.sh` carries `Origin`, so the technique needs no id of its own,
while the sink does (the same argument `openredirect.sh`'s header/meta split makes).  Only GET/HEAD
endpoints are probed and no form is ever submitted; confirming §7.3's own "reset-poisoning" sink would
need a POST to a real password-reset endpoint and, live, a real outbound email, so that is a stated,
deliberate gap (the same boundary DAST-03's declined "live" enumeration probe draws) and the
body-reflection check is its documented substitute, since a poisoned reset link built from the Host
header shares the identical root cause.  `tests/suites/dast-hosthdr.sh` (49 assertions, registered) is
the proof, including a mutation-pinned case for the authority-vs-substring distinction on the
`Location` sink.
The one thing worth carrying up here from DAST-15's landing note: **that probe measures ESCAPING, not
reflection.**  Almost every parameter on a real application reflects something, so a probe that
flagged reflection alone is a false-positive generator - and the escaped case is the half that fails
in the direction that reads as a pass, which is why every context case in `tests/suites/dast-xss.sh`
is a PAIR (the same marker into the same template, once escaped and once raw) rather than a single
positive.
DAST-16 is bounded time-based OS command injection (`DAST-INJ-CMDI_TIME-01`, CWE-78): it reuses
DAST-14's `inject_engine.sh` and time-based mechanism, adds
`modules/dast/payloads/cmdi-time-payloads.txt`, and clamps the injected sleep into 1..10s BEFORE
substitution so a probe can never become a DoS - the bound is load-bearing and applied, not advisory.
`tests/suites/dast-cmdi.sh` (registered) proves it.
**DAST-18 measures EVALUATION, not reflection, and the payload set is built so the two cannot be
confused by accident.**
Each of its four payloads (`modules/dast/payloads/ssti-expressions.txt`, one per engine family:
`{{...}}` Jinja2/Twig/Nunjucks, `${...}` FreeMarker/JSP-EL/SpEL/Mako, `<%= ... %>` ERB/EJS/ASP,
`{...}` Smarty) is a single multiplication flanked by the literal sentinel `sstiqzx`, and the
signature is that sentinel wrapped around the PRODUCT.
**The invariant the whole check rests on is that the digit `8` occurs in every signature and in no
payload**, so no delete, reorder, re-encode or partial strip of the bytes that were sent can
manufacture the result - only arithmetic can; `tests/suites/dast-ssti.sh` re-derives that from the
shipped file row by row rather than trusting the comment.
Two further things there are easy to get backwards, both measured by mutation: **the product is
deliberately kept under 1000**, because FreeMarker and every other locale-formatting engine groups
from four digits up, so a plain-digit signature for `9007*8117` would MISS the family it was aimed at
and a miss reads as a clean result; and **the first confirmed family wins per parameter**, asserted by
COMPARING request counts (a confirming endpoint costs 2 requests, a non-confirming one costs 5), which
is what distinguishes "stopped early on a hit" from both "sent everything anyway" and the opposite
defect of stopping early on a MISS.
Its four check ids exist for the same reason SQLi's three do - the DAST location profile names no
engine, so one id would collide a Jinja2 and a FreeMarker hit on one parameter onto a single
fingerprint.
It needed NO edit to `modules/dast/engine.sh`: the `'active/ssti.sh:active'` row has been in
`_DAST_PHASES` since DAST-02, so landing the script alone flips the phase from `absent` to `ran`.

DAST-29 created a THIRD such shared registry, `modules/dast/checks.rules`, for the tier-5 phases
whose scripts sit at the top level of `modules/dast/`; DAST-28 has already appended its two
`DAST-RATE-*` records to it, and DAST-27 has appended its own `DAST-GQL-INTROSPECTION-01` record the
same way - a conflict in it is resolved by keeping both blocks, never by choosing a side.
DAST-30 is NOT one of them despite being a tier-5 ticket: its script sits under
`modules/dast/passive/`, so its checks are registered in that directory - today in its own
`modules/dast/passive/checks-transport.rules`, per tension 29's split.
`docs/STEP5-DAST-PLAN.md`'s own per-ticket status table records every one of DAST-01 through DAST-36 as
landed; that table, not this sentence, is the authority if this is ever in doubt.
**Step 5 is therefore complete.**
Steps 8 (`--paranoid` / `tools/run-in-netns.sh`) and 9 (optional engine adapters) have also landed, out
of sequence - see their own sections below.

**A new surface outside `docs/DESIGN.md` §13's ten steps - network/host scanning (`modules/network/`,
the `NET` check-id prefix) - is now COMPLETE, out of sequence with everything below it.** It ships
`scan.sh network --target NAME`: declared-listener reachability, banner/TLS/HTTP service and version
identification, and transport posture, over an operator-declared listener set only - never a port
sweep or host discovery, gated by the identical `lib/http.sh` chokepoint and ceilings `dast` uses. See
[`network.md`](network.md) for the full landing detail (NET-01 through NET-12); its own mirror lives
in `docs/FOUNDATION.md`'s "Where the build currently stands".

**A second new surface outside `docs/DESIGN.md` §13's ten steps - built-container-image scanning
(`modules/image/`, the `IMAGE` check-id prefix) - is also now COMPLETE.** `data/scoursh-image-scan-
design/report.md` §5.3 staged it IMG-01 through IMG-14; every ticket in that list has landed,
including IMG-14 (correlating `IMAGE-*` built-artifact findings with `IAC-DOCKER-*` Dockerfile-source
findings via `rules/derived.rules`). It ships `scan.sh image --image ID [--source PATH]`: offline
enumeration and CVE matching of installed apk, dpkg, and rpm packages plus in-image language
dependencies (npm/RubyGems/Composer/PyPI/Maven/Go, reusing `modules/sca/`'s tree-walkers) against a
`docker save` tarball or OCI image-layout directory the operator supplies - never a registry pull,
the same offline-database model SCA already lives in. Config-blob checks (effective runtime user,
exposed ports, mutable base-image reference) run on every opened image regardless of distro. See
[`image.md`](image.md) for the full landing detail; its own mirror lives
in `docs/FOUNDATION.md`'s "Where the build currently stands".

**`rules/derived.rules` now seeds `COMPOSITE-TOKEN-HIJACK` (findings F5/F20, closed), now that all
three of its `requires` contributors exist**: `CLOUD-APPSYNC-API_KEY_LONG_EXPIRY-01` (§8.5, CLOUD-23),
`DAST-LEAK-JS_CONFIG-01` (§7.1, DAST-10) and `DAST-GQL-INTROSPECTION-01` (§7.4, DAST-27), correlated on
`target`. `docs/FOUNDATION.md`'s "Known follow-ups" carries the closure detail and, immediately after
it, a new open finding (F21) this seeding work surfaced: the AppSync contributor's own script never
sets `endpoint_hosts`, so its finding cannot attribute to a `target` in a real run today - the composite
fires correctly against real contributor ids in `tests/suites/state-diff.sh`, which sets it directly,
but not yet against a real `scan.sh cloud` run's own AppSync findings.
**Step 6 (Cloud) is COMPLETE for the live-checks half.** `modules/cloud/` ships
`lib/awscli.sh`'s `aws_ro` chokepoint (response cache, `--profile`/`--region` plumbing,
`aws_ro_account_id_set`, pagination, and the outcome vocabulary that stops an `AccessDenied` reading as
an empty account), `modules/cloud/aws/{run.sh,engine.sh,regions.sh}` (the `scan_dispatch cloud` entry
point, the authorization record, single-account region iteration, and `--assume-role` multi-account
iteration), and all 30 `docs/DESIGN.md` §8.1 services (`modules/cloud/aws/live/*.sh`, CLOUD-05 through
CLOUD-34) - 112 checks total, CIS AWS Foundations Benchmark v3.0.0 and OWASP mapped.
`modules/cloud/aws/live/s3.sh` (CLOUD-05) was the first service script and the vertical slice that
proved the whole cloud chain end to end - the template every later service script followed - and was
also the first `aws_ro` call site `tests/lint-aws-readonly.sh` actually enforces: that lint reported "0
aws_ro call sites" before it landed. `modules/cloud/aws/live/cognito.sh` (CLOUD-20) is the first
service to reach a THIRD API namespace (`cognito-idp`/`cognito-identity` for the resources themselves,
then `iam` to inspect an identity pool's UNAUTHENTICATED role, which `docs/DESIGN.md` §8.3 requires be
"its own high-severity finding, not a note") and deliberately carries NO `cis` value at all - CIS AWS
Foundations Benchmark v3.0.0 has no Cognito section, and citing 1.8/1.10 against an application's
END-USER pool is exactly the misattribution `docs/CIS-MAPPINGS.md` §5 item 5 forbids; an honest absence
beats an invented control id. Every AWS call goes through `aws_ro`, which refuses anything that is not
read-only; access-denied, opted-out, or throttled services are recorded as a coverage reduction, never
folded into a clean pass. See `docs/STEP6-CLOUD-PLAN.md`'s "Landed tickets" section for the full
per-ticket account.
**The `posture/` phase (docs/DESIGN.md §8.7's SSO/edge/session drift checks, POSTURE-02 through
POSTURE-04) has not landed - only its config schema (`config/posture.conf.example`, POSTURE-01) has -
so a posture-phase run today is a declared skip.** This is the one part of step 6 still outstanding.
**Step 7 (persistent run state, `state/` plus `diff`) is complete.**
**Step 10 (SARIF plus the compliance report) is now complete in full**: Track A (the SARIF emitter) is
complete, and Track B (the compliance-mapping report) has landed all four tickets - COMPLIANCE-01/02
(the OWASP half), COMPLIANCE-03 (`data/cis-mappings`: the format, the table, and its refresh
procedure), and COMPLIANCE-04 (the CIS report view itself, unblocked once step 6 supplied its first
`cis`-carrying finding).
All three of steps 6/7/10 have a written sub-ticket plan - `docs/STEP6-CLOUD-PLAN.md`,
`docs/STEP7-STATE-PLAN.md`, and step 10's `docs/STEP10-SARIF-PLAN.md` (SARIF-01..06 plus
COMPLIANCE-01..04) - and step 7 and all of step 10 landed ahead of step 6 finishing, per
`docs/STEP7-STATE-PLAN.md`'s stated priority order among the three (step 7 first, then step 10, then
step 6 last).
**Read `docs/STEP10-SARIF-PLAN.md` before treating step 10's queue position as a dependency**: it
establishes, against the tree, that step 10 is three deliverables rather than one - the SARIF emitter
needed neither step 6 nor step 7, the compliance report's OWASP half is unblocked too and so was
COMPLIANCE-03 (the CIS table, as distinct from the CIS report view), and the `--fail-on` CI gate that
`docs/DESIGN.md` §13 item 10 bundles with them shipped back at step 3 and carries no ticket at all.
Only COMPLIANCE-04 needed step 6 at all, and only for its FIRST `cis`-carrying finding - not for step 6
to finish.
**Track A of step 10 (the SARIF emitter, SARIF-01 through SARIF-06) is complete**, including its own
documentation ticket - see the SARIF-01 through SARIF-06 landing paragraphs below.
**Track B is now complete too: COMPLIANCE-01 through COMPLIANCE-04 have all landed** - see those
landing paragraphs below, after SARIF-06's.

**Step 7 (persistent run state) is complete: STATE-01 through STATE-08 have all landed**, matching
`docs/STEP7-STATE-PLAN.md`'s own "Status" line.
`lib/state.sh` ships the frozen `state/<run-id>.json` schema (tension 12: `fp_schema`,
`tool_version`, `run_id`, `completed_at`, `scan_root_id`, `covered_checks`, `findings`), a writer
(`state_set_run`/`state_add_covered`/`state_add_history_boundary`/`state_add_finding`, then
`state_write`) that persists write-then-rename and prunes to a retain count (default 30, mirroring
`rules/RULE-FORMAT.md` §9.6.1's `state-retain-runs`), and a loader (`state_load_file`/
`state_load_latest`) that treats a missing or unparsable state file as "no prior state" while
REJECTING a structurally malformed record outright.
`lib/diff.sh` wires the classification engine (tension 12's four-row `new`/`recurring`/`fixed`/
`unknown` table and both its guards, plus tension 13's `SAST-HIST-*` boundary refinement and tension
6's composite rule) against real state for the first time, and is what `scan.sh diff`'s report delta
runs on.
`tests/suites/{state,state-coverage,state-classify,state-history-classify,state-diff,
state-baseline}.sh` exercise all of it.
**`_scan_stateful_command_built` (`scan.sh`) now returns true for both `diff` and `report`** -
`diff` is wired to real state, and `report --from` (regenerating `report.md`/`report.html`/
`report.sarif`/`report-audit.html` from a prior run's own `findings.fields` and `meta/`, with no
rescan and no reclassification) has since landed too, independently of step 7's `state/` - it copies
`run.json` forward byte-for-byte rather than reclassifying anything.
**The `account-region` coverage-scope kind now has a real producer**: `modules/cloud/aws/live/s3.sh`
(CLOUD-05, step 6 above) was the first check to emit one, and every landed cloud service script does
so today, so the state suites' `account-region` cases exercise both the schema-only fixture path and a
real round-tripped cloud finding.
`docs/STEP7-STATE-PLAN.md`'s own per-ticket status table is the authority for the STATE-01 through
STATE-08 landing detail if this paragraph is ever in doubt.

**Step 10's first ticket, SARIF-01, has also landed**: `lib/findings.sh` gained
`_finding_default_logical`, called from `finding_emit` immediately before the fingerprint is computed,
which populates `logical_kind`/`logical_fqn` from the profile's own `loc_*` fields for `path`/`history`
(`kind=file`, `fqn=<loc_path>:<loc_line>`), `dast` (`kind=endpoint`,
`fqn=<loc_target>:<loc_method> <loc_path_template>#<loc_param_name>`, tension 22's shape verbatim),
`cloud` (`kind=resource`, `fqn=<loc_resource_key>`) and `posture` (`kind=control`,
`fqn=<loc_control_id>`) - the two emitter groups (SAST, DAST) and the two not-yet-built modules
(cloud, posture) tension 22's own "empty on every module" finding named.
`sca` and `derived` are untouched, since `modules/sca/` and the composite path already set their own
identity before `finding_emit` runs, and the function is a no-op wherever `logical_kind` is already
non-empty.
`logical_kind`/`logical_fqn` are absent from `_fp_components_for` for every profile, so no fingerprint
moves; `tests/suites/findings.sh` proves it by recomputing `finding_fingerprint` after the default
runs and asserting it against the value `finding_emit` already wrote, for every profile, plus a
single run emitting five profiles at once asserting none is left with an empty `logical_kind` - the
reading a per-module setter (rather than this one control point in `finding_emit`) fails under.
SARIF-02 (the generated location artifact writer) is now unblocked.

**SARIF-02 has also landed**: `report_locations` (`lib/report.sh`) writes
`reports/<run>/locations/<module>.txt` - one line per finding whose profile carries no usable real
file, keyed on the finding's own `logical_fqn` - called unconditionally from `report_all` (never
gated on `--format sarif`) before `findings_write_jsonl`/`findings_write_json`/`report_md`/
`report_html`, so every one of those emitters sees the write-back it makes. It rewrites
`findings.fields` in place, the `findings_mark_suppressed` read-decode-mutate-reencode-rewrite
shape: case 4 (`dast`, `cloud`, `posture`, `derived`) always gets a line; case 3 (`SAST-HIST-*`)
gets one only when a real filesystem test against the scan root shows `loc_path` no longer
resolves, and that fallback line carries `loc_blob_sha` and `commit` so a reader can `git show` it;
case 1 (a real working-tree file) and case 2 (`sca`, whose own `path` field already names a real
lockfile) are untouched. The assigned line number is written back onto `loc_line` - the field
SARIF-04's own mapping table already sends to `region.startLine` - so that ticket needs no
per-case location logic of its own. Ordering is exactly `findings.fields`'s own
`(module, check_id, fingerprint)` order under `LC_ALL=C`, undisturbed by `derive_findings`' later
re-sort, so two runs over one fixture assign the same line to the same finding and produce
byte-identical location files. `SCOURSH_SCAN_ROOT_PATH` is a new variable `scan.sh` exports
alongside `SCOURSH_SCAN_ROOT_ID`/`SCOURSH_PATH_ROOT` for `sast`/`sca`/`iac`/`all` - the one absolute
path the case-3 filesystem test needs; unset is treated as "cannot resolve", never as "resolves",
the fabrication-avoiding default tension 22 requires. `tests/suites/sarif-locations.sh` (33
assertions) is the proof, including a real git-repo fixture for case 3 (one committed-and-deleted
blob, one committed-and-still-present blob) and two independent runs over one fixture proving
byte-identical output.
**`report_all` runs more than once per run directory** - `scan.sh all` calls `sast`/`sca`/`iac`
(and `dast`, with `--target`)'s own `run.sh` in sequence, and each independently calls
`findings_merge` (rebuilding `findings.fields` from every shard emitted so far) then `report_all`
- so `report_locations` sees an earlier pass's findings again on every later call.  Reproduced with
a real `scan.sh all --history` subprocess (three `report_all` calls landed 4 lines in
`locations/sast.txt` for 2 real history findings) before the fix: it now truncates a module's
artifact file the first time a given CALL touches it, making every call a full, idempotent
regeneration from the current snapshot - `findings_write_jsonl`/`report_md`/`report_html`'s own
truncate-then-rebuild discipline - rather than an unbounded append, and the same real subprocess
now lands exactly 2. SARIF-03 is now unblocked.

**SARIF-03 has also landed**: `report_sarif` (`lib/report.sh` section 5a) writes
`reports/<run>/report.sarif` - `$schema`/`version: "2.1.0"`, `runs[0].tool.driver`
(`name`/`version`/`informationUri`), `runs[0].tool.driver.rules[]`, `runs[0].artifacts[]`,
`runs[0].invocations[0]`, and `runs[0].results: []` (SARIF-04's own). `report_all` now selects it like
every other `--format` value, replacing the stand-in comment. `rules[]` is tension 22's "the full
loaded check registry, keyed by `check_id`": `_sarif_build_registry` calls `checks_registry_load`
(`lib/checks.sh`, now sourced by `lib/report.sh`) across `sast`/`sca`/`iac`/`dast`/`cloud` and
accumulates every record into one map, so a check with no finding this run still gets a
`reportingDescriptor`. **The ticket's own named trap - three id families a finding can carry with no
`*.rules` record (SCA ids and `<engine>:...` adapter ids; **current-status note, updated 2026-09-21:**
`rules/derived.rules` now seeds its shipped composites) - is closed by unioning the registry ids with this
run's own DISTINCT finding `check_id`s**: an id with no registry record gets a descriptor synthesised
from a finding of that id (`id`, `name` from `title`, `help.text` from `remediation`,
`defaultConfiguration.level` from `base_severity`) and `properties.descriptorSource: "synthesised"`; a
registry-backed descriptor never carries that property - proven against a finding that deliberately
disagrees with its own record on every shared field, so the record winning is observable rather than
assumed. A registry-backed descriptor additionally carries `properties.ruleDigest`
(`records_digest`) and `properties.tags` (`external/cwe/<id>`, `external/owasp/<id>`,
`external/cis/<id>` per non-`none` value), with `help.text`/`helpUri` built from the record's own
`remediation`/`references[]`. `artifacts[]` lists exactly the `locations/<module>.txt` files this
run's `report_locations` actually wrote, never a real source file or SCA lockfile and never an
untouched module. `invocations[0]`'s `executionSuccessful`/`exitCode` read the same
non-empty-`incomplete_reason` signal this file already calls "exactly the exit-5 predicate" - a real
but necessarily incomplete signal at this point, since `scan.sh` sets `SCOURSH_GATE_RESULT` only
after every module's own `report_all` call has already run, so a `--fail-on` gate failure is not yet
distinguishable from a clean run here. `_sarif_build_registry` runs DIRECTLY, never through `$(...)`,
for the identical `die()`-in-a-subshell reason `checks_registry_load`'s own header gives.
Sourcing `lib/checks.sh` from `lib/report.sh` is a real diamond with `modules/dast/engine.sh`'s own
pre-existing edge to it: `tests/suites/dast-methods.sh` (any entry point reaching both a DAST module
and `lib/report.sh`) went from hub sum 17 to 19 against `tests/lint-source-graph.sh`'s cap of 17,
found by the lint itself rather than assumed.  `lib/report.sh`'s own edge to `lib/checks.sh` carries
the standard `# shellcheck source=/dev/null` back-edge cut - the runtime `source` is unaffected, and
cutting is verified lossless for `shellcheck -x` too by checking every entry point that needs
`lib/checks.sh`'s declarations from that specific edge (`tests/suites/report.sh`, `sarif-locations.sh`,
`sarif-rules.sh`) standalone, before and after.
`tests/suites/sarif-rules.sh` (53 assertions) is the proof, including two cases confirmed by mutation
(the full-registry claim, and `descriptorSource` never appearing on a registry-backed descriptor) -
each watched failing under the reading it names before the fix landed.

**SARIF-04 has also landed: `runs[0].results[]`, the per-finding mapping - `report_sarif` now writes a
complete SARIF 2.1.0 document rather than a skeleton with an always-empty `results: []`.**
`docs/STEP10-SARIF-PLAN.md`'s field-by-field mapping table, four-case location table and five-to-four
`level` mapping are the specification, implemented rather than re-derived, in a new `lib/report.sh`
section 5b (`_sarif_result_location`, `_sarif_message_for`, `_sarif_print_one_result`,
`_sarif_print_results`). Every finding is read through `finding_decode`, never a hand-rolled parse of
`findings.fields` - the same discipline every emitter in that file already follows, and what keeps the
SARIF inside the redaction guarantee, since `finding_emit`'s `_finding_secret_backstop` has already run
by the time a shard reaches this reader.
`severity` maps to `result.level` (`_sarif_level_for`, unchanged and reused verbatim from SARIF-03's own
rule-level mapping - one function, two callers) and `base_severity`/`confidence`/`module`/`cvss`/`cell`/
`status`/`first_seen`/`last_seen` land in `result.properties`; `check_id` is `result.ruleId`, joining a
`tool.driver.rules[]` descriptor SARIF-03 already guarantees exists (registry-backed or synthesised)
for every id a finding can carry.
**`security-severity` is deliberately never emitted** - the reason is the one this document's "the
severity trap" section already gives (`cvss_vector_of` takes exposure/auth/sensitive_data/confidence and
none of them is a severity, so a critical and an info finding with identical rubric facts carry the
*same* CVSS score; publishing it as `security-severity` would have GitHub code scanning, which reads
that property and ignores `result.level`, display a severity that contradicts `result.level`, `run.json`,
the HTML report and the `--fail-on` gate).
The four-case location table is implemented by re-running, at emit time, the exact same filesystem test
`report_locations` (SARIF-02) already made when it decided whether to write a case-3 fallback line
(`_locations_history_resolves`) - never a separate marker - so a `path`/resolving-`history` finding
points at its own real `loc_path`/`loc_line`, an `sca` finding points at its own `path` field (never
`loc_path`, which it does not carry, and never a fingerprint component per tension 5/25) with **no
`region` key at all** rather than a fabricated `startLine: 1`, and a non-resolving-`history`/`dast`/
`cloud`/`posture`/`derived` finding points at `report_locations`' own generated
`locations/<module>.txt` artifact with the `loc_line` that ticket already wrote back - so this ticket
needed no line bookkeeping of its own, exactly as SARIF-02's own header promised.
`evidence` goes to `region.snippet.text` when a region exists to attach it to, and is appended to
`message.text` as a continuation when it does not (the `sca` case, which has no region) - the mapping
table's own wording, made concrete.
`suppressed`/`suppressed_by` become `result.suppressions[0]` with `kind: "external"` and a
`justification`, **present only on a genuinely suppressed finding** - never an empty array on a live
one, and never a dropped result on a suppressed one, per tension 22's "the consumer sees the accepted
risk instead of a gap".
**The SCA severity-provenance gap (the ticket's own "honest fix") is recorded rather than guessed
around**: `data/advisories.db` carries no marker distinguishing a genuinely medium-rated advisory from
OSV's no-severity-published fallback (which also defaults to `medium`), so the two are
byte-indistinguishable in the row this run reads - `result.properties.severityProvenance` is therefore
never emitted for *any* SCA finding, and `_sarif_maybe_record_sca_severity_gap` instead writes one
`coverage_reduction` fact into `run.json`, keyed per RUN DIRECTORY (an associative array, not a bare
once-per-process flag, so a `scan.sh all` run recording it once across several `report_sarif` calls
against the same rundir and a test process building many different rundirs in one process both get the
right answer) and only when it could actually matter - a finding whose `base_severity` is exactly
`medium`, the one value both a real advisory and the fallback can produce; a `critical`/`high`/`low` SCA
finding can never be the fallback, so nothing is recorded for it.
`tests/suites/sarif-results.sh` (49 assertions) is the proof: the full field-by-field mapping; the
five-to-four level table including `info` deliberately not collapsing to `none`; all four location
cases plus case 3's resolving and non-resolving halves (a real git-repo fixture, the same shape
`sarif-locations.sh` already established); suppressions present only when true; `security-severity`
absent from the whole document; the SCA gap firing for `medium` and not for `critical`; this ticket's
own two named acceptance criteria - no `result.ruleId` lacking a descriptor across a run emitting five
profiles and both ungoverned id families at once, and a redacted secret (plus the tension-10 hostile-
evidence fixture: a script tag, a raw ANSI byte, a raw newline, invalid UTF-8, a backtick run) staying
redacted and JSON-valid in `report.sarif`.
**Landing this surfaced a latent bug in SARIF-03's own determinism test**, invisible until now because
`results: []` carried nothing for it to disagree on: `sarif-rules.sh`'s two-runs-are-byte-identical
section built its `det2` finding without an intervening `occurrence_reset_all`, so the still-populated
process-global occurrence table from `det1` gave the identical-looking `det2` finding occurrence `1`
instead of `0` - a genuinely different fingerprint the moment `partialFingerprints` made it visible in
`results[]`. Fixed with the `occurrence_reset_all` call every other section in that file already has,
plus normalising `results[]`'s own per-finding `firstSeen`/`lastSeen` (also wall-clock, like the
`invocations[]` timestamp that section already stripped) before comparing.

**SARIF-05 has also landed: `docs/DESIGN.md` §12's "validates JSON/SARIF schema" promise is now real,
both halves.**
`tests/fixtures/sarif/sarif-schema-2.1.0.json` vendors the OASIS SARIF 2.1.0 schema (the errata01
revision, fetched from `docs.oasis-open.org` - the standards body's own hosted copy, and the more
authoritative source in any case, since the `oasis-tcs/sarif-spec` GitHub URL `report_sarif`'s own
`$schema` field cites has since had its default branch renamed away from the path that URL names;
provenance and a refresh procedure are in `tests/fixtures/sarif/README.md`, the same discipline
`docs/VERSIONS-DB.md` §5 already sets for a vendored reference table).
`tests/lib/sarif_validate.py` is a small, purpose-built JSON Schema validator over exactly the
draft-04/07 keywords that one schema uses - **not** a dependency on the `jsonschema` PyPI package, which
is not part of the standard library and is not installed by default even on a host that has `python3`
(measured on this project's own dev host): depending on it would have reintroduced the exact
skip-as-pass failure this ticket exists to close, on nearly every host rather than the rare one, so the
validator keeps the existing "python3 present, or a reported skip" contract as the only condition rather
than adding a second, harder-to-satisfy one underneath it. It also implements tension 22's own
strengthened extra condition as a `--check-locations RUNDIR SCANROOT` mode: every
`results[*].locations[0].physicalLocation.artifactLocation.uri` must be non-empty and resolve to a real
file under the run directory or the scanned tree, checked with `os.path.exists` - never by re-trusting
the emitter's own string, which is the exact gap a schema-only pass cannot close (a syntactically fine
`uri` naming nothing at all is still `type: string`).
`tests/suites/sarif-schema.sh` (14 assertions) is the proof: one fixture run deliberately built rich
rather than minimal - all four location-table cases, both a registry-backed and a synthesised rule
descriptor, a suppressed finding, and the tension-10 hostile-evidence fixture, in a SINGLE document -
because a trivial one-result document validates under any reading, including a validator that does
nothing, so only a rich fixture can prove the validator is doing real work. Four deliberately malformed
copies of that same real document (a missing required `version` key, a property `additionalProperties:
false` forbids, an out-of-enum `level` value, and a `uri` resolving to nothing) are each confirmed still
well-formed JSON and each confirmed rejected - the demonstration that a well-formedness-only check
(`json.load` alone, this project's own pre-SARIF-05 defect) would have passed every one of them, and that
the location condition specifically requires `--check-locations` to catch (schema-only validation still
passes the fourth mutation, by design: nothing about its JSON shape changed).
**The second half fixes a pre-existing defect in `tests/suites/report.sh`**: its `python3`-absent branch
called `_t_ok 'python3 unavailable, JSON schema validation skipped'`, so a host with no `python3` had
JSON validation reported as a PASS when it never ran - the exact shape this file's own standing rule
forbids ("a skipped or unrun suite is NEVER reported as a pass"). It now prints a loud
`NOTICE ... This is a SKIP, not a pass.` and records nothing, matching the convention
`tests/suites/dast-tls.sh`, `tests/suites/netns.sh` and `tests/suites/paranoid.sh` already use for the
identical shape. Verified both ways: with `python3` on `PATH`, the suite's real assertion count is
unchanged (93 passed); with a `PATH` built to contain every other tool the suite needs but no `python3`
anywhere on it, the suite still exits 0, prints both `NOTICE` lines, and its passed-count is honestly
lower (89) rather than inflated by the removed fake pass.

**SARIF-06 has also landed, completing Track A of step 10.**
Documentation only, per its own row in `docs/STEP10-SARIF-PLAN.md`: a new "SARIF output" section in
`docs/USAGE.md` documents `report.sarif` for an operator - what the document carries, what it
deliberately never carries (`security-severity` and why, `codeFlows`/`fixes[]`/`result.rank` and the
rest of tension 22's out-of-scope list), the four-case location model, and how `partialFingerprints`
lets a consumer track a finding across runs while `status` stays `"new"` and `suppressions[]` stays
empty until step 7 lands. It replaced every place in the tree that still said no SARIF writer exists,
found by searching rather than trusting any single list, per this ticket's own instructions: three
were the plan's own named list (`README.md`'s "Known gaps" entry, `docs/USAGE.md`'s `--format` flag
table row, and `docs/USAGE.md`'s `--format`/`formats` writeup), and four more turned up on search -
this same "does not exist yet" phrase here and in `docs/FOUNDATION.md`'s tension 9 entry (both
corrected in the same change as this paragraph), and `ROADMAP.md`'s "Not yet started"/"Known defects"
entries for `--format sarif`'s previously-empty `results[]`. `docs/USAGE.md`'s `formats` config-key row
was also corrected from `inert` to `live`, a pre-existing staleness independent of SARIF that fell
under this ticket's own "correcting the stale `--format` prose" mandate. Two stale mentions were found
and deliberately left alone, reported as findings rather than fixed, since this ticket's scope is
documentation only: `lib/report.sh` and `lib/findings.sh` each carry one source comment still reading
"a SARIF emitter that does not exist yet", and `tests/suites/scan.sh`'s `--format sarif` test case
carries a stale description and asserts nothing about `report.sarif` itself. (Re-checked 2026-09-24:
`lib/report.sh`'s comment is gone; the `lib/findings.sh` comment and the `tests/suites/scan.sh` case
description still say it.)

**COMPLIANCE-01 and COMPLIANCE-02 (`docs/STEP10-SARIF-PLAN.md` Track B's unblocked OWASP half) have
now landed, and so has COMPLIANCE-03 (the CIS half's own unblocked ticket) and COMPLIANCE-04 (the CIS
report view itself, once step 6 supplied its first `cis`-carrying finding) - Track B is complete.**
COMPLIANCE-01 is `data/owasp-categories.conf` (§9.6.6, a new record schema, additive per §14's second
worked example - no `format_version` bump), a vendored table mapping each OWASP Top 10 2021 id to its
published category name, read from disk exactly as `data/severity-rubric.conf` is rather than compiled
into a `case`. `lib/report.sh`'s `owasp_category_label`/`owasp_category_known` are the expansion: `none`
is a fixed literal ("Not categorised"), never a table lookup; an id the table has no row for (a
different edition's id, or one this table has simply never been given a row for) renders as the bare id
plus a visible reason, never blank, never invented. That degradation path is exercised by real, already
-shipped data: several `modules/iac/*.rules` packs (`cloudformation.rules`, `docker-compose.rules`,
`dockerfile.rules`, `helm.rules`, ...) carry `owasp: A0N:2025` values, an edition this table does not
cover, so the compliance view already renders real `unknown` ids on an ordinary `scan.sh iac` run rather
than only a synthetic test fixture.
COMPLIANCE-02 is the OWASP compliance view itself: `report.md` gains a new "OWASP Top 10 compliance"
section (it had none before), and `report.html` gains an equivalent `#owasp-compliance` section plus a
`label` column on the pre-existing `_RPT_OWASP` count table (kept, per the ticket's own instruction,
not replaced). Both **group the findings themselves** by category, not merely count them. Per-category
status is one of five, computed from `meta/checks_run` and `meta/skipped_checks` (already written by the
tension-15 filter chain, `lib/checks.sh:checks_record_run_selection`) against the full loaded check
registry (`lib/report.sh`'s new `_report_owasp_registry_load`, the identical `checks_registry_load`
sweep `_sarif_build_registry`/`_report_coverage_registry_load` already do) - never a per-category tier
hardcoded from `docs/DESIGN.md` Appendix B's own prose, which the A04 case above already proves would be
wrong the moment the registry moves (Appendix B says A04 is "not covered - inherent, design category";
DAST-28 seeded two real `DAST-RATE-*` checks under `A04:2021` afterward, so a hardcoded tier would read
as correct against the design doc and false against the shipped registry). The five states: `findings`
(grouped, linking into the existing per-finding anchors rather than re-rendering evidence a second
time), `clean` (a registry check for this category ran and found nothing), `out_of_scope` (no check
anywhere in this build targets it), `filtered` (a registry check exists but every one was excluded from
THIS run by `--profile-scan`/`--intensity`/`--allow-intrusive`), and `not_run` (a registry check exists,
none ran, and none of the above explains why - a fourth, honestly-named bucket this ticket added beyond
the three the plan named, for the same reason `report-audit.html`'s own "unaccounted" bucket exists:
silence here would read as "assessed and clean"). Appendix B's own one-line coverage summary is quoted
verbatim in both formats, attributed as the tool's documented design-level claim, explicitly distinct
from the per-run measured table beneath it. `tests/suites/report.sh` (27 new assertions: direct
label-expansion cases for `known`/`none`/`unknown`, plus an end-to-end section against
`tests/fixtures/checks-registry` - not the real, growing catalog - proving all three run-level buckets
plus the fourth against KNOWN registry contents) and `tests/suites/records.sh` (the new schema's path
mapping and id-form validation) are the proof.

**COMPLIANCE-03 (`data/cis-mappings`: the format, the vendored table, and its refresh procedure) has
also landed - the CIS half's own unblocked ticket, separable from COMPLIANCE-04 for exactly the reason
`docs/STEP10-SARIF-PLAN.md`'s own row gives: it lands the format and the table and renders nothing.**
`rules/RULE-FORMAT.md` §9.6.7 is the schema (a new record schema at a new path, additive per §14's
second worked example - no `format_version` bump): `id` (the benchmark's own dotted-decimal control
number, `^[0-9]+(\.[0-9]+)+$`), `title` (the published short title, and the ONLY other value field -
the schema has nowhere to put the benchmark's copyrighted rationale/audit/remediation prose even by
accident), and `benchmark`/`benchmark-version`/`format-version`, meaningful only on the first record,
the identical convention `format-version` already uses in §9.6.5/§9.6.6.
**The table is an id -> label REFERENCE table and is never a source of control ids** - the captain's D4
decision (`docs/STEP10-SARIF-PLAN.md`'s own COMPLIANCE-03 row, and the linked cloud-plan report's D4
section): a check's `cis` field is authored on the check record itself, exactly as `docs/STEP6-CLOUD-PLAN.md`
already told every per-service ticket, and nothing in `lib/`/`modules/`/`scan.sh` may treat a lookup
against this file as validating or supplying an id in either direction.
`data/cis-mappings` itself ships 34 controls for **CIS AWS Foundations Benchmark v3.0.0** (the version
D4 fixed), covering the v1(CIS-core) service scope (IAM, S3, EC2/VPC) plus the logging/monitoring
controls those services' own checks cite (CloudTrail, AWS Config, KMS, EFS, RDS) - a SEED, not the whole
benchmark, `docs/DESIGN.md` §3's own phrase for the identical reason. The ids and titles are
cross-referenced against AWS Security Hub's own public CIS v3.0.0 control-id mapping
(`https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html`), which
republishes CIS control numbers alongside its own control titles as part of its own standards
documentation - never against the licensed benchmark PDF's copyrighted prose, which the schema has no
field for regardless. Section 4 (the CloudWatch metric-filter/alarm controls) is a **stated, documented
gap**, not a guess: Security Hub's own mapping marks every one of those controls "Not supported - manual
check" for v3.0.0 and does not publish their v3.0.0 numbers, so this file cannot cite them without the
source PDF in hand.
`docs/CIS-MAPPINGS.md` is the new normative document, mirroring `docs/VERSIONS-DB.md`'s shape exactly:
why the file exists and is an id -> label table rather than an id source, the schema, what is currently
seeded versus a stated gap, and - the part the ticket's own acceptance criteria required - a documented
refresh procedure. Unlike `data/versions.db`'s `banner` namespace (machine-refreshed from OSV.dev by
`tools/vendor-engines.sh advisories banner`), this file's refresh is a **hand-transcription action**:
CIS publishes no API or bulk export of its control ids and titles, so `tools/vendor-engines.sh` gains no
new registry entry for it, and none should be added that scrapes the benchmark PDF - that would risk
reproducing more than the id and title, which is exactly the copyright boundary D4 draws.
`lib/report.sh` gains `cis_mappings_load`/`cis_control_label`/`cis_control_known`/`cis_benchmark_name`/
`cis_benchmark_version`, the identical `owasp_categories_load`/`owasp_category_label`/
`owasp_category_known` shape one section above - including the identical degrade-visibly contract (an
id with no row renders as the bare id plus a fixed reason, never blank, never invented) - except there is
no `none` sentinel: `cis` carries no fixed "not applicable" literal the way `owasp` does, it is simply
absent from a record that cites no CIS control. **None of these functions is called from `report_all`,
`report_md`, or `report_html`** - that is COMPLIANCE-04's job, blocked on `modules/cloud/` existing so
there is a real `cis`-carrying finding to build and test a report section against. Landing the lookup
now, unwired, is the identical shape COMPLIANCE-01 landed in ahead of COMPLIANCE-02.
`tests/suites/records.sh` (the new schema's path mapping, id-form validation, and required-field
checks) and `tests/suites/report.sh` (known/unknown label expansion, the benchmark name/version
accessors, and an explicit id-uniqueness/parses-cleanly assertion against the real shipped file) are the
proof; `tests/lint-rules.sh`'s repository sweep gained one literal-basename match (`data/cis-mappings`
has no extension, unlike every other schema's path, and unlike its machine-generated `data/` siblings
`versions.db`/`advisories.db`, which must NOT be swept - they are TSV, not records) so the shipped file
is linted on every run rather than only exercised by its own test suite.

**COMPLIANCE-04 (the CIS compliance view in `report.md` and `report.html`) has now landed, completing
Track B and step 10 in full.** It was blocked on step 6 supplying its first `cis`-carrying finding, and
unblocked the moment `modules/cloud/aws/live/s3.sh` (CLOUD-05) merged - exactly as `docs/STEP10-SARIF-PLAN.md`'s
own COMPLIANCE-04 row predicted ("one landed cloud check is enough to build and test against").
It mirrors COMPLIANCE-02's OWASP view exactly in shape: `lib/report.sh` gains a new section 1c
(`_report_cis_registry_load`/`_report_cis_state`/`_cis_bucket`/`_cis_render_order`, plus `_RPT_CIS`),
the CIS twin of section 1a's OWASP mechanics, and `_md_cis_compliance`/`_html_cis_compliance` (called
from `report_md`/`report_html` right after their OWASP siblings) are the CIS twins of
`_md_owasp_compliance`/`_html_owasp_compliance`. `cis_mappings_load` (COMPLIANCE-03) gained one small,
additive extension for this: `_CIS_ORDER`, an indexed array preserving the table's ON-DISK record order,
because a `cis` id is dotted-decimal and **not zero-padded** (`1.10` sorts lexically before `1.2`) -
`_owasp_render_order`'s own `LC_ALL=C` sort is correct only because every OWASP id IS zero-padded, and
reusing it here would render the benchmark's own numbering out of order.
**`cis` is `optional, repeatable` where `owasp` is `required, single`** (`rules/RULE-FORMAT.md`
§9.1/§9.5), which is the one structural difference from COMPLIANCE-02's shape rather than a straight
template copy: there is no `none`-mapped tail section (a finding with no `cis` value simply belongs to
no control group - the ordinary case for nearly every SAST/SCA/IaC/DAST check in this build, which have
nothing to do with an AWS benchmark), and the check-id-to-control registry map is a NEWLINE-JOINED LIST
per check rather than one scalar, since one check may cite several controls.
The ticket's own mandatory honesty split adds a **fourth** bucket beyond OWASP's `findings`/`clean`/
`out_of_scope` (plus the fourth, `not_run`, COMPLIANCE-02 already added): **`not_applicable`** - "this
control's check(s) ran but found no matching resource in the scanned account" - a fact only a cloud/
posture check can produce, so OWASP's per-category view has no equivalent of it. It is read from
`meta/coverage_reduction`, recognising BOTH the bracketed `checks=[A B C]` shape
`_report_coverage_state` already reads for other modules AND the singular, unbracketed `check=<id>`
shape `modules/cloud/aws/live/s3.sh`'s own per-account roll-up (`_s3_record_coverage`) actually emits -
proven against that exact shape rather than an invented one, since a check named that way is, by that
function's own construction, never also in `checks_run`. `filtered` (excluded by
`--profile-scan`/`--intensity`) is kept for shape parity with OWASP even though the ticket named only
three mandatory states.
`tests/suites/report.sh`'s COMPLIANCE-04 case adds a fifth fixture registry,
`tests/fixtures/checks-registry/modules/cloud/aws/live/checks.rules` (registered in
`tests/lint-rules.sh`'s `fixture_schema_for`, sibling to the existing DAST one), whose `cis:` values are
**real** CIS AWS Foundations Benchmark v3.0.0 ids from the shipped `data/cis-mappings` table - proving
real labels and the real benchmark version render, not only the degrade-visibly path an unknown id
already covered under COMPLIANCE-03 - while its check ids are entirely fixture-only, per the DAST
fixture's own E019 warning. One run demonstrates all five states distinctly: 2.1.4 (a live finding),
2.1.1 (clean), 1.6 (not applicable, via the s3.sh-shaped `coverage_reduction`), 1.8 (filtered), and 1.5
(out of scope - no fixture check cites it). `README.md` and `ROADMAP.md` are updated in the same change
to say the compliance report (both halves) is complete, per this ticket's own "Carries its own operator
documentation" row.

**STATE-02 (per-(check, cell) coverage recording, and persist-on-every-run wiring) has also landed**,
for the same "its own scope does not need the `account-region` producer" reason STATE-01 was authorised
ahead of step 6.
A (check, cell) pair enters `covered_checks` **only on completion**, never at selection: every module
that already emits findings (SAST, `SAST-HIST-*`, IaC, SCA, DAST) records its coverage on the line
immediately after its own scan-tree/walk call RETURNS, which under `set -Eeuo pipefail` is reached only
on success - so a check merely enumerated/selected but never completed (a profile/intensity filter drop,
a missing dependency such as SCA's `data/advisories.db`, an engine failure, a circuit-breaker trip) is
never marked covered.
`modules/sast/engine.sh` gained `sast_record_coverage`, reused unchanged by `modules/iac/run.sh` exactly
as `sast_index_checks`/`sast_evaluate_gate` already are; `modules/sast/history.sh` records every
`SAST-HIST-*` check plus its `history_boundary` block once the whole bounded blob walk finishes;
`modules/sca/run.sh` records its six fixed check ids with a stable hash of the check id itself as
`rule_digest` (SCA ships no `*.rules` record to hash, and `lib/state.sh`'s own loader rejects an empty
`rule_digest` as malformed - measured while building this ticket); `modules/dast/run.sh` derives its own
coverage from the run-wide `checks_run` fact (already this repository's "the check finished" signal),
filtered to `DAST-*` ids and sliced to the lines appended since the current target's own phase loop
started, so an earlier module's ids in a `scan.sh all` run can never be misattributed to a DAST target
cell.
`scan.sh` wires `state_reset`/`state_set_run` right after `run_init` and `state_write` at the very end
alongside `report_run_json`; `lib/core.sh`'s existing exit-5 recovery path (`run_json_refresh_incomplete`,
which already re-runs the three report writers on a `die 5`) now also persists `state/<run-id>.json` when
`state_set_run` had already run for this process (`state_run_pending`, the one small, purely additive
accessor added to `lib/state.sh` - nothing in STATE-01's own schema, builder, or loader changed) - so a
run that dies mid-flight still leaves real coverage behind for whatever completed before the abort.
`tests/suites/state-coverage.sh` proves all six of tension 12's non-completion cases (module not
selected, profile/intensity filter dropped, missing dependency, breaker-style abort, a resumed run never
reaching a unit, a run never visiting a cell) as well as the positive completed-pair case for two module
kinds, each naming the reading it fails under - several are built specifically to catch a coverage
recorder that copied `modules/sast/run.sh`'s/`modules/iac/run.sh`'s own PRE-FIX `run_record checks_run
"$id"` placement (which ran BEFORE the scan-tree call) instead of gating on completion the way this
ticket actually does. **That pre-fix placement is history, not current code**: the scoursh-audit-report
ticket's checks_run-semantics fix (Sharp edges, above) moved `meta/checks_run` itself to record AFTER the
walk too, so the illustrative "wrong way" this paragraph warns against is no longer what either file
does - `state_add_covered`/`sast_record_coverage`, the mechanism THIS paragraph is actually about, was
never affected either way, since it was already gated on completion from STATE-02 onward.

**STATE-03 (the classification engine: `new`/`recurring`/`fixed`/`unknown` + `diff_usable`) has also
landed**, for the identical "its own scope does not need the `account-region` producer" reason STATE-01
and STATE-02 were authorised ahead of step 6 - tension 12's frozen JSON shape is one shape regardless of
which module produced a given entry, so a hand-authored `account-region` fixture proves the engine's
guard and coverage logic correctly for that scope kind without a real cloud emitter existing.
It is five pure functions added to `lib/findings.sh`'s own new section 17, immediately after
`classify_derived`'s section 16: `findings_classify_guard` (the two guards - an `fp_schema` mismatch or a
`scan_root_id` mismatch, printing `usable`/`no_prior_state`/`fp_schema_mismatch`/`scan_root_id_mismatch`),
`findings_diff_usable` (that guard reduced to the boolean the gate reads), `findings_classify_present`
(new/recurring for a finding THIS run found), `findings_classify_absent` (fixed/unknown for a PRIOR
finding this run did not, reusing `_pair_covered` - the identical coverage test `classify_derived`'s own
(b2) branch already uses, rather than a second copy), and `findings_rule_digest_changed` (the "rule
changed" report flag, which never itself alters a status).
Like `classify_derived`, none of it sources `lib/state.sh` or touches its arrays - every input is a
plain scalar or a line-oriented file, the same shapes `classify_derived`'s own `COVERED_THIS_RUN` already
established - so there is no new `shellcheck -x` source edge, and this ticket wires into nothing:
`scan_main`, `scan.sh diff`, and the report are byte-for-byte unchanged.
Converting a REAL loaded `state/latest.json` and a real run's findings into these shapes is STATE-06's
job, mirroring the division of labour STATE-05 inherits for `classify_derived`.
A derived finding (JSON `null` cell) is out of scope here; `classify_derived` is unchanged.
`tests/suites/state-classify.sh` proves the plain four-row table with no guard active, both guards and
`findings_diff_usable` in isolation - including that a `scan_root_id` mismatch excludes only
`path-root`-scoped prior findings (leaving `target`/`account-region`/`scope-key` findings classified
normally) and that a run with no path-root coverage at all cannot be invalidated by an unrelated
`scan_root_id` difference - and tension 12's own eight-row fixture matrix in full: the three
module/check/region/target-scoped rows via hand-authored coverage files, and the five scan-root-identity
rows (non-git path collision, nested git repo collision, cwd-independence, two-checkout portability, and
full/shallow/single-branch-clone-of-an-orphan-branch-carrying-repo identity) against REAL directories and
REAL `git` repositories, feeding `scan_root_id_of`/`path_root_cell`'s own live output into the
classification functions.
Several cases deliberately plant a coverage entry a naive/rejected reading would accept, so the guard -
not a coincidental absence - is what is proven to block a false `fixed`; two guard mutations were run
against the suite and watched fail before being reverted, per this project's testing rule.

**STATE-04 (the `SAST-HIST-*` per-finding history boundary refinement, tension 13's second layer) has
also landed.**
It extends `findings_classify_absent` (STATE-03, `lib/findings.sh` section 17) with two new, optional
trailing arguments - `PRIOR_OLDEST_REACHING_COMMIT_TIME` and `THIS_RUN_OLDEST_COMMIT_TIME` - rather than
adding a second function: every non-history caller (IaC, SCA, DAST, working-tree SAST) omits both and is
byte-for-byte unaffected, since the new block only ever runs for a `SAST-HIST-*` check id.
**Layer 1 (STATE-03's (check, cell) coverage test) is unchanged and still runs first**: an uncovered cell
is `unknown` without the new block ever being reached at all.
Only inside an already-covered cell, for the `SAST-HIST-*` family specifically, does the new layer
compare the absent finding's own persisted `oldest_reaching_commit_time` against this run's resolved
`history_boundary.oldest_commit_time` for that check id: at or after it, the blob was inside the range
this run actually walked, so `fixed` stands; before it, this run could not have seen it whatever the
config said, so `fixed` is downgraded to `unknown\thistory_boundary_receded`.
**The boundary is compared as a plain value beside the cell, and is deliberately never folded into the
cell string** - tension 13's own named trap: a boundary-in-cell reading makes two runs with different
(ordinary, rolling) boundaries describe two different cells, so layer 1's own coverage test fails and
every prior history finding reads `unknown` forever.
`tests/suites/state-history-classify.sh` proves this both by direct assertion and by construction: it
builds the rejected boundary-in-cell reading inline and shows it gives `unknown` on the exact case
(tension 13's row 6 - a blob genuinely purged, whose boundary has moved, but whose own
`oldest_reaching_commit_time` is still at or after the new boundary) where the real implementation gives
`fixed`, so the two readings are shown to disagree rather than merely asserted to.
Every layer-1 guard (`fp_schema_mismatch`, `scan_root_id_mismatch`, an uncovered pair) was also proven to
stay `unknown` even when the boundary arguments passed would satisfy layer 2 on their own - the direction
proof this ticket's own acceptance criterion asks for: layer 2 can only narrow a `fixed` to `unknown`,
never promote an `unknown` back to `fixed`.
Rows 3-6 of tension 13's own eight-row fixture table are this suite's own (rows 1, 2, 7 and 8 are about
`history.sh`'s finding IDENTITY - fingerprint/occurrence - which this ticket does not touch, and which
`tests/suites/findings.sh` and `tests/suites/sast-history.sh` already pin); every assertion in the new
rows was run against the PRE-refinement code and watched fail (rows 3 and 4 specifically - a
settings-narrowed or time-advanced boundary reported `fixed` before this ticket, since no boundary
comparison existed at all) before the fix landed, per this project's testing rule.
**STATE-05 (the derived-finding refinement: the composite three-condition rule) has also landed.**
`classify_derived`'s (a)/(b1)/(b2)/(c) rule was already pure and fixture-tested against tension 6's whole
nine-case table at step 1, well before STATE-01 through STATE-04 existed, so this ticket added no new
`classify_derived` *behaviour* for the plain `usable`-guard case - every one of those nine cases still
passes unchanged.
What it closed is that `classify_derived` had no notion of tension 12's own GUARD at all: an
`fp_schema_mismatch` or `no_prior_state` run left the entire prior state incomparable for every ORDINARY
finding (STATE-03), yet a composite's contributor-coverage test read straight through `prior_state`/
`covered_now` regardless - a composite was a second, ungoverned path to `fixed` off state the rest of the
run had already decided was unusable.
`classify_derived` now takes GUARD as a parameter, checked first: `fp_schema_mismatch`/`no_prior_state`
short-circuit the whole composite to `unknown` before condition (a) is even reached.
`scan_root_id_mismatch` is deliberately NOT handled at that top level - a composite's own cell is JSON
`null`, never `path-root`, and tension 12 gates only `path-root` cells - so it is threaded one level
deeper instead: (b1)'s per-contributor test (`_contributor_covered`, `lib/findings.sh`) now literally
CALLS `findings_classify_absent` - the same function that would classify that contributor's own ordinary
finding, built by STATE-03 and extended with the `SAST-HIST-*` boundary comparison by STATE-04 - rather
than re-testing `_pair_covered` and re-deriving that boundary comparison locally, which is what makes "a
contributor counts as covered only under the same test that would let its own finding be classified
`fixed`" literally true instead of merely intended, and what makes `scan_root_id_mismatch` protect a
`path-root`-scoped contributor (every worked composite example's SAST/SAST-HIST contributors) exactly as
it would protect that contributor's own finding.
A new pure helper, `_derived_contributor_scope`, maps a contributor check id's module prefix to its
coverage-scope for this - the identical mapping `lib/records.sh`'s `_records_check_coverage_scope`
already enforces at lint time (E079) - rather than threading a fifth column through `PRIOR_STATE_FILE`.
`tests/suites/findings.sh` gains three new cases (`fp_schema_mismatch`, `no_prior_state`,
`scan_root_id_mismatch`) proving each fails under the pre-refactor reading that never consulted GUARD at
all; the `scan_root_id_mismatch` case is this ticket's own acceptance criterion, a contributor "simply
not covered this run" because a scan-root change makes its prior cell dishonest to compare even though
the cell STRING still matches.
`tests/suites/gate-mutation-proof.sh`'s condition-(a) mutation proof was updated for the new parameter
and still passes unchanged.

**STATE-06 (the `diff` command, automatic per-run classification, and the report delta) has also
landed - the ticket where step 7 becomes visible to an operator for the first time.**
`lib/diff.sh` is the wiring: STATE-01 through STATE-05 built and fixture-tested every piece of the
classification engine but called none of it from a real run.
`diff_classify_run RUNDIR` is now called from every module's own `run.sh` (sast, iac, sca, dast), between
`derive_findings` (tension 11 stage 4) and its own gate call (stage 7) - the exact stage-5 slot the
frozen pipeline reserves - and tolerates being called more than once per process, since `scan.sh all`
calls it once per module over the same, growing `findings.fields`.
It loads `state/latest.json`, computes the guard from the real `FP_SCHEMA`/`SCOURSH_SCAN_ROOT_ID` against
the loaded prior's own fields, rewrites every present finding's `status` (new/recurring) in place, and -
for a recurring one - restores its persisted `first_seen` over today's fresh stamp (tension 11 stage 8's
"with their first_seen preserved", which nothing before this ticket implemented: every finding stamped
`first_seen` at emission time, unconditionally, so a finding present in ten consecutive runs looked
"first seen today" in all ten).
Absent prior findings are classified via the identical `findings_classify_absent` (ordinary) or
`classify_derived` (composite, dispatched on whether the persisted `contributors` field is present) and
written to `meta/diff_absent`.
**A gap no earlier STATE-0x ticket's own scope covered had to be closed in this one**: nothing before
this ticket ever called `state_add_finding` for a live scan's own findings, so `state_write` (wired at
STATE-02) would have persisted a `findings` array that stayed permanently empty forever - coverage would
accumulate run over run while nothing was ever `recurring` or `fixed` again, silently defeating the whole
mechanism the moment it reached a real scan. `diff_classify_run` now calls `state_add_finding` for every
present finding, guarded by a new `state_write_has_finding` accessor so a repeated call within one
`scan.sh all` run never re-adds a fingerprint and trips `state_add_finding`'s own duplicate-fingerprint
`die`.
**A second, independent defect surfaced and was fixed alongside it, measured rather than assumed**: the
absent-finding ledger's first draft separated fields with a tab, and a tab is an IFS-*whitespace*
character - `read` folds a run of them into ONE delimiter and drops an empty field (`reason` is empty for
a `fixed` status; `cell` is empty for a derived finding), silently shifting every later column. A `fixed`
row read back as nothing until the ledger was changed to 0x1f-separated instead - the identical fix
`AGENTS.md`'s own "Sharp edges" entry already documents for `markup_engine.sh`'s unrelated DAST-11 record
stream, for the identical reason.
`lib/report.sh`'s `report_md`/`report_html` render a new "Since last scan" section leading the report
(tension 11 stage 9's own instruction, and `_html_summary`'s own tiles for it were already scaffolded at
step 1 waiting for real counts), with the guard's own reason spelled out in prose when it fired and
`Fixed since last scan`/`Not assessed this run` always rendered as two separate headings - the literal
distinction this ticket's own acceptance criterion required a test to prove in rendered text, not only in
`run.json`.
The standalone `scan.sh diff --against <prior-run-dir>` command (`diff_render_against`) performs no scan
of its own: `--against` names a REPORTS directory, never a `state/` file directly, so its matching
`state/<run-id>.json` is found by the one thing tying the two together - `SCOURSH_RUN_ID` already
defaults to the reports directory's own basename (`lib/core.sh`'s `run_init`) - and "this run" is
`state/latest.json` (the most recently completed real scan), never a fresh one.
**A third correctness fix rides along, found while wiring the standalone command**: `scan_main`'s
end-of-run `state_write` call was unconditional (STATE-02's own wiring), so a `diff`/`report` invocation -
neither dispatches a module, so `_scan_state_begin`'s write-side builder is genuinely empty for both -
would persist an empty `state/<run-id>.json` and, worse, overwrite `state/latest.json` with it, corrupting
the one reference point every future run's automatic classification depends on.
`state_write` is now gated to the six scanning commands (`sast`/`sca`/`iac`/`dast`/`cloud`/`all`) only.
**This ticket's own classification going live also exposed a real, previously-dormant hazard in two
pre-existing suites**: `tests/suites/sast.sh` and `tests/suites/iac.sh` each already ran a real
`bash scan.sh ... --fail-on-new` subprocess with no isolated `SCOURSH_INSTALL_ROOT`, meaning `state/`
lived under the real repository checkout - harmless while classification was inert (every finding was
unconditionally `new`), but a live hazard now, since a finding either fixture had already produced in
some earlier local run would classify `recurring` and silently stop tripping the gate. Both now run
against a fresh, isolated install-root copy for exactly those two assertions, guaranteeing
`no_prior_state` and so `new`, matching each test's own original assumption rather than a coincidence.
`tests/suites/state-diff.sh` is the proof: the four-row table, both guards (including that a
`target`-scoped prior finding is unaffected by a `path-root` `scan_root_id` mismatch), the `SAST-HIST-*`
boundary refinement, `rule_changed_checks`, the composite rule (against the same fixture
`tests/fixtures/rules/derived.rules` STATE-03/04/05's own suites already use), and the report-text
acceptance case, each naming the reading it fails under.

**STATE-07 (`config/baseline.json` suppression, tension 11 stages 6 and 9) has also landed.**
It closes the gap where `--baseline FILE` was parsed at step 2 and never read: a nonexistent path was
accepted with no error, no warning, and no record in `run.json`.
`lib/diff.sh` gains `baseline_apply RUNDIR`, called from every module's own `run.sh` (sast, iac, sca,
dast) between `diff_classify_run` (stage 5) and the gate call (stage 7) - suppression is a late
ANNOTATION, never a diff input, so it runs strictly after classification and strictly before the gate.
`config/baseline.json`'s frozen array schema (tension 11) is a bare fingerprint string (sugar for
`{fingerprint, reason: "", added: null, expires: null}`) or the full object with `reason`/`added`/
`expires`; `--baseline FILE` REPLACES the default `config/baseline.json` rather than adding to it, so
exactly one file is ever consulted per run.
**A baseline file that exists but is unusable dies loudly (`SCOURSH_EXIT_INPUT`), a deliberate departure
from `lib/state.sh`'s own graceful-degradation convention**: an operator-typed `--baseline` path that
does not exist, a file that cannot be opened, unparsable JSON, a bare object at the top level, an entry
missing its `fingerprint` key, a misspelled key, a duplicate fingerprint, or a garbage `expires` value
are all real errors - `state/`'s corruption is a tool-generated fact the gate already handles safely via
`diff_usable`, where `config/baseline.json` is a human-edited accept-risk list whose silent misfire in
EITHER direction (suppressing everything, or suppressing nothing) is exactly the failure this ticket
exists to close.  Only the ORDINARY case - no `--baseline` given and no `config/baseline.json` on disk,
the default state of every fresh checkout - is a quiet, honest no-op.
Every suppressed finding is annotated via the already-shipped `findings_mark_suppressed`
(`suppressed=true`, `suppressed_by=<reason>`) and persisted into `state/` via `state_set_finding_
suppressed`, so a later run's own classification sees the same fact; `lib/report.sh` renders a
collapsed "accepted risk" section (the reason in prose) and counts suppressed findings separately in
every summary.
Tension 11's four ordering hazards are each pinned: removing a baseline entry does not fabricate a `new`
finding (suppression was never a diff input); a suppressed finding that genuinely disappears is still
reported `fixed`, never silently dropped from that ledger; an entry past its own `expires` date stops
suppressing and the run records why, distinctly from an entry matching nothing at all (`stale`); and a
stale entry is reported, never silently ignored, so an operator has something to prune.
`tests/suites/state-baseline.sh` is the proof (52 assertions at landing), including a real
`config/baseline.json` parse/validate round-trip for every rejection above, `baseline_apply` called more
than once in one process (`scan.sh all`'s own shape, proving the ledger is recomputed each call rather
than accumulated), and each of the four ordering hazards.
**One known, deliberate gap**: a bare `{}` array element flattens to zero lines in the shared
`_state_json_flatten` walk it reuses (an empty object has no keys to emit), so it is silently treated as
absent rather than malformed - a literal `{}` in a hand-edited accept-risk list carries no fingerprint to
suppress anything by, so the failure mode left open is "one static entry ignored," never a suppression
security regression in either direction.

**STATE-08 (`--fail-on-new`'s `diff_usable` carve-out, tension 11 stage 7) has also landed.**
`modules/sast/engine.sh`'s `sast_evaluate_gate` - reused unchanged by `modules/iac/run.sh`,
`modules/sca/run.sh`, and `modules/dast/run.sh`, all four call sites - replaces its bare
`status == new` test with the frozen predicate: the status filter applies only when
`SCOURSH_DIFF_USABLE` is true (set by `lib/diff.sh`'s `diff_classify_run`, which every one of those
four call sites runs immediately before the gate); when `diff_usable` is false, the gate considers ALL
findings regardless of status.
**This is not a cosmetic change even though it is a two-line diff**: a bare status test happens to gate
correctly on a first run or right after an `fp_schema` bump, since every finding really is `new` then
(gating "new only" and gating "everything" are the identical set) - which is exactly why the carve-out
needs its own mutation proof rather than an ordinary fixture. The bug only shows up once prior state
exists and the guard has already declared it unusable (a later `fp_schema` bump, a `scan_root_id`
change), at which point a bare test would silently let a finding classified off state the run cannot
trust through untested - `docs/FOUNDATION.md`'s own tension-11 text records this as how the fail-open
shipped once.
`tests/suites/gate-mutation-proof.sh` gained a fourth mutation: it copies `modules/sast/engine.sh`,
textually reverts the carve-out's own `if [[ ${SCOURSH_DIFF_USABLE:-false} == true ]]; then` to
`if true; then` (reproducing the pre-STATE-08 unconditional bare-status reading), and proves the two
readings disagree on an identical stale-partial input - one `status=old` finding with
`SCOURSH_DIFF_USABLE=false` - where the real gate reports `fail 1` and the mutated one silently reports
`pass 0`.
`tests/suites/sast.sh`'s own in-process `sast_evaluate_gate` section gained the same stale-partial case
(both the whole-run and the single-finding shape), plus explicit `SCOURSH_DIFF_USABLE=true` on its
pre-existing status-filter cases, which previously left the variable unset and relied on it being unread
- true before this ticket, no longer true after.
No exit code changed: the gate still produces `SCOURSH_EXIT_GATE` (1) under tension 14's existing
precedence, and `tests/suites/ci-smoke.sh`'s vuln-tree fixture-matrix comment (previously stale - it
described a build with no rule engine at all) is corrected to state the real, still-correct reason those
invocations exit 0: the gate is opt-in and none of them pass `--fail-on`.
**STATE-07 landed on `dev` while this ticket was in review, and this branch was rebased onto it rather
than merged independently**, closing one real gap that a green run against a hand-crafted
`suppressed=false` fixture could not: every STATE-08 assertion up to that point set `suppressed` directly
in a synthetic `findings.fields` line, which proves the ORDER of the suppressed-check versus the
diff_usable carve-out but never that the field `sast_evaluate_gate` reads is the one STATE-07's own
`baseline_apply` actually writes - the two could drift (a rename, a second copy of the field) with every
existing test still green.  `tests/suites/state-baseline.sh` gained a case that closes exactly that gap:
a REAL `config/baseline.json`, a real `baseline_apply` call, `SCOURSH_DIFF_USABLE` then forced false (the
one branch that would otherwise gate on severity alone regardless of status), and the gate still passes
- proving the real, on-disk `suppressed` field baseline_apply wrote is what the carve-out's own
suppression check reads, ahead of the carve-out ever being consulted.  Confirmed by mutation: renaming
the field the gate reads (simulating exactly the drift the test guards against) turns this case red.
**Step 7 is therefore complete**: STATE-01 through STATE-08 have all landed.

**`scan.sh report --from DIR` has since landed too - independent of step 7's `state/`, since it needs
no classification at all, only re-emission from a prior run's own findings.**
`report` was a stub before this (scan.sh's own case arm recorded `coverage_reduction
module=report reason=not_yet_built` and did nothing else); it now regenerates
`report.md`/`report.html`/`report.sarif`/`report-audit.html` (honouring `--format`) from a prior run
directory's own persisted record files, with no module dispatched and no rescan.
Three things about the shape are worth knowing before touching it.

- **The real render input is `findings.fields` and `meta/`, never `findings.jsonl`/`run.json`
  themselves**, even though those two mandatory files are what `scan.sh --from DIR`'s own validation
  (`_scan_require_report_source`, stricter than `_scan_require_prior_run` - it requires BOTH mandatory
  files, non-empty, plus `findings.fields` and `meta/`) checks for. `report_md`/`report_html`/
  `report_sarif`/`report_audit` all read `$rundir/findings.fields` and individual `$rundir/meta/<key>`
  facts directly; none of them ever reads `run.json`. `lib/report.sh`'s `report_regenerate_from`
  copies `findings.fields` and `meta/` byte-for-byte from `--from DIR` into the new output directory
  and then calls `report_all`'s own renderer step (factored out as `_report_render_formats`, shared by
  both `report_all` and `report_regenerate_from` - "reuse the exact same rendering path" means calling
  the identical function, not a second reimplementation).
- **`run.json` is copied byte-for-byte, never recomputed by `report_run_json`.** Several of that
  function's fields - `scan_root_id`, `path_root`, `gate`, `gated_findings`, `diff_usable` - are
  process-exported facts a live scan's own `scan.sh` case arm sets directly and no `meta/` fact ever
  records; calling it here, with no module dispatched and no `--path` given, would silently replace
  the original run's real values with empty defaults - exactly the "did not check collapses into
  clean" failure this feature exists to avoid. `scan_main`'s own trailing, otherwise-unconditional
  `report_run_json "$SCOURSH_RUN_DIR"` call is skipped specifically for `SCAN_COMMAND == report` for
  the same reason - it would immediately overwrite the copy. `report_md`/`report_html` separately read
  three fields straight from the environment rather than from `meta/` (`run_id`, `redact_secrets`,
  `diff_guard`); `report_regenerate_from` re-exports all three from the just-copied `run.json` so those
  banners agree with what that file says rather than with this invocation's own scanner.conf or its
  own fresh `--out` directory's basename.
- **`report_locations` is deliberately NOT repeated.** It re-tests every `SAST-HIST-*` finding's path
  against `$SCOURSH_SCAN_ROOT_PATH`, LIVE, at render time (tension 22 option 3) - a real filesystem
  check this command has no `--path` to perform. `findings.fields` (copied byte-for-byte) already
  carries whatever that check decided during the original run; re-running it here with
  `$SCOURSH_SCAN_ROOT_PATH` unset would silently flip an original "resolves" verdict to "cannot
  resolve" for exactly the findings whose original resolution succeeded. This is a real, narrow,
  documented gap - `report --from` never claims to re-verify a scan root that may not even exist any
  more on this host - not a silent wrong answer: per `_locations_history_resolves`'s own comment,
  "cannot resolve" is already the safer of the two readings whenever it is unclear.

One field is NOT byte-identical between an original run and its regeneration, and cannot be:
`report.sarif`'s `invocations[].endTimeUtc` is a live `now_iso()` call made inside `report_sarif`
itself (that function's own header already documents this as "necessarily a snapshot at THIS
report_all call") - it was never solved for `run.json`'s identical `completed_at` either, which is why
that file is copied rather than recomputed. `tests/suites/report.sh`'s own regression test normalises
that one field out before comparing; every other artifact (`report.md`, `report.html`,
`report-audit.html`, `findings.jsonl`, `findings.json`, `run.json`) is asserted byte-identical with no
normalisation at all, including a case that deliberately sets the wrong `redact_secrets`/`diff_guard`
on the regenerating invocation first, to prove the copied `run.json` is what wins.
`--out` given the same path as `--from` (in-place regeneration) is a real, tested case:
`report_regenerate_from` guards it explicitly rather than `rm -rf`ing `meta/` right before reading it
from the identical path.

**DAST-07 made `docs/FOUNDATION.md` tension 19's single documented exception real, and the shape it
landed in is what a future non-HTTP probe must copy.**
`modules/dast/passive/tls.sh` needs a raw TLS handshake - not an HTTP request, and curl exposes neither
the negotiated protocol, the negotiated cipher, nor the presented certificate - so it is exempted from
the chokepoint's TRANSPORT and from nothing else.
`lib/http.sh` gained `http_authorize_raw_connection` (section 9b): everything `http_request` does except
send a request - normalization, the scope tuple compare, the userinfo refusal, the private/loopback deny
list, the pinned resolution, and the tension-16 limiter, per-run budget and circuit breaker spend - and
it hands back a resolved address the module connects to without ever re-resolving the name.
A TLS handshake therefore spends a budget token exactly as a request does.
Letting the module call `http_gate_url` and `_http_throttle` itself was the rejected alternative, on
tension 19's own argument: a control each caller must remember to apply is not a control, and the next
exempted caller would then be free to assemble its own subset.
`tests/lint-shell.sh` exempts the two files **by path**, never by widening the pattern.
Three userland facts it measured, each of which ships green on one userland and is silently wrong on the
other: LibreSSL's `New, TLSv1/SSLv3, Cipher is ...` is a FAMILY LABEL and not the negotiated version (a
parser reading it reports every LibreSSL-probed target as TLSv1); a FAILED handshake still prints a
filled-in `Protocol  :` with `Cipher    : 0000`, so a parser that accepts a protocol alone reports the
*offered* version as negotiated; and `openssl x509 -ext subjectAltName` does not exist on LibreSSL, so
the SAN list is read out of `-text`.
Distinguished names come in two spellings (`CN = h, O = o` versus `/O=o/CN=h`), so every comparison is
made on a normalized form - a raw subject-versus-issuer compare makes the self-signed check
userland-dependent.
Expiry takes `now` as an ARGUMENT rather than calling `openssl x509 -checkend`, which hardcodes the
system clock: injectable time is what lets one committed, long-lived fixture certificate reach
`expired`, `expiring` and `ok` deterministically.
"Wildcard where a host-specific certificate is expected" is an EXPECTATION, so it is the per-target
`tls-expect-wildcard` in `config/scope.conf`, not a scanner-wide verdict - an estate legitimately has
both shapes.
The suite was run under real **OpenSSL 3.6.3** and real **LibreSSL 3.3.6** on one macOS host, 131
passed 0 failed under each; a GNU/Linux host is NOT covered by that and is left to
`tools/daily-suite.sh`'s container leg.
Which rule packs, SCA ecosystems and IaC packs have landed, and what remains of each, is in the
generated block below - read it there rather than restating it here.
The design notes the inventory cannot carry stay hand-written:

- Ecosystems do **not** map one-to-one onto entry points, so never infer coverage from the number of
  tree-walk functions, in either direction. The mapping is:

  | entry point | file | ecosystems |
  |---|---|---|
  | `sca_scan_tree` | `engine.sh` | npm, RubyGems, Composer |
  | `sca_scan_python_tree` | `engine.sh` | pypi |
  | `sca_scan_java_tree` | `engine.sh` | maven |
  | `sca_go_scan_tree` | `go_engine.sh` | Go |

  Ruby and PHP have no entry point of their own: `sca_scan_tree` walks npm, `Gemfile.lock` **and**
  `composer.lock` in one call. That grouping was originally the whole defence against
  `SCA-COV-UNKNOWN_VERSION-01`'s fingerprint carrying no ecosystem component, and it was only ever half
  of one - it kept those three from colliding with each other while leaving them free to collide with
  the other three entry points, which is what shipped. All four now feed ONE module-wide accumulator
  (`modules/sca/engine.sh` section 8a); see the roll-up bullet under "Sharp edges" above. Composer's
  parser lives in `php_engine.sh` and Go's in `go_engine.sh`, but a separate *file* is not a separate
  entry point - and note Go's is spelled `sca_go_scan_tree`, which a `sca_scan_*_tree` glob does not
  even match.
- `history.sh` (the `SAST-HIST-*` mechanism, tension 13) is step 3's sub-step 3e, not a rule pack; it
  appears in the generated SAST table as a script row for that reason.
- Step 3's sub-step letters come from the ticket titles, not from landing order: 3c landed before 3b,
  and 3d after 3e.
- Step 4 groups SCA and IaC into one step (`docs/DESIGN.md` §13, "both reuse the rule engine"), so
  neither half being complete makes step 4 done.

The generated module status block stays in the root [`AGENTS.md`](../AGENTS.md).

Because `checks_registry_load` (`lib/checks.sh`) globs every `*.rules` file under `modules/iac/` with
no per-pack allowlist, EVERY IaC pack on disk loads together on any `scan.sh iac` run, whichever packs
those currently are - `tests/suites/iac.sh` scans each landed pack's ids in its `checks_run` integration
section, so a new pack that forgets that section shows up as a gap rather than as silence.

**Step 4's IaC half landed out of the strict step order, one ticket per file format.**
Which formats are in and which are outstanding is in the generated block above; what is worth keeping
in prose is the scoping reasoning behind two of them, because it is not recoverable from the file
list:

- The Terraform ticket (commit `5de4460`, "IaC: Terraform checks via the pattern-rule engine") shipped
  the shared IaC scaffolding - `modules/iac/run.sh` (the `scan_dispatch iac` entry point, reusing
  `modules/sast/engine.sh`'s `sast_evaluate_gate` and `sast_index_checks` unchanged rather than forking
  an IaC-specific copy) and `modules/iac/parse.sh` (`iac_scan_file`/`iac_scan_tree`, the same two-pass
  design as `sast_scan_file` with only the finding-emission path forked so `module` reads `iac`) - plus
  `modules/iac/terraform.rules` (seven `IAC-TF-*` checks: open CIDR, public ACL, unencrypted-at-rest,
  KMS key rotation disabled, public IP, hardcoded secret, RDS publicly accessible), scoped to `*.tf`
  only.
  This ticket landed without this section (or `docs/FOUNDATION.md`'s mirror) being updated - the same
  process-note failure §13 step 3e's own paragraph below already documents for `history.sh` - so
  `modules/iac/` existing was rediscovered by the next ticket reading the tree rather than the docs;
  this section and its mirror are corrected here to close that gap, which is what this paragraph and the
  process note above exist to keep from recurring.
- This ticket ("IaC: Kubernetes manifest checks via the pattern-rule engine") shipped
  `modules/iac/kubernetes.rules`: eight `IAC-K8S-*` checks (privileged containers, host
  network/PID namespace sharing, missing resource limits/requests, `runAsNonRoot` unset, plaintext
  secrets in env vars, the mutable `:latest` image tag, wildcard RBAC verbs/resources, and
  `automountServiceAccountToken` left at its default), scoped to plain Kubernetes YAML/JSON manifests
  and reusing `modules/iac/run.sh`/`parse.sh` unchanged (they were already technology-agnostic).
  Helm chart templates and CloudFormation templates are explicitly excluded by design - see the pack's
  own header comment for the case-sensitivity (Kubernetes' lowerCamelCase field names versus
  CloudFormation's PascalCase) and `context-deny` (`\{\{` for Helm, `AWSTemplateFormatVersion|AWS::` for
  CloudFormation, on the three absence-style checks) mechanisms that keep it out of scope for those two
  shapes even though the file glob overlaps.
- The CloudFormation ticket ("IaC: CloudFormation checks via the pattern-rule engine") shipped
  `modules/iac/cloudformation.rules`: eight `IAC-CFN-*` checks, the seven `IAC-TF-*` siblings
  restated in CloudFormation's PascalCase property shape plus `IAC-CFN-ECS_PRIVILEGED-01`, which
  has no Terraform sibling and is the CloudFormation spelling of `IAC-K8S-PRIVILEGED-01`.
  Its scoping is the **inverse** of every other pack in this directory, and that is the part worth
  keeping in prose: a genuine CloudFormation template has no reserved filename or path convention at
  all, so `files:` is deliberately as broad as the format allows (`*.yaml`, `*.yml`, `*.json`,
  `*.template`) and ALL the narrowing is a `context-require` on `Type: AWS::<Service>::<Resource>`,
  the one string a Kubernetes manifest, a Helm chart or a docker-compose file cannot carry while
  still being that thing.  That anchor is strictly stronger than a filename glob, which is why this
  pack ships **no `exclude-files`** where `kubernetes.rules` needs eight - and why the absence is
  asserted against the same `tests/fixtures/iac/docker-compose/` fixture rather than left as a
  comment.  Do not "harden" this pack by adding compose globs to it: they would be a guard no fixture
  can distinguish from its absence.

Three things this pack measured that are easy to get wrong again, and are not specific to it:

- **Write a `files:` glob as `*.yaml`, never `**/*.yaml`.**  Per `rules/RULE-FORMAT.md` §9.1.2 an
  unanchored glob already matches at any depth (`sast_glob_match` tries every path-segment-aligned
  suffix), so `*.yaml` covers `infra/main.yaml`.  `**/*.yaml` translates to
  `^(.*/)?.*/[^/]*\.yaml$`, whose `.*/` requires at least one directory component, so it silently
  MISSES a file at the scan root - the likeliest place for a template.  The bug is invisible in a
  fixture tree, where every path is nested by construction.
- **Native non-secret checks now apply local lexical/owner proofs; credentials still scan comments.**
  Read `docs/NATIVE-PRECISION.md` before changing these classifiers. Keep an unsafe sibling in
  every regression fixture: a safe loader, factory or container must guard only its own use.
- **A "not landed" row in the generated status block is not proof the work was never done.**  This
  pack existed as a finished commit in a merger ticket's workspace for a day: mergers resolve on the
  *source* ticket's branch, so they have no branch of their own, the landing sweep skips them by
  design, and nothing then records an outcome - a merger that had something to land looks identical
  to one that did not.  When an artifact is outstanding, search the workspaces for a commit naming
  it before writing it from scratch.

Step 4's IaC scope is drawn from two separate places - `docs/DESIGN.md` §6.6's
container/orchestration catalog and §8.2's CloudFormation checks - and the generated block above tracks
both against what is on disk.  §6.6's Helm bullet means Helm **values and chart sources**; the
**rendered**-chart case is a distinct sub-scope that no pack claims.

**Step 5 (DAST) is the TOP priority - ahead of live cloud scanning (step 6), persistent run state
(step 7), and SARIF plus the compliance report (step 10) - it has a written, dependency-ordered
sub-ticket plan, and its TIER 0 is now complete.**
`docs/STEP5-DAST-PLAN.md` breaks the ~30-script step 5 scope into tickets DAST-01 through DAST-30 plus
DAST-31 through DAST-36, ordered per `docs/DESIGN.md` §13's own `lib/http.sh -> auth.sh -> crawl.sh ->
passive -> safe-active -> injection -> §7.4` sequence, and states plainly that `lib/http.sh`'s
scope-gate chokepoint (tension 19) already shipped (see below) and is not re-planned.
That plan, not this paragraph, is the authority for the sub-ticket sequence and for what each ticket
depends on; its own "Status" section carries the per-ticket landed table.

**What tier 0's safety half (DAST-31 through DAST-34) shipped, and the three things about it that are
easy to get backwards.**

- **The ceilings are enforced where the scope gate is enforced, and nowhere else.**  They are applied
  to the RESOLVED value inside `lib/http.sh`, never in `modules/dast/`, for the identical reason
  tension 19 puts the gate in `http_request`: `tests/e2e/dast-target-smoke.sh` already sends real HTTP
  by calling `http_request` directly, with no module and no `scan.sh` parser anywhere in the path, so a
  ceiling living in a module would bind exactly the callers that had already come through it.
- **The clamp policy is ASYMMETRIC, and each half is the other half's bug.**  A **file or default**
  value above a ceiling is CLAMPED with one `log_warn` and a durable recorded delta; an explicit **CLI
  or env** value above one is **exit 2** naming `--i-own-target`.  Clamping the first is what stops an
  operator affirming reflexively just to make an unedited install run at all - `request-budget`'s own
  §9.6.1 default of `20000` is above the 5000 DAST ceiling, so a uniformly-fatal policy means a fresh
  clone cannot send one request.  Refusing the second is what stops the tool running at a number other
  than the one the operator typed.  `tests/suites/http.sh` pins both directions, each with a case that
  fails under the other reading.
- **`--i-own-target` is a KEY, not a switch, and the affirmation lives in a per-run RECORD.**  It must
  equal `--target` (mismatch, or no `--target` at all, is exit 2), it is valid on `dast` and `all`
  only, and on its own it changes no limit - `--intensity` above `passive` and `--allow-intrusive` each
  need it PLUS themselves.  It is deliberately not an environment variable: an env var is settable by
  anything that can start the process, and binding callers whose command line nobody parsed is the
  ceiling's entire job.  It is never persisted, and there is no `scanner.conf` key meaning "always
  unrestricted".
- One refinement the plan's own "Relaxable" table did not state, now recorded in `docs/FOUNDATION.md`
  tension 16 as well: the affirmation lifts the three UPPER bounds (rate, budget, breaker threshold)
  and lifts NEITHER of `circuit-breaker-window`'s bounds - the 60s floor because a shorter window is a
  weaker breaker, and the 86400s maximum because it is arithmetic rather than safety.

**DAST-03 (`auth.sh`) has landed - the first ticket of tier 1, and the first DAST phase script that
exists at all.**
`modules/dast/auth_engine.sh` is the pure library (config load, the session store, every §7.0 login
mode, re-auth, and the config-derived enumeration check) and `modules/dast/auth.sh` is the phase script
`dast_run_phase` sources - the `engine.sh`/`run.sh` split `modules/sast/` established, one level down.
`tests/suites/dast-auth.sh` is the mocked suite (no network, no Docker, so it runs everywhere) and
`tests/e2e/dast-auth-live.sh` is the opt-in proof against the authorized local Juice Shop target, in
the same shape and for the same reason as `tests/e2e/dast-target-smoke.sh`.
`docs/STEP5-DAST-PLAN.md`'s own DAST-03 landing note is the authority for the detail; six things about
it are worth carrying here because a later ticket will otherwise rediscover them the expensive way.

- **`lib/http.sh` gained a per-request context, and the module deliberately did not.**  `http_request`
  could previously send neither a header nor a request body and discarded the response body, which is
  everything §7.0 needs.  `http_request_header` / `http_request_body` / `http_request_capture` (that
  file's new section 9a) are consumed by `http_request` at ENTRY and the globals reset immediately, so
  a credential attached for one request can never ride along on the next one however the first one
  ended.  Putting any of this in `modules/dast/` would have been the second path to the network
  tension 19 exists to prevent, and would have skipped the limiter, the budget, the breaker and the
  DAST-32 ceilings that all hang off the chokepoint.
- **A credential reaches curl over STDIN, as a `curl -K -` config, never through `argv` and never
  through a file.**  curl has no `-H @file` and no stdin-header option, so the real alternatives were
  argv (visible in `ps` to every user on the host) or a scratch file - and tension 9's handling rules 1
  and 2 forbid both.  `tests/suites/http.sh` proves it with a stub `curl` that dumps its own `argv`.
  There is still **exactly one curl invocation** in that file, and the empty config is passed anyway
  rather than branching, because "every request carries the identifying User-Agent" is only structural
  while there is one command line to notice.
- **A redirect drops the caller's headers and body when it crosses ORIGIN, and downgrades the method on
  a 301/302 after a non-GET.**  Both origins being in `config/scope.conf` does not make them the same
  principal: the gate answers "may this tool talk to that host", never "does this credential belong to
  it".  And re-POSTing a login body to a path the SCANNED TARGET chose is exactly what a login flow
  must not do (RFC 7231 §6.4.3; 307/308 are left alone, since preserving the method is what they are
  for).
- **The `form` mode probes at most three body shapes because the FROZEN schema names none.**
  `rules/RULE-FORMAT.md` §9.6.2 gives `form` a `login-path`, a `username` and a credential and no body
  encoding and no field names, so an implementation must choose - and choosing one would work against
  classic HTML form logins or against JSON login APIs but never both.  Order: urlencoded, then JSON
  `{"email":..}`, then JSON `{"username":..}`; first to yield a session wins; the winner is PERSISTED
  so a re-auth replays it and never probes again.  Three attempts is a real cost against an account
  lockout policy, which is why it is bounded and never repeated.  Do not "improve" this by adding a
  fourth shape: a `login-body-shape` key is the better answer and is a register change, since §9.6.2 is
  frozen.
- **`srp` accepts a pre-obtained token and does not compute the handshake**, which `docs/DESIGN.md`
  §7.0 explicitly permits ("compute the SRP handshake in shell, **or** accept a pre-obtained token to
  avoid re-implementing crypto").  A pure-shell SRP-6a is modular exponentiation over a 3072-bit group
  in bash arithmetic - unverifiable crypto in a language with no way to test it.  E074 says so at
  config-load time and the run records `srp_handshake_not_computed`, so `mode: srp` never reads as
  evidence the provider's SRP exchange was exercised.
- **A failed authentication is a DECLARED coverage reduction, not exit 5.**  §7.0's own wording is
  "mark the authenticated checks `skipped` with a clear reason", which is the vocabulary of
  `docs/FOUNDATION.md` tension 14's declared rows ("a check skipped for an absent `requires-cmd` or
  `requires-config`"), not of its unplanned ones - a session that could not be obtained makes the
  authenticated checks' required input absent, exactly as a missing `config/auth.conf` does.  The run
  continues; `dast_auth_state` returns `failed` for the rest of it and `dast_auth_skip_reason` is the
  sentence every dependent check states.  What is forbidden, and is the whole point, is running those
  checks unauthenticated and reporting their silence as clean.

**The live proof, and one pre-existing bug it turned up.**  `tests/e2e/dast-auth-live.sh` passes 31 of
31 against a real, local Juice Shop container: both identities log in over real HTTP, the form-shape
probe picks the JSON shape (this target's urlencoded attempt is rejected, so a single hardcoded body
would never have logged in at all), each session reaches its OWN object server-side, identity A reading
identity B's object is the broken-access-control case DAST-29 will assert on, a deliberately corrupted
token produces a real 401 that is re-authenticated and retried once, and a real
`scan.sh dast --target ... --authed` run - the whole CLI -> dispatch -> phase chain an operator
actually invokes, which none of the direct-engine cases exercise - acquires both sessions, records them
in its own `run.json`, and leaves no credential anywhere in the run directory.
Two facts measured there are worth keeping:

- **This pinned Juice Shop image 400s on a duplicate registration**, and
  `tools/dast-test-identities.sh`'s header claimed the opposite as a measured fact ("accepting a repeat
  registration rather than 400ing on a duplicate email - verified against
  bkimminich/juice-shop:v20.1.1").  Re-measured: first registration 201, same email again 400
  `email must be unique`, login afterwards 200.  So running that script twice against one still-running container died, and every run after the
  first failed on a target that was in fact correctly provisioned.  `dti_provision` now treats a
  duplicate refusal as the success it is, but only after a login proves the persisted password still
  opens the account - "the email is taken" and "the email is taken by an account whose password we
  hold" are different facts and only the second is idempotency.
- **This target's login sets NO cookie**: it returns the JWT in the JSON body and leaves the SPA to
  install it, so its own `/rest/user/whoami` - which reads a session cookie - answers `{"user":{}}` to a
  perfectly valid bearer token.  A shell scanner authenticating against a client-rendered app therefore
  holds a token some of that app's own endpoints will not accept, which is the same blind spot
  `docs/DESIGN.md` §7.5's SPA limitation names for crawling.  Do not read a 200-with-empty-body from
  such an endpoint as a failed session.

Two things landed with it because the first phase script is what made them true.
**E073 and E074 now have implementations** - both codes were reserved in `rules/RULE-FORMAT.md` §13
with none.  E074's mode-to-required-keys table lives in `lib/records.sh` in ONE copy, which
`modules/dast/auth_engine.sh` consumes rather than restating, and E073 is enforced at runtime as well
as by the linter (the file whose permissions matter is the operator's own; a lint that ran in this
repository has said nothing about it), and a `secret-file` is held to the same 600 requirement.
**`modules/dast/run.sh`'s honesty roll-up now keys on COVERAGE rather than on execution**: DAST-02 could
ask "did any phase run" because none existed and the two questions had one answer, but `auth.sh` runs on
every passive run and covers nothing without `--authed`, so that reading would have started reporting
coverage on exactly the run that has none.  It counts `run_record checks_run` instead - the mechanism
`modules/sast/`, `modules/iac/` and every `modules/sca/` engine already use - and gained a third reason,
`no_check_covered_by_any_phase`, alongside DAST-02's two.
**What DAST-03 deliberately did not build**: the LIVE user-enumeration probe.  §7.4's closing paragraph
splits that check in two and only the config-derived half is here - it reads the authentication
responses the run already received and sends nothing.  The live half submits an identifier the operator
never configured, which on a real identity provider creates accounts and sends messages, so it needs
`--allow-intrusive`; a run given that flag today records `live_enumeration_probe_not_implemented`
rather than letting an absent finding read as a clean result.

**DAST-04 (`modules/dast/crawl.sh`) has landed, and it is the file the rest of step 5 is built on:
it writes `reports/<run>/inventory/endpoints.json` and `parameters.json`, which every one of the
twenty-seven tickets in tiers 2-5 reads.**
`docs/INVENTORY-FORMAT.md` is their normative shape and is a CONTRACT - read it before consuming
either file, and do not widen it casually.
The work splits the way `modules/sast/` already does: `crawl.sh` is the phase script `dast_run_phase`
sources (it orchestrates the four inputs, in the deliberate order inventory -> specification ->
static crawl -> nothing, and records every gap), and `crawl_engine.sh` is the pure, testable half
(HTML link/form extraction, the JSON and YAML front-ends, the four specification parsers, the
inventory reader/writer).
Per the precedent `modules/sca/engine.sh` and the engine adapters set, the JSON parsing is a
purpose-built depth- and string-aware splitter rather than a general JSON library, and the YAML
front-end **refuses what it cannot represent instead of skipping it** - the wrong reading, "parse
the lines you understand and skip the rest", yields a SHORT endpoint list indistinguishable from a
complete one, which is exactly the overstated coverage `docs/DESIGN.md` §15 forbids.

Five decisions here are easy to get backwards; each is pinned by a test naming the reading it fails
under, and each was confirmed by deliberately breaking the implementation and watching the suite go
red:

- **The scope pre-check on a discovered link is NOT the gate, and both are required.** `http_request`
  gates fatally (out-of-scope is a caller bug, exit 3), which is right for an operator-configured URL
  and exactly wrong for one lifted off a scanned page: hand a crawled link straight to `http_request`
  and any site can abort the operator's whole run by linking to a search engine. `_crawl_in_scope`
  decides only whether a URL is worth ENQUEUEING; everything that survives is still requested through
  `http_request`, which re-gates on the way out and on every redirect hop. Deleting the pre-check
  makes the crawler fragile; deleting the `http_request` call makes it unsafe. Asserted on a REQUEST
  LOG, never on a return value - and proven live in `tests/e2e/dast-crawl-target.sh`, where the real
  target's own root document links to a third-party font CDN and the log shows no request to it.
- **A specification contributes its PATHS, never its HOST.** An OpenAPI `servers[].url`, a Postman
  URL and a HAR entry all name a host, routinely a production one; adopting it would make
  `config/discovery.conf` a way past the scope gate. The server URL's own PATH PREFIX *is* kept
  (`basePath` is the Swagger 2 spelling), because that is a fact about where the API is mounted, not
  about who to talk to.
- **The client-rendered (SPA) gap is recorded only when no specification closed it.** Printing it
  unconditionally would make asserting its presence prove nothing, so it is asserted present without
  a spec AND absent with one. It reaches `run.json`, `report.md` and `report.html`, which is the
  ticket's own acceptance criterion - "it is true in `docs/DESIGN.md` §7.5" was explicitly rejected
  as sufficient.
- **A form is inventoried, never submitted** - its `action`, method and input names become an
  endpoint and parameters, and no POST is sent. Submitting one is a state change, forbidden at the
  passive tier §7.1 defines.
- **A query string is stripped off the endpoint URL and its keys recorded as parameters.** Keeping it
  turns a paginated listing into fifty endpoints and makes every later check re-test one handler
  fifty times.

**The SPA limitation ships as a stated gap and is not a ticket awaiting an owner.** scoursh executes
no JavaScript and gets no browser; a client-rendered application's routes and its XHR endpoints are
invisible to a static crawl, so every later check reports clean for them because it never saw them -
the absence of a test, not the absence of a problem. Measured rather than asserted: a crawl of the
real local Juice Shop container (an Angular application) found **13 endpoints and 0 parameters**, all
static assets plus the root, and the run recorded `spa_shaped=1` off the target's own root document.
A thin result there is the PASS condition; a later change that inflates it by guessing at routes is
the defect. Supplying an OpenAPI spec to that same target took it to 16 and removed the gap.

**What DAST-04 deliberately did not build**, so the boundary is not rediscovered: the authenticated
crawl pass. The crawl runs unauthenticated and records a `coverage_gap` saying so; DAST-03
(`auth.sh`) owns the session and was built in parallel with this ticket, so the authenticated pass
plugs into that session when it exists rather than being stubbed here.
One correction this ticket made outside its own files: `modules/dast/run.sh`'s inventory
`coverage_gap` said "no crawler has run", which `crawl.sh` landing makes FALSE - it is emitted before
the crawl phase runs in the same run, so `run.json` contradicted itself, naming an empty surface in
one record and 13 endpoints in another. It now says what is true (no inventory was available as
INPUT) and points the reader at the file rather than the sentence.

**DAST-05 (`modules/dast/passive/headers.sh`) has landed - a TIER 2 check, built in parallel with its
peer DAST-06 (`passive/cookies.sh`), which reached `dev` first and is what actually created
`modules/dast/passive/`.**
It ships `headers_engine.sh` (the pure half: the response-header reader, the CSP/HSTS/Referrer-Policy
parsers, the endpoint chooser), `headers.sh` (the phase script `dast_run_phase` sources),
`checks.rules` (eleven `DAST-HDR-*` script checks, all tagged `passive`) and `recommended-headers.txt`
(the vendored, operator-editable roll-up list).  `tests/suites/dast-headers.sh` is the proof - 153
assertions, no network and no Docker, driven from recorded response heads replayed into
`lib/http.sh`'s own capture sink.  `docs/STEP5-DAST-PLAN.md`'s own DAST-05 landing note is the
authority for the detail; five things about it are worth carrying here because a peer ticket
(DAST-07..DAST-11 are all building against the same surface) will otherwise rediscover them the
expensive way.

- **`http_request_capture`'s header sink ACCUMULATES every redirect hop, so a whole-file match reads
  the WRONG response.**  A `grep '^strict-transport-security:'` over the capture finds the header the
  302 set and reports it as the delivered page's - backwards for the one header whose absence on the
  final response is the finding.  `hdr_parse_capture` resets on every `HTTP/x.y NNN` status line, so
  only the last block survives; removing that reset turns two assertions red, which is how it is
  known to be load-bearing rather than assumed.
- **This directory's script-check registry USED to be a single shared `checks.rules` and is now one
  `checks-<name>.rules` per owner** (`docs/FOUNDATION.md` tension 29; DAST-05's records live in
  `modules/dast/passive/checks-headers.rules`).  When DAST-05 landed, §9's path table gave the §9.5
  schema to "any file named `checks.rules`, at any depth" and made every other path `E070`, so this
  ticket's own attempt at a per-ticket `headers-checks.rules` was refused - note that SUFFIX spelling
  is *still* `E070` today; the row that was added legalises the `checks-` PREFIX only.  The
  append-only "resolve a conflict by keeping BOTH blocks" rule that followed from the shared file is
  retired for this directory, and still stands for `modules/dast/active/checks.rules` and
  `modules/dast/checks.rules`, which were not split.  The engine file is named
  `headers_engine.sh` for the opposite reason - a `passive_engine.sh` would be shared scaffolding
  three parallel tickets each believed they owned, so a peer that needs the same response reader
  should LIFT it deliberately rather than fork it.
  **That lift has since happened, and the reader now lives in
  `modules/dast/passive/response_engine.sh`** - see its own ADR block, and the "the shared response
  reader" bullet below.  `headers_engine.sh` keeps the CSP/HSTS/Referrer parsers and the
  recommended-header loader, and sources the reader like everyone else.  `hdr_endpoints_load` stayed
  behind under its own name too, but only as a thin wrapper - the endpoint CHOOSER it names has since
  lifted into `response_engine.sh` as well, alongside its three siblings; see the "the shared response
  reader" bullet's own correction below.
- **One finding per check per target, located deterministically.**  A header is configured once per
  application, so a per-endpoint emit reports one misconfiguration ten times.  Each check accumulates
  across the (capped, path-template-deduped) endpoint set and emits ONCE, at the first endpoint in a
  fixed order - the operator's own `base-url` first, then the inventory `LC_ALL=C`-sorted - with
  "observed on N of M responses" in the evidence.  The determinism is what stops the fingerprint
  churning when the crawl reorders.  Eleven check ids rather than one because the DAST location
  profile carries no component naming the DEFECT, so a missing CSP and a weak HSTS on one page would
  otherwise collide and dedupe to one finding.
- **Applicability is tracked per check and an INAPPLICABLE check is never in `checks_run`.**  HSTS is
  not evaluated at all on a plaintext response (RFC 6797 §7.2 has the browser ignore the header);
  CSP-absence and framing are document-only, while `nosniff` is not.  A run that saw only plaintext
  records `headers_check_not_applicable` naming the uncovered ids instead of reporting them tested.
- **A "configurable" knob did not have to be a `config/scanner.conf` key at landing time, and a
  follow-up ticket has since given it one anyway.**  DAST-05 shipped a vendored, auditable data file
  plus a documented environment seam (`SCOURSH_DAST_RECOMMENDED_HEADERS_FILE`), exactly as
  `SCOURSH_DAST_SQLI_PAYLOAD_DIR` does for payloads, because §9.6.1's key set was frozen and adding a
  key then would have widened a tier-2 ticket into a format change six peers then building in parallel
  would have had to rebase onto.  Once those peers had landed, "Give the DAST recommended-header
  roll-up a config/scanner.conf key" added the `recommended-header` key (repeatable, §9.6.1) as the
  now-primary source, with the vendored file and its environment seam kept as the fallback
  `hdr_load_recommended` (`modules/dast/passive/headers_engine.sh`) reaches for when the key is unset -
  see that function's own header for the exact precedence.

**DAST-10 (`modules/dast/passive/leakage.sh`) has landed - the third tier-2 check, and the first whose
whole design problem is FALSE POSITIVES rather than detection.**
It ships `leakage_engine.sh` (the pure half), `leakage.sh` (the phase script `dast_run_phase` sources),
five `DAST-LEAK-*` records in `modules/dast/passive/checks-leakage.rules` (appended to the
directory's then-shared `checks.rules`; tension 29 has since split that file), and
`tests/suites/dast-leakage.sh` (154 assertions, no network and no Docker, driven from recorded
head/body pairs replayed into `lib/http.sh`'s own two capture sinks).
Five families, five check ids - a stack trace or debugger page (CWE-209), an infrastructure-disclosing
response header (CWE-200), an email address outside a published contact link (CWE-200), a credential or
internal URL in served JavaScript (CWE-540), and the third-party origin inventory (CWE-829,
**informational**).
Five ids rather than one because `check_id` is a fingerprint component and the DAST location profile
carries no component naming the DEFECT, so two families firing on one path would collide on one
fingerprint and `findings_merge` would keep whichever won the sort.
Six things are worth carrying here.

- **Every one of the five families is defined by what it REFUSES to report, and each refusal is pinned
  by a negative fixture the naive reading flags.**  A stack trace needs a STRUCTURED FRAME - a source
  file plus a line number - never a framework name or the word "error", because otherwise every branded
  404 on the internet is a finding.  An infrastructure header needs its VALUE to name an unroutable
  address or a reserved-internal DNS suffix; the header NAME alone only selects a candidate, so
  `Via: 1.1 varnish` and a Fastly POP code `X-Served-By: cache-lhr7364-LHR` are NOT flagged - a dotless
  token is genuinely ambiguous between a product name, a POP code and an internal hostname, and
  flagging the shape would flag every CDN customer.  An email published as a `mailto:` link is
  deliberate and is subtracted wherever else it appears; so are RFC 2142 role aliases and a "domain"
  whose last label is a file extension (`logo@2x.png` in an `srcset` matches every naive email regex
  ever written).  A JS-config finding subtracts a public-by-design ALLOW-LIST first - a Stripe
  publishable key, a Google browser API key, an analytics id - because those are what a credential is
  designed to look like.  A third-party origin subtracts the response's own host and its registrable
  domain.
- **The suite asserts the DIFFERENCE, not the absence.**  For each family it runs the naive reading
  inline, asserts the naive reading DOES fire on the fixture, then asserts the shipped one does not,
  then asserts the shipped one still fires on a real positive.  A test that only said "no finding"
  would pass equally well against a check broken into silence.  Confirmed by measurement rather than
  by reasoning: eight deliberate mutations - the naive keyword trace match, the dotless-token internal
  host, the dropped `mailto:` subtraction, the dropped file-extension rejection, the dropped
  public-key allow-list, the dropped same-site subtraction, a truncating body reader, and a header
  reader that stops resetting per hop - each took the suite red (1 to 7 failures apiece).
- **A candidate secret's VALUE never reaches the finding.**  Family 4 reports the key name, a
  description of the matched shape and the value's LENGTH.  A finding that quotes the credential has
  copied it into the report, into the run's shard file and into the operator's scrollback -
  `rules/redaction.rules` would catch many of these on the way out, and not carrying the value is the
  control that does not depend on that list being complete.
- **A minified bundle is CHUNKED, never truncated at the line cap.**  A webpack bundle arrives as one
  900 KiB line; a line-cap read inspects its first 4 KiB and silently declares the other 99% clean,
  which is exactly the overstated coverage `docs/DESIGN.md` §15 forbids.  A token straddling a chunk
  boundary is the accepted cost, and it can only cause a MISS, which is this family's stated bias.
- **`leakage_engine.sh` SOURCES the shared response reader rather than copying it.**
  `hdr_parse_capture` resets on every status line because the capture sink accumulates every
  redirect hop, and a second implementation here would be re-earning that lesson and putting two copies
  of it in one directory.  It used to source `headers_engine.sh` for it, and the "lift into a shared
  `passive/response_engine.sh`" that file's own header asked for was filed as its own ticket rather
  than performed under parallel peers; **that ticket has since landed** - see "the shared response
  reader" bullet below.
- **Two emission grains, deliberately.**  A stack trace and a bundled credential are properties of ONE
  HANDLER, so they emit once per path and two leaking paths are two findings.  An internal proxy
  header, the address set and the third-party origin set are properties of the APPLICATION, so they
  accumulate and emit once with the affected/tested count - the same reasoning `passive/headers.sh`
  applies to all of its checks.  Every family no fetched response was applicable to is recorded as a
  `leakage_family_not_applicable` coverage_reduction and is kept OUT of `checks_run`, so a run that
  only ever fetched images never reads as having tested served JavaScript.
- **What DAST-10 deliberately did not build**: provoking an error to harvest its trace.  That raises
  this family's recall and it is active probing, out of scope for §7.1 and for this ticket.

**Historical note (updated 2026-09-21): this first-run `SCOURSH_DAST_ENDPOINTS` defect is closed.**
`modules/dast/run.sh` now refreshes the export after crawl inventory is written; the text below records
the original ordering failure.
`modules/dast/run.sh` calls `dast_inventory_read` and exports the two inventory paths BEFORE the phase
loop starts, while `crawl.sh` writes `reports/<run>/inventory/{endpoints,parameters}.json` several
phases later in that same loop.  Any consumer that trusts the export alone therefore sees no surface on
exactly the run that has just discovered one - and
`modules/dast/active/inject_engine.sh`'s `inject_inventory_load` does trust it, which means
`active/sqli.sh` tests nothing on a standalone `scan.sh dast` run today.  `headers.sh` falls back to
`$SCOURSH_RUN_DIR/inventory/endpoints.json` for itself and pins the fallback with a test; the export is
`modules/dast/run.sh`'s to fix and is filed as its own ticket rather than changed under six peers.

**DAST-29 (`modules/dast/authz.sh`) has landed - the §7.4 object-level authorization (IDOR) and
excessive-data-exposure checks, and the first tier-5 phase whose script sits at the TOP LEVEL of
`modules/dast/`.**
It ships `authz_engine.sh` (the pure half: candidate extraction from DAST-04's frozen inventory, the
oracle, the field scan), `authz.sh` (the phase `dast_run_phase` sources), the new shared
`modules/dast/checks.rules` (four `DAST-AUTHZ-*` script checks, all `tags: active` and all
`requires-identities: 2`), and the vendored, operator-editable `modules/dast/sensitive-fields.txt`.
`tests/suites/dast-authz.sh` is the proof - 189 assertions, no network and no Docker, driven from a
scripted SERVER keyed on (path, identity) rather than a canned-status queue, because the correctness
of this check IS which identity is served which object and a queue lets a probe pass by asking for the
wrong thing in the right order.
Its section H is the six defects a QA pass found on the first landing; every one of them was observed
red against the shipped code and green after the fix, and five of the six were false or missing
COVERAGE records rather than wrong findings - which is this module's own most expensive failure class
and is where to look first when changing it.
Nine things about it will otherwise be rediscovered the expensive way; each was measured by writing
the wrong version and watching a named case go red, not reasoned about.

- **"Public" is DIGEST EQUALITY with an identity's own response, never the anonymous status code.**
  The anonymous control is required at all - without it every public object on the target is reported
  as a cross-user read - but reading a 2xx as "public" silences every real finding on any application
  that answers a logged-out request with a 200 login page, which is the overwhelmingly common shape.
  That failure reads as a CLEAN REPORT, which is the direction that ships. Case C4 goes red under it.
- **A shared object is TWO different check ids, and which one is decided by a refusal observed
  ELSEWHERE under the same path template.** `DAST-AUTHZ-IDOR-01` (high confidence) needs a witness
  that this endpoint enforces per-object ownership at all - one identity served a reference the other
  was refused; without one it is `DAST-AUTHZ-CROSS_IDENTITY_READ-01` (medium), an observation about a
  possibly-shared resource. One id is not an option: the DAST location profile carries nothing naming
  the defect, so the two would hash to one fingerprint and `findings_merge` would keep whichever
  sorted first. The whole group is therefore probed BEFORE anything is emitted, since the witness can
  arrive on the last reference. Cases C1 and C2 fail under the opposite readings.
- **Read-only is enforced at CANDIDATE SELECTION (`_authz_method_ok`), not at the call site.** A
  POST/PUT/PATCH/DELETE inventory entry never becomes a candidate, so no code path can reach a
  mutation even if a later edit forgets to check - and the guarantee is asserted over a REQUEST LOG,
  the only form of the claim a test can falsify.
- **HEAD is READ-ONLY AND STILL REFUSED, under its own counter, and folding it into the
  mutating-method count is the mistake.** RFC 7231 §4.3.2 gives a HEAD response no body, and every
  oracle here compares response BYTES, so a HEAD candidate spends two requests to reach a verdict that
  cannot exist. Worse, it reached one: an empty digest on both sides landed in the "bytes differed"
  arm, which the phase reports as "readable by BOTH identities but returned different bytes to each" -
  false for a HEAD - while the exposure pass's `-s` test reported the same zero-byte body as
  `response_too_large_to_field_scan cap=524288`. TWO factually wrong coverage records from one
  admission. `authz_body_is_empty` now exists precisely so "no body" and "too big" are never the same
  question; a 204 or an empty 200 on a GET hits the identical trap. Cases H2a-H2d.
- **A 401 is an AUTHORIZATION REFUSAL here, and `dast_auth_request` must not be used for the probes.**
  §7.0's transparent re-auth is right everywhere else - a 401 there means the session expired - and
  exactly inverted in a check that deliberately asks one identity for another's object. Routed
  through it, the first foreign reference answered 401 triggered a full re-login, the retry's 401
  marked that identity `failed` for the WHOLE RUN, and the probe returned 1 - so the enforcement
  witness was discarded, a real IDOR was downgraded to the medium-confidence observation, and every
  later DAST check needing that identity skipped. On any token API that refuses with 401 rather than
  403 that is a false clean result bought with a login storm, and it left the `401` arm of
  `authz_status_refused` documented but unreachable. `authz_probe_as` discriminates instead: an
  identity that has ALREADY received a 2xx this pass has a demonstrably live session, so its later 401
  is a refusal and costs no login; otherwise §7.0's refresh applies ONCE per identity per pass, and a
  retry that is 401 too is reported as a refusal WITHOUT marking the identity failed. Both halves are
  pinned (H6, H6b) because the naive fix for each is the other's bug - treating every 401 as a refusal
  makes an expired session read as an application enforcing authorization on every reference.
- **`loc_method` is the method that was requested, never a constant.** The DAST location profile is
  `target method path_template param_location param_name` and `authz_group_key` discriminates on the
  method too, so a hardcoded `GET` collapses two groups this pass deliberately kept apart onto ONE
  fingerprint and `findings_merge` drops whichever sorts second - the exact collision
  `modules/dast/checks.rules` says the four ids exist to prevent. It also made the field contradict
  the finding's own evidence prose, which interpolates the real method. H1 asserts it on the
  FINGERPRINTS, not on the field alone.
- **`checks_run` is written from the ids that EXECUTED, not from the passes that were entered.**
  `lib/records.sh` defines it expressly so a reader can tell "this check ran and found nothing" from
  "this check was never loaded", and `DAST-AUTHZ-OTHER_IDENTITY_DATA-01` defeated that: it was
  recorded as run on every authenticated run with an inventory, including the ones where it could not
  possibly run. `rules/RULE-FORMAT.md` §9.6.2 makes `username` optional and applicable only to
  `form`/`oauth2-password`/`srp`, so a `bearer`, `api-key`, `oauth2-client` or `external` identity -
  the dominant shape for the API targets this check is aimed at - supplies no identifier at all. The
  passes now append to `_AUTHZ_CHECKS_EXECUTED` and `_dast_authz_record_checks_run` writes a
  `check_not_executed` reduction for every id missing from it. H3.
- **A count in a coverage record must describe what was EXAMINED, not what exists.** An inventory
  entry is dropped for its method or its scope BEFORE its path is inspected, so on an inventory of
  forty POST endpoints "no entry carried an object-reference-shaped value" is simply false - they were
  never looked at. The `ncand == 0` reason now carries `skipped_method` / `skipped_head` /
  `skipped_scope` and says so, and `_dast_authz_record_skips` runs on BOTH branches, because the
  deliberate "object-level authorization on write endpoints was NOT assessed" gap used to be dropped
  on exactly the inventory where it was the only true thing to say. H4. In the same family: the
  exposure-endpoint cap used to `break` with no counter, the one bound in a file whose header promises
  "reaching one is never silent" (H5), and `_AUTHZ_REFS_TESTED` was incremented before the probes, so
  references that produced no usable request were reported as probed (H7).
- **What an object reference IS comes from `lib/findings.sh`'s `path_template_of`, and the suite
  asserts the two AGAINST EACH OTHER rather than restating the four shapes.** Disagreement in either
  direction is a real defect: probing a segment the fingerprint treats as a literal splits one
  endpoint's findings, and skipping one it collapses leaves the check with no candidates on an
  endpoint whose findings it would happily merge. A slug (`/users/jane`) is deliberately NOT a
  reference - admitting path words spends the request budget on `/about` - and that narrowing is a
  recorded gap, not a claim slug-keyed IDOR does not exist.
- **The exposure pass reads FIELD NAMES and never field VALUES, and the "other identity" needle is a
  pure-bash substring test rather than a `scan_match`.** The needle is an identifier out of
  `config/auth.conf`, a mode-600 credential file, and every engine this repository wraps takes its
  pattern on argv (tension 9 handling rule 1); bash function arguments are not argv. The needle is
  never echoed into a finding either - the evidence names the identity LABEL. Both are pinned by
  asserting the planted value appears NOWHERE in the shard, which is meaningful because the shard
  escapes only backslash, tab, CR and LF, so a copied plain value really would be visible.
- **Every skip path returns 0 with a RECORDED reason - the ticket's own "skip cleanly and say why, not
  fail".** No `--authed`, one authenticated identity where two are configured, no inventory, an
  unreadable field list: each records a `coverage_reduction` plus a human-readable `coverage_gap`, and
  the suite asserts the exit status AND the reason for each, because silence here reads as "this
  application enforces object-level authorization", the single most expensive way for this check to be
  wrong.

**One testing lesson from this ticket that is not specific to it: never assert a check id against raw
shard text.**
A finding carries its own remediation prose, and `DAST-AUTHZ-CROSS_IDENTITY_READ-01`'s deliberately
NAMES `DAST-AUTHZ-IDOR-01` in it ("unlike DAST-AUTHZ-IDOR-01, it saw no evidence ...") so a reader
knows which of the two they are holding.
A substring test over the shard therefore finds the confirmed id on a run that emitted only the
observation: `assert_not_contains` fails on correct behaviour, and - the expensive half -
`assert_contains ... IDOR` would PASS on the rejected "always emit the confirmed id" implementation.
`tests/suites/dast-authz.sh`'s `_shard_check_ids` decodes through `lib/findings.sh`'s own
`finding_decode` for that reason; any suite asserting on ids should do the same.

**DAST-30 (`modules/dast/passive/transport.sh`) has landed - a §7.4 TIER-5 check that RUNS AT TIER
`passive` and lives in `modules/dast/passive/`, which is the one thing about it most worth knowing.**
It ships `transport_engine.sh` (the pure half: the sub-resource extractor, reference resolution, the
endpoint chooser, the sensitivity scan and the redirect verdict), `transport.sh` (the phase script),
and five `DAST-TRANSPORT-*` checks in `modules/dast/passive/checks-transport.rules` (appended to the
directory's then-shared `checks.rules`; tension 29 has since split that file),
alongside the blocks DAST-06, DAST-05, DAST-10 and DAST-11 each appended to the same file.
`tests/suites/dast-transport.sh` is the proof
(109 assertions, no network, no Docker, driven from recorded response heads AND bodies).
`docs/STEP5-DAST-PLAN.md`'s own DAST-30 landing note is the authority for the detail; five things are
worth carrying here.

- **The phase table row MOVED, from `transport.sh:active` to `passive/transport.sh:passive`, and this
  is the first exercise of the mechanism `modules/dast/engine.sh`'s phase table always specified for
  it** ("a later ticket whose checks legitimately carry a LOWER type tag than the tier its row
  declares here must change that row in the same change and say why").  DAST-02 transcribed every
  tier-5 row from `docs/DESIGN.md` §7.4's section HEADING, which is right for its other four scripts
  and wrong for this one: nothing here mutates target state, §7.4's own wording for this bullet calls
  it a complement to "the TLS **passive** check", and at `active` it would never run at all, because
  `--intensity` defaults to `passive` and anything above it additionally requires `--i-own-target`.
  A row left at `active` is not a conservative choice - it is a check that is dead code on every
  ordinary run.  `tests/suites/dast.sh`'s phase-table coverage list names `passive/transport.sh` and
  moved in the same change.
- **A plaintext `<a href>` is NOT mixed content, and the naive reading is a flood rather than a
  miss.**  A hyperlink loads nothing into the secure document.  Matching `http://` anywhere in the
  body fires on every external link on every page, so a plaintext footer link outranks a login bundle
  fetched over port 80.  The extractor emits `nav` references ANYWAY, so the suite can assert their
  absence from the findings - a class that is never emitted cannot be tested for - and the run
  records a `notes` count so an operator who sees the link in their own markup knows the phase
  decided rather than missed.
- **The plaintext URL is requested with `max_redirects` 0, and without that the redirect check cannot
  exist.**  `http_request` follows redirects internally and reports the FINAL status, so a correct
  301-to-HTTPS and a page served on port 80 both come back `200`.  Two neighbours fail the same way
  under the obvious "is it a 3xx" test: a 301 to another `http://` URL does not leave plaintext, and a
  scheme-relative `Location` is resolved by the browser against the CURRENT scheme.
- **`crawl_html_extract` is deliberately NOT reused, and `hdr_endpoints_load`'s dedup key deliberately
  IS NOT borrowed.**  The former skips `<script>`/`<style>` wholesale and emits nothing for `<img>`,
  because it inventories NAVIGABLE endpoints - the archetypal mixed-content references are invisible
  to it by design, and widening it would change a frozen inventory contract six tickets read.  The
  latter dedupes by path template alone, which collapses `http://h/login` and `https://h/login` into
  one candidate and so drops the plaintext twin that IS the finding; this phase keys on
  (scheme, path template).  Everything else about the chooser is kept in step with it rather than
  re-argued.  The response READER is reused unforked (`hdr_parse_capture` and friends), because its
  reset-on-every-status-line is the most dangerous parse in the tier and two copies is two chances to
  lose it; the shared-file lift `headers_engine.sh` asked for was DAST-05's follow-up and **has since
  landed** as `modules/dast/passive/response_engine.sh`, which this file now names directly.
- **A test that passes under both the correct and the rejected reading was found here by MUTATION,
  not by review, and it is worth knowing which one.**  "A protocol-relative reference produces no
  finding" pins nothing: it passes both when the reference is properly resolved AND when anything
  without its own scheme is simply skipped, because only an absolute `http://` reference can be mixed
  content on an https page at all.  What discriminates is the ACCOUNTING - `_TR_REF_TOTAL`,
  "references this check could judge" - which under the skip silently becomes "references that
  happened to be written absolutely".  Every decision in this family was re-checked by breaking the
  implementation and watching the suite go red; three of the five needed no change and one assertion
  had to be reworded because it claimed a discrimination it did not have.

**What DAST-30 deliberately did not build**: any TLS inspection (DAST-07 owns the connection, the
certificate and the cipher suite; this family opens no connection of its own), any HSTS check
(`DAST-HDR-HSTS_*` is DAST-05's, and `NO_HTTPS_REDIRECT`'s remediation names it as the companion
control rather than restating it), and any cookie-attribute check (`DAST-COOKIE-NO_SECURE-01` is
DAST-06's; this family records only that a cookie was ALREADY sent in the clear).  It also REQUESTS no
sub-resource: a discovered `http://` script URL is classified from the markup and never fetched, so an
out-of-scope reference is still reported - a third-party CDN over plaintext is the commonest real
mixed-content case and is out of scope by definition, so dropping it would be a false negative on
exactly the case that matters most.
**DAST-08 (`modules/dast/passive/cors.sh` plus `cors_engine.sh`) is tier 2's fifth check.**  Its own
commit message describes creating `modules/dast/passive/` and a shared, appended-to `checks.rules` -
true when the ticket was originally written, but DAST-06 reached `dev` first and already created the
directory (see DAST-05's paragraph above), and tension 29's split (also above) already replaced the
shared file by the time this ticket actually landed, so its three CORS check ids were seeded directly
into `modules/dast/passive/checks-cors.rules` rather than into a shared file that no longer exists.
`docs/STEP5-DAST-PLAN.md`'s DAST-08 landing note is the authority for the detail; three things about it
bind every OTHER tier-2 ticket and so belong here rather than only there.

- **Historical note (updated 2026-09-21): `dast_check_selected` now exists in `modules/dast/engine.sh`.**
  The text below records the pre-landing selection gap. `modules/dast/active/sqli.sh` calls the shared
  predicate behind a `declare -F dast_check_selected >/dev/null` guard and
  `modules/dast/passive/cors.sh` does the same, so both respect tension 15's per-check selection;
  `--profile-scan`/`--intensity` narrowing reaches the module's script checks (the PHASE-level intensity
  gate in `dast_run_phase` is a separate, working mechanism and is not affected).
  Keep the guard rather than writing a local copy; the function belongs in `modules/dast/engine.sh`,
  which is exactly the file a parallel tier-2 ticket is most likely to be editing.  It is filed as its
  own ticket.
- **A §7.1 check that sends a request is still passive, and the contract is "no mutation of state", not
  "no traffic".**  `cors.sh` is the worked example: only GET/HEAD endpoints from the inventory are
  requested, one request per distinct route, no request body, no response-body capture sink, no
  redirect followed, and everything through `http_request`.  Assert those against a REQUEST LOG rather
  than a return value - `tests/suites/dast-cors.sh` section D is the pattern, and it is what catches a
  probe that quietly starts requesting a POST route.
- **A response-header read is case-INSENSITIVE on the field name, and that is a coverage control
  rather than a nicety - it binds DAST-05 and DAST-06 as much as this ticket.**  RFC 7230 §3.2 makes
  field names case-insensitive and HTTP/2 (RFC 7540 §8.1.2) REQUIRES them lowercase on the wire, so a
  target behind any HTTP/2 edge answers `access-control-allow-origin:` and a matcher spelling the RFC
  6454 form byte-for-byte reports every one of them clean - a silent false negative on the most common
  production deployment shape, indistinguishable from a genuinely absent header.  `cors_header_last`
  passes `-i` through `scan_match` (never a bare grep, tension 4); both bound engines accept it
  identically (`grep -E -i`, `rg -i`), the same way `scan_match_offsets` already passes `-b -o`.
  DAST-08's first draft documented the property in a comment and omitted the flag from the pattern,
  and only `tests/suites/dast-cors.sh`'s lowercase fixtures - one at the reader level, one end to end -
  caught it; a suite that recorded only RFC-spelled fixtures would have certified it green.
- **A scratch file in a DAST phase is created with `mktemp`, never with a name built from `$BASHPID`.**
  Every one of these paths is spelled `${SCOURSH_SCRATCH:-${TMPDIR:-/tmp}}/...`, and that fallback is
  reached by every standalone-engine caller - including this repository's own suites - so a pid-derived
  name is one a local user can predict and pre-create as a symlink that the process then writes
  *through*: `scan_match` truncates whatever it points at, and a response-header capture sink deposits
  the target's own headers wherever someone else chose (CWE-377 via CWE-59). `lib/http.sh`'s
  `_http_transport_default` already had the right idiom (`mktemp ... XXXXXX` plus `chmod 600`); DAST-08
  shipped the wrong one in both of `cors_engine.sh`'s scratch paths and corrected it in the same
  ticket. `tests/suites/dast-cors.sh` section A2 pins it by PLANTING the pre-fix name as a symlink over
  a canary and asserting the canary survives - and note that its `_plant_symlink` helper **sets** a
  variable rather than printing one, because a `VICTIM=$(_plant_symlink ...)` runs in a subshell with
  its own `$BASHPID` and so plants a name the code under test never computes; that first draft passed
  against the vulnerable spelling, which is the failure mode this file's own testing rule exists to
  catch.

**DAST-09 (`modules/dast/passive/banner.sh`) has also landed - a §7.1 passive check, and the ticket
that creates `docs/VERSIONS-DB.md`.**
`modules/dast/passive/` already existed by the time it landed (DAST-06 created it first, per above),
and it lands after the tension-29 split above is already in effect for its peers, so its three check
ids are seeded directly into their own `modules/dast/passive/checks-banner.rules` rather than a shared
`checks.rules` - the same convention DAST-08's `checks-cors.rules` already follows, never the retired
shared file `tests/suites/dast.sh` asserts is gone.
The split is `modules/sast/`'s, one level down and identical to `auth.sh`/`crawl.sh`:
`passive/banner_engine.sh` is the pure half (header/meta/bundle extraction, product-key normalisation,
the `data/versions.db` lookup - no socket, no host named anywhere in it) and `passive/banner.sh` is the
phase script `dast_run_phase` sources.
Five things about it are worth carrying here, because a later ticket will otherwise rediscover them the
expensive way:

- **`docs/VERSIONS-DB.md` is the normative format for `data/versions.db`, and since the 2026-09-21
  advisory-data split the file carries ONE namespace, the literal `banner`.** When DAST-09 landed it
  also held every SCA ecosystem's rows beside `banner`; `docs/FOUNDATION.md` tension 25's split
  amendment moved those to `data/advisories.db` only, and every SCA/image refresh prunes legacy
  non-banner rows out of `versions.db`. The banner namespace has had an importer since
  (`tools/vendor-engines.sh advisories banner`, below; that document's §5 is its refresh procedure).
- **The scanner does an exact table lookup and NOTHING else.** There is deliberately no "1.18.0 looks
  older than 1.27.0" heuristic: that is version-range arithmetic, which tension 25 moved off the scanner
  onto the networked box that has each ecosystem's real tooling. Do not add one here.
- **A missing or `banner`-less list degrades ONE sub-check, never the phase.** `versions_db_absent` and
  `versions_db_no_banner_rows` are distinct recorded reasons (a fresh clone is the second), the two
  disclosure checks still run, and a discovered product with no row of any version is counted into one
  `versions_db_product_unknown` roll-up - so "the list has never heard of this component" can never
  render as "this component is fine". The out-of-date finding also carries the list's own `# generated:`
  stamp, because a stale list produces false NEGATIVES, which is the failure mode that hides.
- **Identity: the version is part of the finding's key for `OUTDATED_COMPONENT` and NOT for the two
  disclosure checks**, and the asymmetry is the point. "This endpoint discloses its jQuery version"
  survives an upgrade and must keep one identity; "this endpoint runs jQuery 3.4.1, which the list
  names" is a claim about 3.4.1 and must go `fixed` when it changes. Three check ids rather than one for
  the same reason the three SQLi techniques have three: the DAST location profile carries no "kind"
  component, so one id would collide a name-only disclosure with a known-vulnerable-version hit on the
  same endpoint and `findings_merge` would silently keep one.
- **Passive means passive.** One plain GET per endpoint the DAST-04 inventory already recorded, GET/HEAD
  only (a POST endpoint is counted and skipped, and the skip is reported), no crawling, no invented URL,
  and every request through `http_request` - so the limiter, budget, breaker and DAST-32 ceilings all
  bind it. `tests/suites/dast-banner.sh` (69 assertions) drives the whole thing from recorded responses
  with a stubbed transport and asserts on the REQUEST LOG, so "it did not dial the POST endpoint" is
  measured rather than asserted.

**This block used to read "no DAST-0x ticket is picked up until step 3's outstanding rule packs and
step 4's SCA half are both complete on `dev`"; BOTH halves of that gate are now discharged, so it is
gone rather than narrowed.**
The generated block above reports SCA at 6 of 6 ecosystems and SAST at 10 of 10 artifacts, each with
none outstanding, and it remains the live answer if this paragraph is ever in doubt: `nosql.rules`
(4 checks) and `ldap.rules` (3 checks) - the last item the gate was waiting on - are landed and
exercised by `tests/suites/sast.sh`, which reports 130 passed, 0 failed.
**The gate is recorded here rather than deleted because its reasoning held rather than evaporated: it
was a SEQUENCING preference inherited from `docs/DESIGN.md` §13's build order, never a technical
dependency, and it was discharged by the work landing rather than by being argued away.**
No DAST ticket consumes a SAST rule pack, and DAST-01 - the tension-16 rate limiter with its per-run
request budget and circuit breaker - touches `lib/http.sh` only, on top of `lib/core.sh`'s mkdir-mutex
and scratch-dir primitives that shipped at step 1, so step 5 is startable now with nothing in front of
it.
**One ordering constraint was internal to step 5 rather than a gate on starting it - DAST-01 must land
before anything issues real HTTP traffic - and it has been satisfied.**
Until the limiter and the budget are hooked into `http_request`, `--jobs` multiplies the request rate
against a live endpoint with no throttle at all - tension 16's own per-process-state failure, the same
one that leaves the breaker unable to trip - which is why DAST-01 heads the plan's tier 0, and that
tier blocks all of tiers 1 to 5.
DAST-01 landed first and the rest of tier 0 landed on top of it, so no ticket has yet issued a request
before the controls that bound it existed.
**A local, authorized DAST test target has already landed, ahead of DAST-01.**
`tools/dast-test-target.sh` and `tools/dast-test-identities.sh` start a pinned, self-hosted OWASP Juice
Shop container and provision two distinct throwaway identities in it, authorized by
`tools/dast-test-target/scope.conf` and `docs/DAST-TEST-TARGET-AUTHORIZATION.md`'s written record, with
`tests/e2e/dast-target-smoke.sh` as an opt-in (Docker- and network-requiring, so not in
`tests/run-tests.sh`'s default list) end-to-end proof that the target is reachable, that `lib/http.sh`'s
scope gate really does refuse everything else, and that the two identities' basket-IDOR case is real.
**That smoke test has now been observed passing end to end for the first time: 19 of 19 assertions, 0
failures, against a live local Juice Shop container.**
The target served; the scope gate admitted the authorized target and refused both a different port on
the same host (`DTT_PORT + 1`) and an unrelated host; `http_request` exited 3 (`SCOURSH_EXIT_SCOPE`)
against an unauthorized host; and the two provisioned identities produced a real cross-user
broken-access-control case for DAST-29 (`authz.sh`) to assert against once it exists.
Until that run this tooling had been reviewed as code but never watched working, which is a weaker
grade of evidence - do not write it back down to one.
Target *acquisition* was the blocker that ticket closed, not step 3 or step 4 completion - but it means
DAST-01 onward already has something to build and test against, and does not need to plan or authorize
a target of its own.
See `docs/STEP5-DAST-PLAN.md`'s own section on this for the two conventions worth knowing before
building against it.

**DAST-35 (the "no bundled scan target" lint) has also landed, ahead of DAST-01 - it has no dependency
on anything in this plan and its own row says "can land immediately".**
Three checks now live in `tests/lint-shell.sh`, in the same one-exemption-with-a-stated-reason shape
the file's own tension-19 "no bypass" check already uses: `config/` ships `scope.conf.example` only,
never a real `scope.conf`; `scope.conf.example`'s own `base-url` names an RFC 2606/6761 reserved
example domain; and no shipped script, rule or config file anywhere in the tree carries a
`base-url`/`extra-host` record naming anything other than a reserved example domain or a
reserved/non-routable IP literal - `tools/dast-test-target/scope.conf` is exempt **by path**, not by
pattern, exactly as `docs/DAST-TEST-TARGET-AUTHORIZATION.md` already authorizes.  Landing this needed
one small, additive change to `tests/lint-shell.sh` itself, which every other check in the file now
also benefits from: an optional first argument, `SCAN_ROOT` (default `$ROOT`), the same convention
`tests/lint-aws-readonly.sh` already established, so the lint can run against a disposable fixture tree
instead of the real repository.  `tests/suites/dast35-lint.sh` is the meta-test - both directions for
each of the three checks, plus the path exemption proven both ways (the authorized file passes at its
real path; a byte-identical copy at any other path fails) - and `tests/run-tests.sh`'s `SUITES` array
now names it.  See `docs/STEP5-DAST-PLAN.md`'s DAST-35 row and the landing note just below it for the
full detail, including the one deliberate asymmetry worth knowing: loopback (`127.0.0.0/8`, `::1`) is
NOT in the generic "safe" IP set that private/link-local/CGN/TEST-NET literals sit in, because unlike
those, a bare loopback address means "whatever this operator's own machine happens to be running" for
every installation - it is allowed only via the one authorized file's path exemption.

**Step 6 (Cloud/AWS): `modules/cloud/aws/` is complete for the live-checks half - all 30
`docs/DESIGN.md` §8.1 services have landed (CLOUD-05 through CLOUD-34) - and five things about it are
easy to get backwards.**
`docs/STEP6-CLOUD-PLAN.md` is the per-ticket sub-ticket plan and the authority for landing detail
(CLOUD-01 through CLOUD-34, POSTURE-01 through POSTURE-04); only the `posture/` phase (POSTURE-02
through POSTURE-04) remains outstanding.

**CLOUD-02 landed multi-account iteration** (`modules/cloud/aws/regions.sh` section 5:
`cloud_org_accounts_resolve`, `cloud_assume_role_arn_for`, `cloud_assume_role`,
`cloud_assume_role_clear`; `modules/cloud/aws/run.sh`'s `_cloud_run_multi_account` and the
`_cloud_scan_one_account` extraction it shares with the single-account path) and closed out CLOUD-03's
one remaining scope item, the negative-fixture test (`tests/suites/aws-lint.sh`).
`--assume-role ARN` no longer refuses (D3's single-account-only gate is gone): it enumerates the
organization's ACTIVE member accounts (`organizations list-accounts`, paged via `--starting-token`),
and assumes a read-only role in each (`sts assume-role`) built by rewriting the ARN's own account
segment per account - the role NAME/path is a template, identical in every member account, which is
the ordinary shape an `OrganizationAccountAccessRole`-style deployment already takes.
Two correctness properties worth knowing before touching this code: `lib/awscli.sh`'s response cache is
keyed in part on the resolved account id, so switching principal without RE-resolving it (`aws_ro
sts get-caller-identity`, forced via `aws_ro_identity_forget`) would let two different accounts' calls
with byte-identical arguments (`ec2 describe-regions` takes none at all) collide on one cache entry -
`cloud_assume_role` re-resolves and VERIFIES the assumed session lands in the account it was built for,
never trusting a clean `sts assume-role` response alone; and `cloud_assume_role_clear` runs BEFORE every
attempt, not only after one, because a role assumed into one account routinely cannot itself assume a
role in a different one, so a failed attempt must never leave its session ambient for the next.
`--i-own-account` is checked once, against the CALLING identity only (typically the org management or a
delegated-administrator account) - never per member account, since it answers "did the operator mean to
point this invocation at this credential," a fact about how the run was started.

- **An `AccessDenied` is NOT an empty account, and this module is where that distinction is most
  expensive.** `lib/awscli.sh` section 2's frozen outcome vocabulary is what separates them, and
  `aws_ro_outcome_is_coverage_loss` is the ONE predicate that answers "did we look" - only `ok` and
  `not_found` are answers; `truncated` is a PARTIAL answer and counts as a loss. Do not re-derive that
  judgement at a call site. It matters more here than anywhere else in the tree because a
  least-privilege read-only role legitimately lacks permissions and an opt-in region legitimately
  refuses, so the misleading run is the ORDINARY one rather than an edge case. A service script that
  reads a response through `body=$(aws_ro ...)` defeats the whole mechanism: the outcome globals are
  then set in a subshell that exits, and the caller reads the values from before the call. Use
  `aws_ro_into` or a plain redirect - `lib/awscli.sh`'s own header says so at length.
- **A `_CLOUD_SERVICES` row's `global`/`regional` scope is a fact about the API namespace, and BOTH
  directions of getting it wrong are silent.** A regional service marked `global` is scanned in one
  region and reported clean for every other. A global one marked `regional` mints one duplicate
  finding per region for the same resource, each in a different cell, so tension 12's `fixed`
  inference then needs every one of those cells revisited before a deleted resource can be reported
  remediated. `s3` is `global` on purpose - `list-buckets` is one account-wide call and each
  per-bucket call is addressed by name, so iterating it per region issues N identical calls; the
  bucket's own region belongs in the finding's `loc_region`, not in the loop.
- **`modules/cloud/posture/` is deliberately NOT in that table.** A posture check's coverage scope is
  `scope-key`, not `account-region` (`rules/RULE-FORMAT.md` §9.5.1), so it cannot share the cell
  `run.sh`'s loop writes; adding a row "for completeness" would write a cell of the wrong KIND under an
  id whose registry record declares the other, and `lib/state.sh` validates the value's shape rather
  than cross-checking it against the record. POSTURE-01 owns that file and its own table.
  `_cloud_record_coverage` excludes `POSTURE-*` ids for the same reason.
- **The JSON reader lives in `modules/cloud/aws/engine.sh`, NOT in `lib/`, and that is a hub-budget
  decision rather than a taste one.** `tests/lint-source-graph.sh` caps the per-entry-point fan-out of
  the five `lib/` hubs at 17 because `shellcheck -x` re-expands every source edge it follows rather
  than memoising - a new `lib/` hub is re-expanded once per consumer tree-wide, and this project has
  already paid twice for that lesson. `cloud_json_flatten` is a byte-identical copy of
  `lib/state.sh`'s `_state_json_flatten` (the third instance of that same judgement, after
  `crawl_json_flatten`), and `tests/suites/cloud.sh` section A asserts the two agree LEAF FOR LEAF on
  one document rather than trusting the comment - so a well-meaning "improvement" to either copy goes
  red instead of quietly leaving the two disagreeing about a document neither author looked at.
- **A test suite that starts more than one `scan.sh` subprocess MUST give each its own
  `SCOURSH_AWS_CACHE_DIR`, and the failure without it reads as a pass.** `SCOURSH_SCRATCH` is
  EXPORTED (deliberately, so `xargs -P` workers share their parent's), `lib/awscli.sh`'s cache
  defaults to `$SCOURSH_SCRATCH/awscache`, and its key is
  `sha256(service|region|account|op|args)` - which is BYTE-IDENTICAL for `sts get-caller-identity`
  across two cases whose stub `aws` differs. Measured while writing `tests/suites/cloud.sh`: the
  no-credentials case was served the working stub's cached identity, reported a healthy account under
  a binary that cannot resolve one, and exited 0 where the contract says 4 - with the
  credential-failure branch never entered at all. That is not a cache defect (in a real run two
  identical calls genuinely do have one answer, which is tension 16's whole point); it is a property
  of a harness whose response varies under a fixed key, the same hazard
  `tests/lib/aws-fixtures.sh`'s `aws_fixture_response_set` records from the other side.
- **A SERVICE SCRIPT IS `live/<service>.sh` PLUS `live/<service>_engine.sh`, AND THE SPLIT IS THE
  MODULE'S EXISTING ONE APPLIED ONE LEVEL DOWN.** `modules/cloud/aws/engine.sh` is the MODULE's shared
  library (the service table, the cell, the JSON reader, the one door into a service script) and is
  shared by all thirty of `docs/DESIGN.md` §8.1's services; a classifier that knows what an S3 ACL
  grantee URI means belongs to S3 alone, and putting it in the module engine would grow a file every
  service sources into the union of thirty response formats. `modules/cloud/aws/live/s3{,_engine}.sh`
  is the worked example. A file whose name is not a `_CLOUD_SERVICES` row is never sourced by the
  walk, so the `_engine.sh` sibling costs the dispatch nothing - and it is what lets a suite exercise
  every classifier against committed fixtures with no scan, no stub and no run directory.
- **THE FINDING'S `cell` IS THE PASS'S AND ITS `loc_region` IS THE RESOURCE'S, AND FOR A `global`
  SERVICE THEY DIFFER.** `rules/RULE-FORMAT.md` §9.5.1 says a CLOUD cell is a projection of the
  finding's location components, which reads as "put the region in the cell" and is wrong for exactly
  the rows the service table marks `global`. Coverage is credited ONCE PER PASS
  (`_cloud_record_coverage`), so for `s3` it is credited to `<account>/global`; a finding filed under
  `<account>/eu-west-2` would then sit in a cell no pass ever covers, could never be classified
  `fixed`, and would stay `unknown` forever however thoroughly the bucket was remediated - tension
  12's whole point, inverted. `modules/cloud/aws/live/s3.sh` sets `cell` from `SCOURSH_CLOUD_CELL`
  (what `cloud_run_service` published) and `loc_region` from the bucket's own
  `get-bucket-location`, and `tests/suites/cloud-s3.sh` asserts BOTH, because a test that checked only
  the region passes under the implementation that writes the region into the cell too.
- **`checks_run` NAMES WHAT ANSWERED, PER CHECK, NOT WHAT THE PASS INTENDED TO RUN.** A cloud check
  is one API call per resource, and those calls fail INDEPENDENTLY - a role may read every ACL and no
  encryption configuration. `modules/cloud/aws/live/s3.sh` therefore counts, per check id, the
  resources that answered and the ones that did not: a check that answered for at least one resource
  is recorded in `checks_run` AND carries a reduction naming the resources it missed, and a check that
  answered for NONE is absent from `checks_run` entirely. Recording the intended set instead would
  credit a coverage cell for a call that was denied, which is precisely what lets tension 12 report a
  prior finding `fixed` on the strength of a scan that never looked.
- **THREE S3 CHECKS FIRE ON AN `aws_ro` FAILURE, AND THAT IS CORRECT.** `NoSuchBucketPolicy`,
  `NoSuchPublicAccessBlockConfiguration` and `ServerSideEncryptionConfigurationNotFoundError` are how
  S3 says "there is no policy / no Block Public Access / no default encryption" - the `not_found`
  outcome, which `aws_ro_outcome_is_coverage_loss` deliberately classes as an ANSWER rather than a
  loss. A service script that treats every non-zero `aws_ro` as a coverage loss suppresses its own
  finding on exactly the resources that have the problem, leaving the check firing only where the
  setting exists but is wrong. Both directions are pinned in `tests/suites/cloud-s3.sh` section D,
  because the naive fix for each is the other's bug.
- **`cis:` IS AUTHORED ON THE CHECK RECORD AND OMITTED WHERE NO CONTROL EXISTS.** `data/cis-mappings`
  is an id -> label table, never a source of ids (`docs/CIS-MAPPINGS.md` §1), and CIS AWS Foundations
  Benchmark v3.0.0's S3 section has exactly four controls - so `modules/cloud/aws/live/checks.rules`
  cites `2.1.4` on its four public-exposure checks and NOTHING on default encryption, versioning and
  access logging, for which v3.0.0 has no control. Do not reach for v1.4.0's numbering to fill the
  gap: CIS renumbers between versions, `data/cis-mappings` declares v3.0.0 project-wide, and
  `docs/CIS-MAPPINGS.md` §5 item 5 forbids exactly that mixture. The finding still carries its CWE and
  OWASP category; an honest absence beats an invented control id. A service script emits through
  `finding_from_record`, so the `cis` value reaches the finding from the registry rather than being
  retyped - which is the only way the two cannot disagree.
- **`data/aws-readonly-allow.txt` now exists, seeded by CLOUD-02 with exactly one entry, `sts
  assume-role`** - the ticket that added the first `aws_ro sts assume-role` call site
  (`modules/cloud/aws/regions.sh`'s `cloud_assume_role`), and the only ticket that could seed it without
  tripping `tests/lint-aws-readonly.sh`'s check 4 (an entry with no caller fails, measured directly
  before this ticket landed). `sts get-caller-identity` still needs
  no entry at all - the frozen `get` prefix already admits it, and `lib/awscli.sh`'s own
  `aws_ro_account_id_set` header says explicitly not to add one. Every `tests/suites/aws-lint.sh` case
  still runs against an ISOLATED fixture allowlist (its own `lint()`/`lint_with_allowfile()` helpers, both
  updated by this ticket to never fall through to the real committed file), so this file having real content
  changes nothing about what any of those assertions mean.

**CLOUD-22 (`modules/cloud/aws/live/apigw.sh`) landed as the second `aws/live/*.sh`
service, and the first CROSS-MODULE producer of `reports/<run>/inventory/endpoints.json`
(`docs/FOUNDATION.md` tension 21; `docs/INVENTORY-FORMAT.md`), the frozen artifact `modules/dast/crawl.sh`
(DAST-04) already reads.**
It ships `apigw_engine.sh` (the pure half: the response reader, the ARN builder, the two open-auth
classifiers, and an independent reader/writer for the endpoint-inventory file - never a `source` of
`modules/dast/crawl_engine.sh`, since tension 21's "modules never invoke each other and never import
each other's code" applies to this producer exactly as it does to DAST's own SAST-route-import half) and
`apigw.sh` (the pass). `services_present` in `tests/suites/cloud.sh`'s honesty-roll-up assertion is now
`2`, not `1` - the next service to land bumps it again rather than deleting the assertion, exactly as
that suite's own comment predicts. Seven things about it are worth knowing before touching it.

- **`get-resources` is called with `--embed methods`, and that ONE flag is why no separate `get-method`
  call exists per (resource, verb).** Without it, a resource's `resourceMethods` map has one key per
  configured HTTP verb but an EMPTY object `{}` as each value - and `cloud_json_flatten` prints one line
  per SCALAR leaf only, so an empty object leaves NO trace in the flattened stream at all: a verb whose
  method object is `{}` is invisible to any leaf-path reader, not merely under-detailed. `--embed
  methods` embeds the full `Method` shape (`httpMethod`, `authorizationType`, `apiKeyRequired`, ...)
  inline, closing that blind spot at no extra API-call cost.
- **A method's own embedded `methodIntegration` sub-object carries a SECOND, unrelated `httpMethod`
  field - the backend integration's own call method (a Lambda-proxy integration is always `POST`,
  whatever the resource's real verb is) - and a naive "glob every `httpMethod` leaf under
  `resourceMethods`" reading invents a phantom verb from it.** `apigw_resource_methods_set`
  (`apigw_engine.sh`) guards against this by rejecting any match whose extracted "verb" still contains a
  path separator (0x1f) - the tell that the glob reached past the real verb segment into a nested
  object. `tests/suites/cloud-apigw.sh`'s fixtures deliberately give EVERY method a `methodIntegration`
  block for this exact reason (case A1 fails under the naive reading).
- **`get-stages`'s own JSON names its array `item` (singular), not `items`** - one of a handful of API
  Gateway v1 operations that predate the `items` convention `get-rest-apis`, `get-resources` and
  `get-api-keys` all use. Getting this wrong reads as "every API in the account has zero deployed
  stages", which is the silent-short-list failure this codebase's honesty rules exist to catch, and
  which is why `apigw.sh`'s own header calls it out by name rather than leaving it to be rediscovered.
- **`OPTIONS` is read off the fixture with `authorizationType: NONE`, like the CORS-preflight method it
  represents on every real API, and it is EXCLUDED from both open-auth checks (never from the
  inventory).** API Gateway's own CORS console action wires every `OPTIONS` method to a MOCK integration
  with no authorizer, because a preflight request never carries a credential by browser/Fetch-spec
  design - so flagging it would be a false-positive flood on the single most common API Gateway
  configuration there is. `ANY` (the catch-all pseudo-verb) is NOT excluded: an open `ANY` is a real,
  high-impact finding.
- **Two check ids for one condition, for the identical reason `CLOUD-S3-PUBLIC_ACL_READ-01`/`WRITE-01`
  are two.** `CLOUD-APIGW-OPEN_AUTH_ROUTE-01` (high) is `authorizationType NONE` with `apiKeyRequired
  false` - no barrier of any kind; `CLOUD-APIGW-OPEN_AUTH_KEY_ONLY-01` (medium) is the same
  `authorizationType` with `apiKeyRequired true` - gated by a shared, unauthenticated key rather than a
  real authorizer. `severity` is a per-record registry field every suite asserts the script and the
  registry agree on, so a script that "weighted a finding higher" for the key-gated case at runtime
  would put the two into disagreement; two ids is what keeps them in step. Neither carries a `cis` value
  - CIS AWS Foundations Benchmark v3.0.0 has no API Gateway section at all (its sections are IAM, S3,
  CloudTrail/Config/monitoring, KMS, RDS and VPC/networking only), and `docs/CIS-MAPPINGS.md` §1 forbids
  inventing a control id to satisfy a "must cite CIS" habit - an honest absence is the right outcome
  here, the same one `CLOUD-S3-NO_VERSIONING-01` and its two siblings already established.
- **`get-api-keys` is called once per region, EXISTENCE ONLY - `--include-value` is never passed - and
  its count is folded into the KEY_ONLY finding's evidence as context, never used to gate anything.** A
  key's VALUE read by this script would be a secret on disk from the instant the response landed in
  `$work` (`docs/FOUNDATION.md` tension 9); counting `items` entries needs no such call, since
  `get-api-keys` never returns a value at all unless `--include-value` is explicitly passed.
- **The endpoint-inventory write is the write side of a contract DAST's crawler has read since DAST-04,
  and "merge, don't overwrite" (`docs/INVENTORY-FORMAT.md` §1) is real here too, not only in
  `crawl.sh`.** `apigw_inv_merge_existing` reads whatever is already at `inventory/endpoints.json` (a
  SAST-route-extraction row, say) into the accumulator BEFORE this pass's own routes are added, and does
  so once PER REGION PASS - since `apigw` is a `regional` `_CLOUD_SERVICES` row, a second region's pass
  reads back what the first region's pass already wrote, so the file accumulates correctly across
  regions with no in-process state carried between them. A route's `target` field is left BLANK on
  purpose: this module has no `config/scope.conf` target id of its own, and `crawl.sh`'s own merge
  (`_crawl_merge_flush_endpoint`) already falls back to its run's target when a merged row's `target` is
  empty - so leaving it blank hands the field to the one consumer that has an answer, rather than
  guessing one. The invoke URL's stage segment is a REAL, resolved stage name from `get-stages` (never a
  placeholder), because a URL missing it 403s with "Missing Authentication Token" on every real API
  Gateway account - the inventory write would otherwise be shipping deliberately broken candidates to
  DAST, the "confident wrong answer" this codebase's other packs already refuse to reproduce elsewhere.
  The method ARN cited on the FINDING, by contrast, deliberately uses the literal wildcard stage `*` (AWS's
  own IAM-policy convention) rather than a resolved one: `authorizationType`/`apiKeyRequired` are
  properties of the Method resource, shared by every stage deployed from it, so the defect is genuinely
  stage-independent and the two - the finding's ARN and the inventory's URL - answer different questions
  on purpose.
- **`lib/awscli.sh`'s truncation detector gained a SEVENTH key, `position`, for this ticket alone.**
  API Gateway's older `get-*` list operations (`get-rest-apis`, `get-resources`, `get-api-keys`) name
  their own continuation token `position` rather than any `NextToken` spelling the six pre-existing keys
  already covered, so an unrecognised `"position"` field would have let a truncated API Gateway list
  read as complete - the identical honesty gap `list-buckets`'s own truncation check exists for, one
  service over. Purely additive (a new recognised key can only ever ADD a `truncated` classification a
  prior response never got, never remove one), so no existing suite's fixtures were at risk;
  `tests/suites/awscli.sh` pins both the truncated and the `null`-means-last-page readings for it,
  mirroring the existing `NextToken` cases exactly.

**Historical note (updated 2026-09-21): Step 8 is complete; NETNS-01 and PARANOID-01 have shipped.**
`docs/STEP8-PARANOID-PLAN.md` splits `docs/DESIGN.md` §13 step 8 into **PARANOID-01** (the `--paranoid`
connection-observer and abort-on-out-of-scope enforcement, per `docs/FOUNDATION.md` tension 20's
RESOLUTION) and **NETNS-01** (`tools/run-in-netns.sh`, the network-namespace runner - optional and
root-requiring, stated directly in that ticket's own filed description, not only in the plan doc).
**NETNS-01 has now landed**: `tools/run-in-netns.sh` (a Linux-only, root/CAP_NET_ADMIN
+CAP_SYS_ADMIN-requiring wrapper) builds a network namespace whose route table admits only two sets of
addresses, in EACH family it supports (IPv4 and IPv6 alike) - the resolved addresses of scoursh's
in-scope targets, via `lib/http.sh`'s own `http_scope_load`/`http_resolve_host` (tension 19's pinned
resolution cache, never a re-implementation), and the nameservers parsed from `/etc/resolv.conf`
(tension 20's "set 3") - installs NO default route inside the namespace in either family, and execs the
wrapped command inside it via `ip netns exec`. Teardown (namespace, veth, NAT/iptables/ip6tables rules,
`ip_forward`/`ip6` forwarding restoration) runs from the tool's own EXIT trap on every exit path, success
or failure, staying inside the project's 0-5 exit-code contract throughout. It is never invoked by
`scan.sh` and has no dependency on PARANOID-01 - the two are independent, peer mechanisms per tension
20's "guarantee vs detector" distinction. `tests/suites/netns.sh` tests it: argument parsing, the CapEff
bitmask arithmetic, the target-IP/nameserver collectors (each split into an IPv4 and an IPv6 array), and
the build/teardown command sequence are unit-tested against stubbed `ip`/`iptables`/`ip6tables`/`sysctl`
on any host; the "fails immediately, no isolation action, `<command>` never runs" non-Linux/no-privilege
paths (this ticket's ACs 3-4) are exercised as real subprocess invocations on whichever host the suite
runs on; and a real, kernel-level out-of-scope-connection-fails test (this ticket's AC2), in both
families, is gated behind a genuine Linux+root/capability+tooling(+IPv6)-support probe and is honestly
marked SKIPPED (not a silent pass) on a host that does not meet it.

**IPv6/dual-stack routing support has since landed too, as its own follow-up ticket** (this section used
to name it as filed separately and out of scope; ROADMAP.md's "Outside that ordering" list carried the
same pointer). The namespace's loopback and veth pair are given IPv6 addressing and routing
UNCONDITIONALLY, alongside IPv4, on every run - never only when the currently-resolved scope happens to
contain an IPv6 address - because the guarantee this tool exists to provide is that nothing escapes the
namespace in EITHER family, not merely that whatever happens to be in scope today is contained. A
dual-stack target (one scope entry that resolves or is declared in both families) is admitted in both
families at once; a family with nothing admitted this run gets no route of any kind (never a default
route), so it cannot become an accidental bypass for the other. `_netns_require_ipv6` is therefore an
UNCONDITIONAL precondition, exactly like the existing `ip`/`iptables` check: this host must have IPv6
kernel support (`/proc/net/if_inet6` readable - a test-only variable indirection, the same idiom
`RUN_NETNS_PROC_STATUS_FILE` already used for the CapEff check) and `ip6tables` before ANY isolation
action is taken, and refuses loudly (exit 4, before creating any namespace/veth/route state, `<command>`
never runs) rather than silently building an IPv4-only namespace that looks like the full guarantee but
is not - this is the specific failure mode this ticket exists to refuse ("fail loudly ... rather than
silently degrading the guarantee to v4-only"). `_netns_add_nat_rule` and the teardown parser were
extended with a FAMILY field (4 or 6, selecting `iptables` vs. `ip6tables`) rather than forking a second
copy of either function, since the two tools share the CLI grammar this file uses. The IPv6
point-to-point link reuses the SAME pid-derived offset as the IPv4 one, folded into an `fd00::/8` (RFC
4193) Unique Local Address `/126` rather than the veth pair's automatic `fe80::/10` link-local addresses
- keeping the file's existing "every address is explicitly assigned and tracked" discipline rather than
mixing an explicit v4 scheme with an implicit v6 one. Both NAT/FORWARD rule sets (v4 and v6) reuse the
SAME detected egress interface (`ip route show default` is still v4-only) - correct on the
overwhelmingly common single-NIC dual-stack host, and a stated, narrow limitation rather than a safety
gap on a host whose v6 route genuinely leaves via a different interface, since the NAMESPACE'S OWN route
table (never the host-side NAT/FORWARD plumbing) is what makes an unadmitted destination unreachable -
picking the "wrong" egress interface can only break reachability for admitted v6 addresses, never widen
what is reachable. `tests/suites/netns.sh`'s IPv6 extension: two new fixture ids
(`netns-fixture-v6-literal`, `netns-fixture-dual-stack`) in `tests/fixtures/config/netns-scope.conf`;
`RUN_NETNS_TARGET_IPS6`/`RUN_NETNS_NAMESERVERS6` coverage alongside the existing IPv4 arrays; `ip -6`/
`ip6tables` command-sequence assertions and a "no IPv6 default route" assertion alongside the existing
IPv4 ones; a unit-level proof that `_netns_has_ipv6_kernel_support`/`_netns_require_ipv6` fail loudly
rather than silently degrading (via the same fixture-path indirection, deterministic on any host); and,
in the real kernel-level section, an IPv6 block case (RFC 3849's `2001:db8::/32` documentation prefix,
the IPv6 sibling of the IPv4 block case's RFC 5737 TEST-NET-3 address), an IPv6 target-works case
(asserted against the REAL, in-namespace `ip -6 route show` output rather than a live socket to a real
host - this project's own no-live-network testing discipline, docs/DESIGN.md §12 - since section B's
stub-level assertions already prove the routing COMMAND is issued, and this proves the kernel actually
INSTALLED it), and a real-subprocess proof of the fail-loud IPv6 precondition (via the same
`RUN_NETNS_IF_INET6_FILE` override, since a real Linux+root host capable of running this section almost
certainly has genuine IPv6 support, so there is no other deterministic way to exercise the refusal path
end-to-end). All of it is gated on genuine `ip6tables` presence and real host IPv6 kernel support and
SKIPS with a stated reason - never a false pass - on a host that lacks either.

**One correctness bug in the test file itself was found and fixed while landing the IPv6 extension,
worth recording because it is invisible and would have silently defeated part of AC2's own kernel-level
proof.** Section 3's stub-level tests shadow `ip`/`iptables`/`ip6tables`/`sysctl` with bash FUNCTIONS
that persist for the rest of that script's OWN process (functions are not scoped to a block), and
`command -v NAME` reports a function as found regardless of whether the real binary is on PATH. Section
C's own gate condition (`command -v ip && command -v iptables`) and its final "no namespace left behind"
check (`ip netns list`, called directly rather than through `bash "$TOOL"`) were both silently reading
the STUB function rather than the real tool once section 3 had run earlier in the same process - the
gate would never correctly SKIP on a host genuinely missing one of these tools, and the leftover-namespace
assertion was vacuously true (the stub returns no output for `netns list`, so the assertion could not
have failed regardless of what it should be proving). Neither defect could be observed on any host this
project's own CI matrix runs today, since a Linux+root host able to reach section C in the first place
virtually always has the real tools genuinely installed - which is exactly why it went unnoticed. Fixed
with `type -P NAME` for the gate (forces a PATH-only lookup, ignoring functions/aliases/builtins) and
`command ip netns list` for the introspection call (the `command` builtin has the identical bypass
effect for a single invocation); `bash "$TOOL" ...` itself was never affected either way, since a spawned
subprocess never inherits the parent script's own shell functions.
**PARANOID-01 (the `--paranoid` observer/abort mechanism) is implemented.**
Unlike the DAST plan above, step 8 was never gated on any unlanded step: this planning ticket's own
acceptance criteria named `lib/http.sh` (the tension-19 chokepoint) as step 8's blocker, and it was
confirmed present on `dev` before either sub-ticket started - it shipped early, out of its normal step-5
sequence, exactly as noted below. **Historical note (updated 2026-09-21): PARANOID-01 is no longer an
available follow-up; it shipped independently of NETNS-01, as the implementation note immediately below
records.**

**Step 6 (Cloud/AWS) is complete for the live-checks half** - `docs/STEP6-CLOUD-PLAN.md` broke the
`docs/DESIGN.md` §13 step 6 scope into tickets CLOUD-01 through CLOUD-34 plus POSTURE-01 through
POSTURE-04, and every CLOUD-0x ticket has landed (see "Step 6 (Cloud) is COMPLETE for the live-checks
half" above for the full detail). Only the `posture/` phase (POSTURE-02 through POSTURE-04) remains
outstanding; POSTURE-01 (its config schema) has landed.

**PARANOID-01 has now landed - `lib/paranoid.sh` implements `--paranoid` for real.**
It builds the four-set allowlist tension 20's RESOLUTION specifies (`paranoid_allowlist_build`).
It attaches a connection sampler (`paranoid_probe_backend`), aborts the run with exit `3`
(`SCOURSH_EXIT_SCOPE`) on the first observed destination outside that allowlist, and exits `4`
(`SCOURSH_EXIT_INPUT`) when no backend is available or permitted.
It is wired into `scan.sh`'s `scan_main` right after config loads and before any module dispatch.
`tests/suites/paranoid.sh` is the deterministic no-egress fixture tension 20 calls for.
`SCOURSH_PARANOID_FORCE_BACKEND`/`SCOURSH_PARANOID_SAMPLE` stand in for the backend probe and the
sampler itself (the same swappable-hook idiom `lib/http.sh`'s `SCOURSH_HTTP_RESOLVE`/
`SCOURSH_HTTP_TRANSPORT` already use), so the suite never depends on a backend actually being
installed.

**There are THREE backends, not two, and `lsof` is the one that makes `--paranoid` work on macOS.**
`paranoid_probe_backend` tries `ss`, then a measured-usable `strace -f -e trace=connect`, then a
measured-usable `lsof`, and only then gives up with exit 4.
Do not reorder that list casually: `strace` is a TRACER (it sees a `connect()` that opens and closes
between two polls) while `ss` and `lsof` are SAMPLERS, so `lsof` is APPENDED rather than inserted -
which also means no host that resolved to a backend before resolves to a different one now.
`lsof` was chosen over macOS's other candidates for measured reasons - `netstat` has no per-process
filter there, `nettop`'s per-connection rows carry no pid, and `dtruss` needs SIP disabled, which a
security tool must never ask for - and the full reasoning is in `docs/FOUNDATION.md` tension 20's
"Backend roster" paragraph, which records the extension deliberately rather than diverging from the
RESOLUTION in silence.
**None of this changes the framing**: `lsof` is a sampler with exactly `ss`'s blind spot, and (as of
this paragraph) `tools/run-in-netns.sh` itself is still Linux-only - but it is no longer true that macOS
has "nothing behind" the detector; see the next paragraph.

**macOS now has THREE enforcement routes behind its detector, and `run-in-netns.sh` remaining
Linux-only no longer means macOS has nothing behind it.** `tools/run-sandboxed.sh`
(`docs/FOUNDATION.md` tension 20) wraps `sandbox-exec` (Apple's Seatbelt), refusing `<command>` and
every descendant it spawns at the kernel boundary. **Tier A** (no flag) is an unconditional deny-all:
exactly what `sast`/`sca`/`iac` need, since they make zero network calls by design. **Tier B**
(`--scope-conf PATH`) is for `dast`/`cloud`/`network`, which need real target traffic - it resolves that
scope through `lib/http.sh`'s own `http_scope_load`/`http_resolve_host` (never a second resolver, the
same reuse `tools/run-in-netns.sh` makes), starts one loopback forwarder per authorised
`(address, port)` outside the sandbox, emits a profile admitting exactly those relay ports, and
`lib/http.sh` section 7a redirects each request into them by swapping its `--resolve` pin for
`--connect-to` (which keeps SNI, `Host:` and certificate validation - measured against a local TLS
fixture through a real relay inside a real profile, `ssl_verify=0`). **Tier C** is the zero-code route:
`tools/run-in-netns.sh` runs unmodified inside a Linux container on a macOS host (Docker Desktop grants
an unprivileged container `CAP_NET_ADMIN`+`CAP_SYS_ADMIN` and namespace creation, measured working) -
full parity with the Linux guarantee, not an approximation (this project's own
`tools/daily-suite/gnu.dockerfile` image doesn't install `iproute2`/`iptables`/`ip6tables`, so it can't
run the netns tool as shipped - specific to that Dockerfile's package list, not a limit of Tier C).
All three fail loud (exit 4) and never degrade to an unsandboxed run; the profile is pre-validated
against a known-good probe command before `<command>` is touched, so `sandbox-exec`'s out-of-contract
sysexits codes (65/71) never leak past the 0-5 contract.

**Four things about Tier B are easy to get backwards, and three of them fail in the direction that
reads as success.**

- **Tier B is a DISTINCT THIRD LABEL - "containment guarantee, target restriction by relay" - and is
  neither of tension 20's two words.** The KERNEL guarantees off-host egress is categorically
  impossible (every `xargs -P` worker included); scoursh's OWN RELAY, not the kernel, guarantees the
  bytes then reach the authorised target. Under Tier C the kernel enforces both halves. Calling Tier B
  a "guarantee" outright is the quiet inflation tension 20 exists to prevent; calling it a "detector"
  is also wrong, since nothing here samples.
- **A Seatbelt `(remote ip "localhost:P")` rule admits any address of THIS HOST on port P - not
  port-only, and not `127.0.0.1`-only - and the obvious test does not discriminate.** Measured: a
  sandboxed connect to `127.0.0.1:P` and to this host's own LAN address on `P` both connect; to
  `192.0.2.1:P` (TEST-NET-1, genuinely off-host) it is `Operation not permitted`; any other port is
  denied everywhere. The research this work implements reported the LAN-address row as a DENIAL - it
  was not one; that address belongs to the measuring host, and the `Connection refused` it saw came
  from nothing listening there. The only discriminating probe is against a genuinely off-host address,
  where a denial is instant and a permit is a timeout. `tests/suites/run-sandboxed.sh` section G4 uses
  that one, with a positive control beside it.
- **A `die` inside `_http_transport_default` CANNOT terminate the run, and this is invisible.**
  `http_request` invokes the transport as `out=$("${SCOURSH_HTTP_TRANSPORT:-...}" ...)` - a command
  substitution, so the transport is a SUBSHELL. `die`'s `exit 3` ends only that subshell, arrives as a
  non-zero `tx_rc`, is charged to the circuit breaker, and is returned as `1`: a refusal that reads to
  an operator as "the target did not answer". Measured, not reasoned - the first draft put guarantee
  mode's fail-closed refusal there and `tests/suites/http.sh` observed exit 1 where it asserted 3. Any
  fatal decision about a request belongs in `http_request`, in the parent, beside the address pin.
- **bash's `/dev/tcp` can only DIAL, never LISTEN**, so there is no bash-only forwarder to write and
  the relay is a small python3 program (destination passed as argv, never interpolated into the program
  text; no path in it reads a destination from the wire). Its runtime is pre-validated and refuses with
  exit 4 rather than degrading - the same fail-loud-on-absence contract `sandbox-exec` itself is
  accepted under.

Guarantee mode is OFF by default and the default egress path is byte-for-byte unchanged: nothing in
section 7a runs unless `SCOURSH_HTTP_RELAY_MAP` is non-empty, which only the wrapper sets, and
`tests/suites/http.sh` asserts the default `--resolve` pin on curl's REAL argv rather than on a branch
being unreached. Two stated gaps, both fail-closed and both warned about at build time: an
`allow-subdomains` scope row and an IPv6 scope host cannot be enumerated into relays, and
`modules/dast/passive/tls.sh`'s raw handshake (tension 19's transport exception) is not redirected and
is therefore kernel-refused inside the sandbox. See `docs/FOUNDATION.md` tension 20 for the full
account and `tools/run-sandboxed.sh`'s own header for the contract.

**Two things measured while building that backend, both easy to hit again:**

- **`exec` with redirections and no command makes those redirections PERMANENT.**
  `exec {pfd}<>/dev/udp/127.0.0.1/9 2>/dev/null` - the natural spelling of the probe's positive
  control - silenced the whole run's stderr, so every log line including the violation message
  vanished while the exit code stayed correct: a detector that looked like it worked and had gone
  mute.  Wrap it: `if ! { exec {pfd}<>...; } 2>/dev/null`.  Pinned by a test that fails under the
  original spelling.
- **A `--paranoid` end-to-end test must fork its connection holder in the same shell that runs
  `scan_main`**, because `paranoid_attach` takes `$BASHPID` of that process as the family root.  A
  holder forked inside a nested subshell is not a descendant of it, and the test then passes for the
  wrong reason - nothing observed, so no abort.  `tests/suites/paranoid.sh`'s "REAL lsof" section is
  the worked example, and it stays a no-egress test by using *connected UDP* sockets: `connect(2)` on
  a UDP socket only records a default peer, so an RFC 5737 destination is observable without a packet
  leaving the machine.
One correction surfaced while building this ticket, recorded in full in `docs/FOUNDATION.md` tension
20's own "Implementation" paragraph: the observer and the abort's kill action are scoped to the
DESCENDANT-PROCESS FAMILY rooted at the main `scan.sh` pid, not the raw OS process group tension 20's
prose names.
A plain `cmd &` never changes pgid, so scoping to the real process group would have let a violation's
`kill -TERM` reach unrelated processes sharing that group by accident - measured directly: it took out
this project's own test harness before the fix.
`tools/run-in-netns.sh` (NETNS-01) is **not** implemented by this ticket, exactly as
`docs/STEP8-PARANOID-PLAN.md` scoped it - it remains a separate, independently-schedulable,
root-requiring ticket.

**Step 9 (optional engine adapters) now has a real scaffold, out of its normal sequence and ahead of
step 3's then-remaining `nosql`/`ldap` packs, step 5 (DAST), and step 6 (Cloud) - it shipped no
per-engine logic and cost nothing those blocked steps.**
`docs/ADAPTERS.md` is the new normative, self-contained convention document (the same role
`rules/RULE-FORMAT.md` plays for records): it defines the `modules/<module>/adapters/<engine>/`
directory shape and the three-function `adapter.sh` contract (`<engine>_detect`/`<engine>_run`/
`<engine>_normalize`), generalizing `docs/DESIGN.md` §3/§6.4's SAST-only `adapters/` diagram to any
module - `docs/FOUNDATION.md` Tension 27 records that generalization as a deliberate extension, not a
correction, since DESIGN.md is preserved verbatim and is never edited to match it. It points at
`rules/RULE-FORMAT.md` §9.1.1a for the check-id convention (`<engine>:<engine's own rule id>`) rather
than inventing a second one.
`tools/vendor-engines.sh` now exists as a real, runnable script - `docs/DESIGN.md` §9/§13 step 9's "only
script permitted to reach the network" - with a genuinely empty engine registry (`VENG_REGISTRY`):
`--help`, `--list`, `--all`, and vendoring a named engine all work today, and every one of those paths
is exercised as a real subprocess in `tests/suites/vendor-engines.sh`, run with `curl`/`wget` absent
from `PATH` so an accidental fetch attempt fails loudly rather than silently reaching the network. It is
never called during a scan; `tests/lint-shell.sh` gained two checks enforcing that in both directions -
`tools/vendor-engines.sh` is now exempted (alongside `lib/http.sh`) from the tension-19 "no bare
curl/wget" check, and a new tension-27 check fails the build if anything under `lib/`, `modules/`, or
`scan.sh` sources, execs, or evals `tools/vendor-engines.sh` by name.
**What this ticket deliberately did not build**, so the boundary is not rediscovered: `lib/engines.sh`
and `has_engine()` (named in `docs/DESIGN.md`'s directory layout but not step 9's - the first concrete
adapter ticket builds them together with its own adapter, mirroring how `--paranoid`'s flag landed with
its first real enforcement), the `--use-engines` flag, and `tools/vendor-engines.sh`'s *second*,
unrelated responsibility that `docs/FOUNDATION.md` tension 25 already committed it to - regenerating
`data/advisories.db`/`data/versions.db` from each SCA ecosystem's real tooling. That responsibility is
real and already designed, but it is SCA work, not an engine adapter, and this ticket's own acceptance
criteria scoped it out ("adds no per-engine logic itself, only the scaffold"). Zero adapter directories
exist anywhere in the tree; the full suite (`tests/run-tests.sh`) passes with none present, which is
the concrete proof that no adapter is required for `scoursh` to run, not merely an assertion.

**This ticket is the first concrete adapter ticket the scaffold above anticipated, and it closes every
gap that paragraph named as deliberately unbuilt.**
It ships `lib/engines.sh` (`has_engine MODULE ENGINE`, memoised per pair, a pure filesystem question -
"would this engine's own `<engine>_detect` return 0 right now" - that deliberately never reads
`--use-engines` itself; docs/ADAPTERS.md §5's own pseudocode keeps "is it vendored" and "was
`--use-engines` given" independent, ANDed together only at the calling module's own call site) and wires
the `--use-engines` global flag through `scan.sh` (`_SCAN_FLAG_KIND`, usage text, and one
`run_record use_engines <bool>` per run for audit) - `lib/checks.sh` itself gained no new filtering logic,
only a header paragraph stating explicitly why not: an adapter check id (`<engine>:<engine's own rule
id>`) is minted at runtime, never declared in a `*.rules` file, so `checks_registry_load` has nothing of
its own to select or drop, exactly as `docs/ADAPTERS.md` §6 already froze.
It ships `modules/sast/adapters/semgrep/adapter.sh` (the three-function contract: `semgrep_detect` is a
pure filesystem check for an executable `bin/semgrep` plus a non-empty `rules/`; `semgrep_run` invokes it
with `--offline --metrics=off` - and `SEMGREP_SEND_METRICS=off` as a belt-and-suspenders second control,
since an egress-restricted scanner cannot rely on a vendored third-party binary's own default being safe;
`semgrep_normalize` parses semgrep's own JSON with a purpose-built, depth- and string-aware `awk`
splitter plus bash-native field extractors - never a general JSON parser, the same pragmatic,
stated-scope choice `modules/sca/engine.sh`'s `_sca_json_walk` already makes for lockfiles) and
`modules/sast/adapters/semgrep/vendor.sh` (the sole file, besides `tools/vendor-engines.sh` itself,
permitted to touch the network - and it does not either: it calls only `veng_fetch`, the new function
`tools/vendor-engines.sh` now exports, which downloads and then verifies a caller-supplied sha256, never
a hardcoded or guessed one - hardcoding an unverified checksum here would be the exact `AGENTS.md`
"invented fact" mistake this file's own history section already warns about, applied to integrity
verification instead of a commit sha). `tools/vendor-engines.sh`'s `VENG_REGISTRY` now carries exactly
one entry, `[semgrep]=veng_vendor_semgrep`, which requires five operator-supplied
`SCOURSH_SEMGREP_*` environment values (version, binary URL + sha256, ruleset URL + sha256) and refuses
- never guesses - when any are missing.
A normalised finding is validated against the scan root before it is ever trusted (`path` traversal
outside the scan root is rejected with its own `coverage_reduction` reason, never silently accepted) and
its match text is re-derived from the real file at the reported line when that still resolves, falling
back to semgrep's own reported snippet only when it does not - `docs/FOUNDATION.md` tension 5/11's
"re-derive match_digest ... from the file at the adapter's reported path and line" requirement, made
concrete.
Absent or un-vendored is a clean, logged `coverage_reduction reason=engine_not_vendored engine=semgrep`
with the run otherwise unaffected; without `--use-engines` at all, a run behaves byte-for-byte as it did
before this ticket - not even a `coverage_reduction` mentions the engine.
`tests/suites/engines.sh` (fake, purpose-built adapters, independent of semgrep specifically) and
`tests/suites/sast-semgrep.sh` (the three-function contract, the path-traversal guard, graceful
degradation as a real `scan.sh sast` subprocess, and a full round-trip through every report format
against a FAKE vendored "semgrep" - a tiny stand-in script, since zero real engines are vendored anywhere
in this repository per `docs/ADAPTERS.md` §1) both exist and pass; `tests/suites/vendor-engines.sh`
gained a fetch/verify section (stubbed `curl`, never a real network call) proving `veng_fetch`'s
checksum-match, checksum-mismatch, and download-failure paths, plus `semgrep_vendor`'s own
required-env-var gate and full success path against a scratch copy of the adapter directory - never the
real one, so no test ever writes a fake "binary" into this repository's own working tree.
`docs/ADAPTERS.md` §9's roster table now names this one row; every other module/engine cell remains
"none shipped" exactly as before (the gitleaks ticket, immediately below, adds the second row).

**A second concrete adapter has now landed on top of the first: `modules/sast/adapters/gitleaks/`
(§13 step 9), built entirely on the plumbing the semgrep ticket shipped above - `lib/engines.sh`'s
`has_engine`, the `--use-engines` flag - rather than duplicating any of it.**
It ships `modules/sast/adapters/gitleaks/adapter.sh` (the three-function contract: `gitleaks_detect` is
a pure filesystem check for an executable `bin/gitleaks` plus a `rules/gitleaks.toml` file;
`gitleaks_run` invokes it with `detect --no-banner --no-git --exit-code 0 --source <target> --config
<vendored gitleaks.toml> --report-format json --report-path <file>` per `docs/DESIGN.md` §6.4's own
"gitleaks --no-banner" - `--no-git` because this adapter scans the WORKING TREE, leaving git-history
secret scanning to `modules/sast/history.sh`'s own, already-shipped `SAST-HIST-*` mechanism (§13 step
3e), and `--exit-code 0` because gitleaks' own default exit code (1 when leaks are found) is a normal,
successful outcome for a secrets scanner, not an engine failure; `gitleaks_normalize` parses gitleaks'
own BARE top-level JSON array - unlike semgrep's `{"results":[...]}` envelope - with the same
purpose-built, depth/string-aware `awk` splitter shape `_semgrep_split_results` established, adapted to
start directly at the first `[` rather than locating a `"results"` key first) and
`modules/sast/adapters/gitleaks/vendor.sh` (the only other file permitted to touch the network, calling
only `veng_fetch`, mirroring `semgrep/vendor.sh` exactly - never a hardcoded or guessed checksum).
`tools/vendor-engines.sh`'s `VENG_REGISTRY` now carries two entries, `[semgrep]=veng_vendor_semgrep` and
`[gitleaks]=veng_vendor_gitleaks`; the gitleaks entry requires the same five-operator-supplied-value
shape (`SCOURSH_GITLEAKS_VERSION`/`URL`/`SHA256`/`RULES_URL`/`RULES_SHA256`) and refuses - never
guesses - when any are missing, identically to semgrep.  `modules/sast/run.sh`'s `_sast_run_module` now
gates semgrep and gitleaks INDEPENDENTLY in the same `--use-engines` block, in two separate
`has_engine`/adapter-call pairs - one adapter's presence, absence, or failure never affects the other's
own gate or its own `coverage_reduction` line.

**This ticket's own, additional scope item - deduplicating gitleaks findings against the native
`modules/sast/rules/secrets.rules` pack - exists because both target the same class of issue (a
hardcoded credential), so the same secret at the same location is a routine, expected overlap that the
ordinary per-run fingerprint dedup (`lib/findings.sh`'s `findings_merge`) cannot catch on its own:
`check_id` is itself one of the fingerprint's own hashed components, so `gitleaks:aws-access-token` and
`SAST-SEC-AWS_AKID-01` always hash to two different fingerprints even when they report the identical
file, line, and matched bytes.**
`_gitleaks_dup_of_native_secret` (in `adapter.sh`) is the narrower, second dedup pass this ticket adds:
it reads this run's own not-yet-merged shard file(s) under `$SCOURSH_RUN_DIR/shards/*.fields` (via
`lib/findings.sh`'s public `finding_decode` reader - never a hand-rolled parse of that format) for an
already-emitted `module=sast`, `check_id=SAST-SEC-*` finding at the same `loc_path` AND the same
`loc_match_digest`, and skips emitting the gitleaks finding when one is found, counting it in a
`reason=dedup_native_secret engine=gitleaks count=N` `coverage_reduction` rather than dropping it
invisibly.  This works reliably because `modules/sast/run.sh` calls the native pattern scan, then
`history.sh`, then the engine adapters, strictly in that order - so by the time `gitleaks_normalize`
runs, this run's own native secrets findings are already sitting in the shard file(s), unmerged.
**The count of those files is no longer one, and the dedup pass was already written for that**: since
`--jobs N` became real the native walk fans out and each worker writes its own shard (tension 17), so
this pass iterates `shards/*.fields` rather than reading a single file - which it always did.  The
ordering guarantee is what actually matters here and is unaffected: every worker has exited before
`_sast_walk_parallel` returns, so the adapters still run strictly after every native finding is on
disk.
**One correction surfaced while building this: `loc_match_digest` is NOT comparable across a
whole-line read and a matched-substring read.**
`modules/sast/engine.sh`'s own `_sast_emit_finding` hashes ONLY the exact regex-match substring
`scan_match_offsets` captured (`rules/RULE-FORMAT.md` §10.3's pass 1 - the `text` field of `while
IFS=: read -r ln off text`), never a `sed -n "${ln}p"`-read whole line.  The semgrep adapter's own
`_semgrep_match_text` DOES prefer a re-derived whole-line read, because semgrep's JSON carries no
distinct "just the matched substring" field - only a line-level `extra.lines` snippet - so a first draft
of `_gitleaks_match_text` that copied that same whole-line-read preference produced a digest that never
matched a native secrets.rules finding's own digest even at the identical file+line, silently defeating
the dedup entirely (caught by this ticket's own end-to-end fixture, section D of
`tests/suites/sast-gitleaks.sh`, before it ever reached review).  The fix, and the shipped behaviour:
`_gitleaks_match_text` prefers gitleaks' OWN reported `Secret` field (falling back to `Match`, then a
re-derived line, then `Description`) BECAUSE gitleaks, unlike semgrep, already reports the exact matched
secret substring directly - that is the "raw matched text" this codebase's fingerprint convention wants,
with no re-derivation needed, and re-deriving a whole line here would only pull in surrounding-line noise
the underlying match never had.
Absent or un-vendored is a clean, logged `coverage_reduction reason=engine_not_vendored engine=gitleaks`,
independent of semgrep's own; without `--use-engines` at all, behaviour is unchanged, exactly as semgrep
established.
`tests/suites/sast-gitleaks.sh` (35 assertions: the three-function contract including the bare-array
JSON shape, the path-traversal guard, the dedup helper in isolation, graceful degradation as a real
`scan.sh sast` subprocess, a full round-trip through every report format against a FAKE vendored
"gitleaks", and an end-to-end section proving the dedup itself - one gitleaks finding at the same
file+line as a native AWS-key finding is dropped, while a second, non-overlapping gitleaks finding at a
different line survives) and an expanded `tests/suites/vendor-engines.sh` (the registry now names two
engines sorted under `LC_ALL=C`, so `gitleaks` reaches its own refusal path before `semgrep` in `--all`,
plus `gitleaks_vendor`'s own fetch/verify section mirroring `semgrep_vendor`'s) both exist and pass.
`docs/ADAPTERS.md` §9's roster table now names this second row.

**This ticket is the SECOND concrete adapter, and the first for a module other than sast - it proves
`docs/ADAPTERS.md`'s directory-convention generalization (§4) for real rather than leaving it a claim
about a hypothetical future module.**
It ships `modules/iac/adapters/trivy/adapter.sh` (the same three-function contract as semgrep's, applied
to `trivy config`, trivy's offline IaC misconfiguration scanner): `trivy_detect` is a pure filesystem
check for an executable `bin/trivy` ONLY - unlike `semgrep_detect`, it needs no `rules/` at all, because
trivy's misconfiguration checks (OPA/Rego policies) are compiled into the binary itself, the
"self-contained binary" case `docs/ADAPTERS.md` §4 already anticipated; `trivy_run` invokes it with
`--offline-scan --skip-check-update --skip-db-update --scanners misconfig`, the same
belt-and-suspenders "two independent ways of saying offline" precedent `semgrep_run` set;
`trivy_normalize` walks trivy's own JSON, which nests findings TWO levels deep (a top-level `Results`
array, one entry per scanned target file, each with its own `Misconfigurations` array) rather than
semgrep's single flat array, via a generalized depth- and string-aware `awk` splitter
(`_trivy_split_objects_from_marker`) reused for both levels.
Which of `docs/DESIGN.md` §6.6's three named candidates (`checkov`, `tfsec`, `trivy config`) to build was
this ticket's own decision to make, not the operator's: only `trivy config` natively scans every IaC
shape the ticket's own scope names (Terraform, CloudFormation, Kubernetes, Helm, docker-compose) in one
binary - `tfsec` is Terraform-only, and `checkov` is a Python application rather than the single
vendorable static binary `semgrep`'s own adapter already established as this project's shape - see
`modules/iac/adapters/trivy/adapter.sh`'s own header for the full reasoning.
`tools/vendor-engines.sh`'s `VENG_REGISTRY` now carries a SECOND entry,
`[trivy]=veng_vendor_trivy`, requiring three operator-supplied `SCOURSH_TRIVY_*` values (version, binary
URL, sha256 - one artifact, not two, since there is no ruleset to vendor separately) and refusing - never
guessing - when any are missing; `modules/iac/adapters/trivy/vendor.sh` states explicitly why it never
extracts trivy's real `.tar.gz` release archive (the operator supplies a URL to the already-extracted
binary, the same "operator supplies the exact right platform artifact" contract semgrep's own vendor.sh
already uses).
Merge/dedup against native `modules/iac/*.rules` findings (this ticket's own scope item 3) needed no new
code: `docs/FOUNDATION.md`'s frozen pipeline (tension 11 stage 3) already merges and dedups every
finding, native and adapter alike, purely by fingerprint equality after every module's findings are
collected, and a trivy finding's `trivy:<AVD-ID>` check id never collides with a native `IAC-TF-*`/
`IAC-K8S-*`/... id - `tests/suites/iac-trivy.sh`'s section C fixture proves this concretely by engineering
a native `IAC-TF-OPEN_CIDR-01` finding and a `trivy:AVD-AWS-0107` finding to land on the exact same file
and line (so their `match_digest` is identical too) and asserting both still appear as two distinct
findings.
`tests/suites/iac-trivy.sh` (the three-function contract including the nested-array split, the
path-traversal guard, the `_trivy_severity_map` widening to `critical` - unlike `_semgrep_severity_map`,
because native `modules/iac/*.rules` packs already author `severity: critical` directly, so capping this
adapter at `high` would be an inconsistency invented for it alone - graceful degradation as a real
`scan.sh iac` subprocess, and the full round-trip/merge proof above against a FAKE vendored "trivy") is
new and passes; `tests/suites/vendor-engines.sh` gained the equivalent `trivy_vendor` fetch/verify
section, against its own scratch copy of the adapter directory.
`docs/ADAPTERS.md` §9's roster table now names this second row too.

**A later ticket found and fixed real upstream flag drift on both the semgrep and trivy adapters, plus
a genuine, measured egress gap - not merely a renamed flag - on trivy.** `semgrep_run`'s `--offline` was
removed from semgrep entirely (measured: 1.176.0); `trivy_run`'s `--offline-scan`, `--skip-db-update`,
and `--scanners misconfig` are all rejected by `trivy config` on a current release (measured: 0.74.0) -
none of the three ever applied to that subcommand's actual scope, which is misconfig-only by
construction regardless of any flag. Separately, and more seriously: a real `trivy config` run with
neither `--disable-telemetry` nor `--skip-version-check` (both new on this release, covering nothing the
three removed flags ever did) was observed opening a genuine outbound HTTPS connection, verified by
sampling `lsof -p <pid>` for the run's lifetime. See `docs/ADAPTERS.md` §7a for the fix (a distinct
`engine_flag_rejected` coverage_reduction naming the rejected flag and the engine's own reported version,
alongside the existing generic `engine_run_failed`) and for why a vendor-time execution smoke test was
considered and deliberately rejected in favour of it. **Re-verify every adapter's flag list, by hand,
against its own vendored binary's real `--help` output plus a real, sampled-connections run, after every
re-vendor** - a flag surviving in `--help` is not proof it still makes no request, as trivy's own
telemetry/version-check behaviour demonstrates.

**`tools/vendor-engines.sh`'s OTHER, unrelated responsibility - tension 25's `data/advisories.db`/
`data/versions.db` expansion, named as deliberately unbuilt by the step-9 scaffold paragraph above - has
now landed too, as its own ticket ("Implement tools/vendor-engines.sh's advisories.db/versions.db
expansion (tension 25)"), independent of and structurally separate from the semgrep/trivy/gitleaks
adapter work above.**
It adds the `advisories` command namespace to `tools/vendor-engines.sh` §3: a SEPARATE associative array
(`VENG_ADVISORY_REGISTRY`, never `VENG_REGISTRY`), separate functions (`veng_advisories_list`/
`veng_advisories_one`/`veng_advisories_all`, never `veng_vendor_*`), and its own `advisories` branch in
`veng_main`, exactly as the scaffold paragraph's own instruction required - an `<engine>` name and an
ecosystem name can never be mistaken for each other.
It covers all six `docs/DESIGN.md` §6.5 ecosystems (npm, PyPI, Maven, Go, RubyGems, Composer), one
`veng_advisories_<ecosystem>` function each, resolving real advisory data from OSV.dev
(`https://api.osv.dev/v1/vulns/<id>`) - the same cross-ecosystem vulnerability database
`govulncheck`/`pip-audit`/`osv-scanner` are themselves built on, chosen because OSV's schema already
carries a per-advisory `affected[].versions` array (the exact, ecosystem-tool-computed exact-version
enumeration tension 25 asks for), so this script still performs no range arithmetic of its own.
Every advisory id is operator-supplied via `SCOURSH_ADVISORY_<ECOSYSTEM>_IDS`, never guessed or
hardcoded, mirroring `semgrep_vendor`'s own "operator supplies the fact, this script only
fetches/transforms it" discipline.
JSON parsing uses `python3`'s stdlib `json` module (this script runs on a networked, operator-controlled
box with real tooling, never in the egress-restricted scan-time path); per-ecosystem name normalisation reuses
`modules/sca/engine.sh`'s, `php_engine.sh`'s and `go_engine.sh`'s own `sca_*_normalize_name`/
`sca_go_normalize_version` functions verbatim (lazily sourced), so the writer and the reader of
`data/advisories.db` can never drift apart on the frozen normalisation table.
**Current-status note (updated 2026-09-24):** this paragraph originally said the same writer also
filled `data/versions.db` with every SCA row ("the same shape and the same rule"). The advisory-data
split (`docs/FOUNDATION.md` tension 25's 2026-09-21 amendment) reversed that: SCA and image OS-package
rows (and their summaries) go to `data/advisories.db`/`advisory-summaries.db` only, `data/versions.db`
holds the `banner` namespace only, and every SCA/image refresh prunes legacy non-banner rows out of an
existing `versions.db` (`_veng_versions_prune_to_banner`). The banner product catalog itself landed in a
later ticket (below).
`tests/suites/vendor-engines-advisories.sh` (85 assertions) is the fixture-driven proof, against
hand-authored, OSV.dev-*shaped* (never live-fetched) fixtures under
`tests/fixtures/vendor-engines/osv/` - the identical "no live network calls in CI" posture
`tests/fixtures/sca/advisories.db` already established for that data's READER side.
`docs/ADAPTERS.md` §10 and this script's own header are both updated in the same change to stop calling
this responsibility unimplemented; `docs/FOUNDATION.md` tension 27's own section carries the mirror of
this paragraph.

**The banner-matching product catalog gap named just above has since been closed.**
`veng_advisories_banner` (`tools/vendor-engines.sh`'s own §3) resolves an operator-supplied
`SCOURSH_ADVISORY_BANNER_IDS` into `data/versions.db`'s `banner` namespace
(`docs/VERSIONS-DB.md` §3-§5) - the known-vulnerable-version catalogue
`modules/dast/passive/banner.sh` reads for a product with no SCA-ecosystem manifest at all.
It is reached from its own `advisories banner` command, deliberately **not** a seventh
`VENG_ADVISORY_REGISTRY` entry: `advisories --list`/`--all` and `advisories bulk --all` must not sweep
it in, since OSV.dev publishes no per-ecosystem bulk-export archive for a synthetic "banner" ecosystem.
Two things depart from the six-ecosystem shape: the OSV ecosystem argument passed to the shared
extractor is the wildcard sentinel `*` (`_veng_advisories_osv_ecosystem`'s "banner" case), read as
"take every `affected[]` entry that names a package, regardless of its own `ecosystem` field" - a
banner-matched product has no single OSV ecosystem string to filter on the way an npm/PyPI/... advisory
does; and a missing severity defaults to `high`, not the SCA rows' `medium` default
(`docs/VERSIONS-DB.md` §3's own frozen text), via an optional second `DEFAULT` argument added to
`_veng_advisories_normalize_severity` rather than a second function, so every SCA call site is
unaffected.
The product key is normalised through `banner_normalize_product`
(`modules/dast/passive/banner_engine.sh`), sourced lazily, never re-implemented - the identical
writer/reader-drift discipline the six SCA importers already apply to `sca_*_normalize_name`.
Rows land in `data/versions.db` only, never `data/advisories.db`.
`tests/suites/vendor-engines-advisories.sh` section D2 is the fixture-driven proof (against
`tests/fixtures/vendor-engines/osv/SCOURSH-FIXTURE-OSV-BANNER-*.json`), including that the wildcard
admits two different non-SCA ecosystem strings for one product and the writer still dedupes them into a
single row, and that re-running `advisories banner` replaces the whole namespace - the same
per-ecosystem replace semantics every SCA ecosystem already has - without touching any SCA ecosystem's
rows or `data/advisories.db`.
`docs/VERSIONS-DB.md` §5, `docs/ADAPTERS.md` §10 and `docs/FOUNDATION.md` tension 25's own section are
all updated in the same change to carry the real command instead of the "no importer today" gap.

**Step 3a-3d shipped the SAST module's rule packs and engine.**
Four tickets landed, in this order:

- **3a** (`6f25a67`, "SAST: native pattern engine + seed secrets/crypto/injection/python rules")
  shipped `modules/sast/engine.sh` (the native pattern engine: walks the repo, applies per-language
  rule packs, matches only through `lib/core.sh`'s `scan_match` family per tension 4 rule 2, and
  implements the `context` directive - the first ticket to evaluate it at all), `modules/sast/run.sh`
  (the `scan_dispatch sast` entry point, sourced rather than subprocessed per its own header), and
  four rule packs: `modules/sast/rules/secrets.rules`, `crypto.rules`, `injection.rules`, and
  `python.rules`.
  It also closed finding F4 (the `context-deny` window contradiction between `rules/RULE-FORMAT.md`
  §12.1 and §12.2); see `docs/FOUNDATION.md` "Known follow-ups" for the closure detail.
- **3c** (`754a994`, "SAST: seed Go rule pack") shipped `modules/sast/rules/go.rules`.
  It landed before 3b in commit order even though it is lettered after it; the letter is a step-3
  sub-label from the ticket titles, not a landing-order guarantee.
- **3b** (`446f642`, "SAST: seed JS/TS rule pack") shipped `modules/sast/rules/javascript.rules`.
- **3d** (`910d2c7`, "SAST: seed Java rule pack") shipped `modules/sast/rules/java.rules`: `Runtime.exec`
  is deliberately *not* re-declared under a new `SAST-JAVA-*` id, since `injection.rules`' existing
  `SAST-INJ-OS_COMMAND-01` already carries `Runtime.getRuntime().exec(` as one of its alternatives; the
  pack instead adds JDBC statement concatenation, XML parsers missing `disallow-doctype` (an absence
  check, `context-deny` with a non-zero window), unsafe `readObject` deserialization, a trust-all
  `X509TrustManager`/`HostnameVerifier` pair (two ids, one per code shape), and SpEL/OGNL injection (two
  ids, one per library). It landed after 3e in commit order, out of letter order, same as 3c did for 3b.

What `modules/sast/rules/` holds is in the generated block above, counted from the directory.
Do not take a pack count from an individual ticket's own description - a ticket written before a
sibling pack landed will list fewer, which is how this paragraph itself used to be wrong; the directory
is the source, and the generator reads it.

**Step 3e shipped `history.sh`, landing after 3a-3c and out of letter order (§13 lists it last in the
step-3 sentence, but it is not "3d").**
`18c4c3f` ("SAST: history.sh - replay secrets.rules across git history (§13 step 3e)") shipped
`modules/sast/history.sh` (429 lines): it replays `modules/sast/rules/secrets.rules` against git
history rather than the working tree, bounded by a commit/time window per `docs/DESIGN.md` §6.3, and
populates the `SAST-HIST-*` check family - including the `history` fingerprint profile (`blob_sha`,
`match_digest`, `occurrence`) and the per-finding `oldest_reaching_commit_time` that tension 13's
boundary test and tension 6 condition (b1) read once `state/` exists at step 7.
`tests/suites/sast-history.sh` (295 lines) tests it.
`modules/sast/` now has all three files `docs/DESIGN.md` §13 step 3 names for it: `engine.sh`, `run.sh`,
and `history.sh`; step 3's §6.3 rule-pack catalog is complete as of the `nosql.rules`/`ldap.rules`
landing, per the generated block above.

**Findings still open after 3a-3d and 3e, at the time this section was written:**

F5 and F20 have since closed too, once step 6 (cloud) landed and supplied `COMPOSITE-TOKEN-HIJACK`'s
third `requires` contributor - see "`rules/derived.rules` now seeds `COMPOSITE-TOKEN-HIJACK`" above and
`docs/FOUNDATION.md`'s "Known follow-ups" for the closure detail and the new finding (F21) it surfaced.

F3, F4, F8, F17, and F16's `look` half are closed (F3 and F8 as of step 2's `lib/checks.sh`; F4 as of 3a
above; F17 as of `lib/awscli.sh` landing - `aws_ro` sets `AWS_PAGER=''` rather than `--no-cli-pager`, see
"AWS module: what exists ahead of step 6" below; F16's `look` half as of `lib/core.sh`'s
`db_lookup_exact` and its new `tests/suites/core.sh` test - see `docs/FOUNDATION.md`'s "Known follow-ups"
for the full closure detail); do not re-flag any of them.

**`dev` is the integration branch; `main` is the release branch.** Work lands on `dev` first (squash
commits) and reaches `main` later in batches. Both branches exist on the remote; `main` is the default
branch (`origin/HEAD -> origin/main`). Historical narrative that says a ticket "landed on `dev`" remains
accurate. Do not assume `main` carries all the work that `dev` does.

**`main` lags `dev` - check the actual branch tip, not a stale local checkout, before declaring a
dependency unlanded.** This project develops on `dev` and merges to `main` in batches, so a checkout of
`main` can be several merged tickets behind what `dev` already has. A stale local checkout of either
branch makes that problem worse.
An earlier agent run on the 3b ticket read a `main` checkout where `modules/` was genuinely still
absent, concluded the 3a dependency (and this stale memory) meant the work hadn't landed, and moved the
ticket to `blocked` - when 3a had in fact already merged to `dev`.
Before concluding a dependency is missing, check the actual workspace branch and, if it is behind, fetch
and check the remote tip rather than trusting a stale checkout or this file's prose alone.

**A ticket can never cite its own landing sha, because the squash merge mints that sha afterwards.**
Landings reach `dev` as squash commits, so the sha a ticket's own branch carries is not the sha its work
ends up with, and a ticket writing "`<sha>` (this ticket)" into these docs is guessing at a commit that
does not exist yet and generally never will.
This has already happened three times and shipped every time: `ae03175` (the Dockerfile slice, really
`25abfa3`), `11e7c97` (the Ruby SCA slice, really `a2d37aa`) and `d7a746f` (the Kubernetes IaC slice,
really `bb75c9b`) - eight references between them across `AGENTS.md` and `docs/FOUNDATION.md`, none of
which `git cat-file -e` could resolve until this change corrected them.
The third one landed while this very change was in review, which is the argument for the rule.
Write the landing in prose without a sha ("this ticket adds ..."), and let the next ticket that touches
the paragraph fill in the real one.
Before trusting any sha in these two files, resolve it:

```sh
grep -ohE '`[0-9a-f]{7,40}`' AGENTS.md docs/FOUNDATION.md | tr -d '`' | sort -u |
  while read -r s; do
    git cat-file -e "$s^{commit}" 2>/dev/null || echo "MISSING $s"
  done
```

It has exactly five known false positives, all in prose rather than in a citation: the two decimal/octal
IPv4 literals in `docs/FOUNDATION.md` tension 19's SSRF text (`2851995906`, `025154325002`), which are
not shas at all, and `ae03175`/`11e7c97`/`d7a746f` in the paragraph immediately above, which this note
quotes on purpose as the bad values to recognise.
Anything else it reports is a real reference to a commit that does not exist, and is a bug.

**A branch marked done with no recorded landing commit is usually a bookkeeping gap, not stranded
work - prove the work is really unlanded before rescuing it by hand.**
(This project's default branch is `main`, but work lands on `dev` first. Check whether the work reached
`dev` before concluding it is unlanded. The commands below show how to test against `dev`; adapt them as
needed for the workflow.)
Because every landing squashes, `git log origin/main..<branch>` reports "1 commit ahead" for a branch
whose content is *already fully merged*, so commits-ahead is not evidence of anything.
The test that actually discriminates is `git cherry origin/main origin/<branch>`: a leading `-` means the
patch is already upstream, `+` means it is not.
Confirm a `-` by comparing trees (`git rev-parse <branch>^{tree}` against the `main` commit that landed
it); identical trees mean there is nothing to rescue and the correct outcome is to say so, not to open
an empty PR.
Two shapes cause a missing landing record: a landing recorded against a sibling branch that shared the
work, and merge-conflict-resolution branches, which resolve the conflict in the source branch's own
workspace and so frequently own no branch of their own.
Unpushed work, if any exists, can also live outside this repository entirely, in whatever per-task
workspace the driving automation used - sweep those clones and any local stashes
(`git rev-list HEAD --not --remotes=origin` plus `git stash list`) before concluding a branch missing
from `origin` means the work is lost; a commit found that way still has to be compared against `main`
artifact by artifact, since it is usually a superseded draft of what already landed.

**One piece of step 5 landed out of sequence: `lib/http.sh` (the scope-gate chokepoint,
docs/FOUNDATION.md tension 19) now exists**, built and reviewed as its own ticket once tension 19's
contract itself was signed off, rather than waiting for steps 2-4.  It has no dependency on `scan.sh`,
SAST, or SCA/IaC - it is a self-contained URL-normalization/tuple-match/deny-list/redirect-loop library
over `config/scope.conf` - so pulling it forward cost nothing those steps would otherwise have blocked.
`modules/dast/`, the rate limiter/request budget/circuit breaker (tension 16), and IDN/general-IPv6-CIDR
support (both explicitly out of scope for this ticket) still arrive at step 5 proper.  Do not read this
paragraph as "step 5 is done" - see "Current position" above for what is actually next.
`docs/STEP5-DAST-PLAN.md` is the sub-ticket breakdown for that remaining step-5 work and already excludes
`lib/http.sh` from its "still to plan" list, since this paragraph is where that fact is recorded.

**A second piece of a later step also landed out of sequence: `modules/iac/` (step 4's IaC half) now
exists - in three separate landings, and still only partial.**
`5de4460` ("IaC: Terraform checks via the pattern-rule engine (§13 step 4)") shipped `modules/iac/run.sh`
(the `scan_dispatch iac` entry point), `modules/iac/parse.sh` (the Terraform HCL parser), and
`modules/iac/terraform.rules`, run through the same native pattern engine `modules/sast/engine.sh` built
at step 3a.
`terraform.rules` seeds seven checks: `IAC-TF-OPEN_CIDR-01`, `IAC-TF-PUBLIC_ACL-01`,
`IAC-TF-UNENCRYPTED-01`, `IAC-TF-KEY_ROTATION_DISABLED-01`, `IAC-TF-PUBLIC_IP-01`,
`IAC-TF-HARDCODED_SECRET-01`, and `IAC-TF-RDS_PUBLIC-01`.
`tests/suites/iac.sh` tests it.
A second landing, `add2b21` ("IaC: Helm chart checks via the pattern-rule engine (§13 step 4)"),
added `modules/iac/helm.rules`: three checks (`IAC-HELM-HOST_PORT-01`, `IAC-HELM-HOST_MOUNT-01`,
`IAC-HELM-HARDCODED_SECRET-01`) against Helm chart sources only (`values.yaml` and
`templates/*.yaml`) - its own header states that scope discipline explicitly (never a docker-compose
file, never a bare non-Helm Kubernetes manifest) and its own "KNOWN GAP" note confirms no
`modules/iac/kubernetes.rules` (or any other Kubernetes-manifest pattern pack) exists on `dev` as of
that landing.
A third landing, `25abfa3` ("IaC: Dockerfile checks via the pattern-rule engine (§13 step 4)") added
`modules/iac/dockerfile.rules`: six checks (`IAC-DOCKER-ROOT_USER-01`,
`IAC-DOCKER-LATEST_TAG-01`, `IAC-DOCKER-SECRET_ENV-01`, `IAC-DOCKER-REMOTE_ADD-01`,
`IAC-DOCKER-PIPE_TO_SHELL-01`, `IAC-DOCKER-UNPINNED_DIGEST-01`) scoped strictly to `Dockerfile`,
`Dockerfile.*`, and `*.dockerfile` - `docker-compose*.yml` and Helm `values.yaml` are deliberately NOT
in this pack's `files:` list, per `docs/DESIGN.md` §3's original combined `containers.rules` sketch
being deliberately split one-format-per-file.
Which §6.6 slices have landed, and the on-disk pattern-pack count that `tests/lint-rules.sh`'s E060
fixture-coverage note reports, are both in the generated block above.
These packs landed ahead of step 3's then-remaining rule packs and ahead of step 4's own SCA half, the
same "land what's ready, out of strict step order" pattern as `lib/http.sh` above; step 4's SCA half
has its own paragraph below.

**A third piece of step 4 has now landed, in five sub-tickets: `modules/sca/` (the SCA module's npm,
Python, Ruby, Java, and PHP slices).**
`ed8c283` ("SCA: parse npm lockfiles and match against data/advisories.db") shipped `modules/sca/run.sh`
(the `scan_dispatch sca` entry point - no check-registry gate, unlike SAST/IaC, since SCA is a table
lookup rather than a pattern-rule engine) and `modules/sca/engine.sh`: lockfile discovery,
`package-lock.json` (v1 and v2/v3), `yarn.lock`, and `pnpm-lock.yaml` parsing, npm's own (identity)
name normalisation, and the `data/advisories.db` exact-match lookup (`sca_lookup_exact`/
`sca_package_known`, both routed through `lib/core.sh`'s `db_lookup_exact` per tension 25), emitting
`SCA-NPM-VULNERABLE_DEP-01` and the `SCA-COV-UNKNOWN_VERSION-01` roll-up.
A follow-on ticket ("SCA: parse Python lockfiles and match against data/advisories.db") then added the
module's Python slice on top of that same `run.sh`/`engine.sh` split, exactly as `run.sh`'s own header
comment anticipated for a sibling ecosystem: `requirements.txt`, `poetry.lock`, and `Pipfile.lock`
parsing, PEP 503 name normalisation (`sca_pypi_normalize_name`), and `SCA-PY-VULNERABLE_DEP-01`
findings under ecosystem `pypi`, plus its own `SCA-COV-UNKNOWN_VERSION-01` roll-up - a separate finding
from npm's own when both ecosystems have unknown-version cases in the same run, a stated scope limit
rather than a true cross-ecosystem merge (see `modules/sca/engine.sh`'s `sca_scan_python_tree` header
comment).

`a2d37aa` ("SCA: parse Ruby Gemfile.lock and match against data/advisories.db (§13 step 4)") then added
Ruby/RubyGems, in `modules/sca/engine.sh` alongside the npm parser rather than a forked file:
`sca_parse_gemfile_lock` (Gemfile.lock's `GEM`/`GIT`/`PATH` `specs:` blocks - already flat, one resolved
gem per 4-space-indented line, so unlike npm v1 no recursion is needed), `sca_ruby_normalize_name`
(lowercase, tension 25's RubyGems rule - unlike npm's identity function), and direct-vs-transitive
classified from the lockfile's own top-level `DEPENDENCIES` stanza versus a specs-only entry.  It mints
`SCA-RUBY-VULNERABLE_DEP-01` via the same `_sca_emit_finding` the npm path uses, now dispatched by
ecosystem (`_sca_check_id_for_ecosystem`) rather than hardcoded to npm's own check id.
UNLIKE Python, Ruby joined npm's OWN shared `sca_scan_tree` call rather than getting a sibling function:
`sca_scan_tree` (`modules/sca/engine.sh`) now walks BOTH npm's and RubyGems' lockfiles in one call and
shares one `unknown_count` table across them, because two separate `sca_scan_tree` calls would emit two
`SCA-COV-UNKNOWN_VERSION-01` findings that collide on one fingerprint (it carries no
ecosystem/package/advisory_id component) - `findings_merge`'s dedup would then silently drop whichever
ecosystem lost the sort instead of merging their counts.  `sca_scan_python_tree` (the Python slice, see
above) still runs as its own separate call for the same reason it always did - to avoid touching
`sca_scan_tree`'s already-tested npm code path.
`tests/suites/sca.sh` proves the npm+Ruby merge concretely with a `mixed-ecosystems` fixture carrying
both an npm lockfile and a Gemfile.lock, asserting exactly one roll-up finding whose breakdown names
both ecosystems, and separately tests the Python slice and the real `scan.sh sca` end-to-end path for
all three ecosystems.
`tests/fixtures/sca/advisories.db` now carries `npm`, `pypi`, and `RubyGems` fixture rows, with the npm
and RubyGems rows sorted together under `LC_ALL=C` (tension 25's own `look`-compatible sort
requirement).

Java (`pom.xml`/`build.gradle`, `a1b3c43`) and PHP/Composer (`composer.lock`, `7e7b186`) landed after
that paragraph was written, each without updating this section; `ab23b79` went back and corrected the
"still open" sentences for both.

**The Go slice (`go.mod`/`go.sum`) landed last, and is the first SCA ecosystem to ship as its own
engine file: `modules/sca/go_engine.sh`.**
PHP had already broken `engine.sh`'s monopoly with `modules/sca/php_engine.sh`, but PHP's parser is
still driven from inside `sca_scan_tree`; Go is fully standalone - `sca_go_scan_tree` is its own entry
point, called from its own `_sca_go_run` in `modules/sca/run.sh`, exactly as that file's own header
invited a further ecosystem to land ("do not fork this file per ecosystem").
It parses `go.mod`'s `require` lines (single-line and block form), reading a trailing `// indirect`
comment as the direct-vs-transitive signal, and falls back to `go.sum` when no `go.mod` sits beside it -
in which case `dependency_type` is reported **`unknown`**, never guessed.
`go.mod` wins when both are present in one directory.
Normalisation follows tension 25's frozen Go row: the `/vN` major-version suffix is **retained** and a
`+incompatible` version suffix is **stripped** before the `data/advisories.db` lookup, and both halves
are pinned by a test that fails under the naive opposite reading.
`replace`/`exclude` directives are **not** resolved - a stated limitation recorded in
`go_engine.sh`'s own header and surfaced at runtime as a
`reason=go_replace_exclude_directives_not_resolved` coverage_reduction, not hidden.
`sca_go_scan_tree` does its own `data/advisories.db`-readable check (unlike `sca_scan_python_tree` and
`sca_scan_java_tree`, which rely on `_sca_npm_run` having gone first), so `_sca_go_run` carries no
ordering requirement; it is still called last for a stable emission order.
Like Python and Java, Go emits its **own** `SCA-COV-UNKNOWN_VERSION-01` roll-up rather than joining
npm/Ruby/PHP's shared one - the same stated, filed cross-ecosystem-merge gap, not a new one.
With Go landed, step 4's SCA half covers every §6.5 manifest format; `tests/fixtures/sca/advisories.db`
now carries `Go` rows alongside `npm`, `pypi`, `RubyGems`, `composer`, and `maven`, all sorted together
under `LC_ALL=C` (tension 25's `look`-compatible sort requirement).

**A third piece of step 4's IaC half has since landed on top of the Terraform one above:
`modules/iac/docker-compose.rules` (the "IaC: docker-compose checks via the pattern-rule engine"
ticket).**
docs/DESIGN.md §6.6 bundles docker-compose in with Dockerfile/Kubernetes/Helm under one prose
"containers.rules" bullet, but none of the decomposed IaC tickets had claimed the docker-compose slice
itself; this ticket closes exactly that one gap, reusing `modules/iac/run.sh`/`parse.sh` unchanged (they
already existed from the Terraform landing above) and adding only the new flat pack file plus its
fixtures.
`docker-compose.rules` seeds four checks: `IAC-COMPOSE-EXPOSED_PORT-01` (a host port bound without
restricting the interface), `IAC-COMPOSE-PRIVILEGED-01` (`privileged: true`),
`IAC-COMPOSE-SENSITIVE_MOUNT-01` (a host bind mount of `/var/run/docker.sock`, `/etc`, `/root`, `/home`,
`/proc`, `/sys`, or `/` itself), and `IAC-COMPOSE-PLAINTEXT_SECRET-01` (a literal credential value in an
`environment:` entry, rather than a `${VAR}`/`env_file:` reference).
Its `files:` globs match `docker-compose.yml`/`compose.yml` (and their `.yaml`/override-variant forms)
only - `tests/suites/iac.sh` has a dedicated cross-shape section proving a Kubernetes-manifest-shaped and
a Helm `values.yaml`-shaped fixture, each deliberately carrying content that would trip every
`IAC-COMPOSE-*` check if the engine ever inspected file content, still produce zero findings, and that a
mixed directory holding one file of each IaC shape never lets a check cross-attribute to the wrong file.
This paragraph describes one slice of §6.6's container-rules bullet, not the bullet; the generated
block above is what says which of its slices are in.

Step 1 delivered `lib/records.sh`, `lib/core.sh`, `lib/findings.sh` and `lib/report.sh`, plus
`rules/redaction.rules`, `data/severity-rubric.conf`, the `config/*.example` files, a fixture
end-to-end path under `tests/e2e/`, and the test suite.
The six findings that blocked it (F13, F14, F12, F15, F16, and F18 by consequence) are **closed**, each
in the tension that owns it; see `docs/FOUNDATION.md` "Known follow-ups".

Step 2 delivered `scan.sh` (the §5 CLI grammar, tension 14's exit-code precedence, and wiring
`lib/config.sh` ahead of dispatch) and, in a later ticket, `lib/checks.sh` (tension 15's check-set
filter chain and registry loader, wired into `scan.sh` via `_scan_apply_profile_filter` ahead of every
`scan_dispatch`).
Findings F3 (which of two incompatible readings decides the `compliance` profile - settled on the TAG
reading) and F8 (`derived` checks are exempt from the `--intensity` ceiling) are **closed** as part of
that; see their entries in `docs/FOUNDATION.md` "Known follow-ups", and tension 15's own RESOLUTION,
both amended in the same change.
`lib/checks.sh` also wires `SCOURSH_SELECTED_CHECKS`, the env var `lib/findings.sh`'s
`_derived_record_selected` was already reading at step 1 in anticipation of this filter chain landing.

**What steps 1 and 2 deliberately did not build**, so the boundary is not rediscovered: anything under
`modules/`, `lib/http.sh`, `lib/engines.sh`, `lib/awscli.sh`, SARIF, the compliance report, any shipped
rule pack, and `state/`.
`lib/http.sh` landed anyway, out of sequence - see above.
**Step 3 then filled in most of that gap**: `modules/sast/` (with `engine.sh`, `run.sh`, AND
`history.sh` - see above) and its rule packs exist, so `scan_dispatch sast` no longer no-ops and
`_scan_apply_profile_filter` finds a non-empty registry for SAST checks.
**The IaC tickets (see the step 4 paragraph above) then did the same for `modules/iac/`**: it holds
`run.sh` and `parse.sh` plus the packs the generated block above lists, so `scan_dispatch iac` no longer
no-ops either and `_scan_apply_profile_filter` finds a non-empty registry for IaC checks too -
`modules/iac/` is off the "do not exist yet" list accordingly.
`modules/sca/` also landed out of sequence - see above.
`lib/engines.sh` also landed out of sequence, ahead of step 5/6/step-3's then-remaining packs - see
the paragraph above.
**Current-status note (updated 2026-09-21):** `lib/awscli.sh` and the compliance report have landed (SARIF has since
landed in full - see the SARIF-01 through SARIF-05 landing paragraphs above - and `state/` has since
landed too, per `docs/STEP7-STATE-PLAN.md`); which module directories exist is in the generated block
above.
**Current-status note (updated 2026-09-24):** every module now has a real entry point
(`modules/{sast,sca,iac,dast,network,image}/run.sh` and `modules/cloud/aws/run.sh`), so
`scan_dispatch`'s `reason=not_yet_built` no-op (`scan.sh`) is unreachable for every shipped command; it
fires only if a module's `run.sh` is missing from disk.
Two separate coverage_reduction mechanisms in `scan.sh` are still easy to conflate, and `sca` is where
they differ: `scan_dispatch sca` does real work for npm/yarn/pnpm, Python, RubyGems, Maven, Composer,
and Go, but
`_scan_apply_profile_filter sca` still records `reason=no_check_registry_on_disk_yet` on every run, and
always will - by design, not because the module is unbuilt.
`_scan_apply_profile_filter`'s check-registry side loads check ids from on-disk `*.rules` files
(`checks_registry_load`), and `modules/sca/` ships none: SCA is a table lookup against
`data/advisories.db`, not a pattern-rule engine, so it has no `modules/sca/checks.rules` registry to
ever populate (`modules/sca/run.sh`'s own header states this explicitly) and its findings are emitted
directly by the engine files instead.
Both mechanisms are real and tested against fixtures.
Diff classification (tension 12) and baseline suppression (tension 11 steps 5 and 6) belong to step 7;
step 1 ships the primitives they call - the merge, the fingerprint, `findings_mark_suppressed`, and
`classify_derived`, which is pure and already tested against tension 6's whole case table.

**Two run.json fields are deliberately empty at step 1**, rather than absent, so a
consumer never has to handle a missing key and the gap is visible in the output:

- `regions` is `[]`. Region iteration is `modules/cloud/aws/regions.sh` at step 6;
  nothing before it visits a region, and inferring regions from a finding's cell
  would report where findings happened to land rather than where the run looked.
- `run_identity` is absent. `docs/FOUNDATION.md` tension 18 records it in
  run.json, but its inputs include the normalised CLI flags, which arrive with
  `scan.sh` at step 2.

`checks_run` is the set of checks the run LOADED AND EXECUTED. It is not
tension 12's `covered_checks`, which is per-(check, cell) coverage persisted in
`state/` and owned by step 7: a check can be in `checks_run` and still be
uncovered for a cell the run never visited.

At step 1, `rules/derived.rules` was deliberately **not** seeded: findings F5 and F20 recorded that
`COMPOSITE-TOKEN-HIJACK`'s contributors did not exist until steps 5 and 6, so seeding it then would have
been a guaranteed `E051` lint failure. Both steps have since landed and `rules/derived.rules` now seeds
the real record - see "`rules/derived.rules` now seeds `COMPOSITE-TOKEN-HIJACK`" above. The derived
*mechanism* itself was delivered at step 1 and is tested against a fixture composite under
`tests/fixtures/rules/derived.rules`.

**Read `docs/FOUNDATION.md` "Known follow-ups" before starting step 2.**
Six findings remain open (F4, F3, F5, F20, F8, F17, plus F16's `look` half); all are cheap corrections
that cost nothing to defer, and each names the step it must land before.
This is a snapshot from before step 2 landed and is kept for history; it is stale on its own.
All six have since closed - F3, F4, and F8 as of step 2/3a; F17 as of `lib/awscli.sh`; F16's `look` half
as of `lib/core.sh`'s `db_lookup_exact`; and F5/F20 once step 6 (cloud) landed and supplied
`COMPOSITE-TOKEN-HIJACK`'s third contributor - see "Findings still open after 3a-3d and 3e" above for the
detail on each.

Two amendments to §13 come from `docs/FOUNDATION.md` and applied from the start:

- `lib/records.sh` (the record parser) is built **before** step 1's stated contents, since tensions 1, 6, 9, 15, and 26 all depend on it.
- `lib/awscli.sh` is added to the layout and lands at the start of step 6, before any `aws/live/*.sh` script exists, so no script is ever written against a bare `aws`. **Update:** `lib/awscli.sh` itself now exists (see "AWS module: what exists ahead of step 6" below) - built out of sequence, deliberately, without the `aws/live/*.sh` scripts it was meant to land alongside.
