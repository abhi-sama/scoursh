# Release and packaging

The release tarball, the smoke gate and the installed layout.
Moved word for word from the root `AGENTS.md`, which links here ([back to the index](../AGENTS.md#guides)).
"Above" and "below" refer to the original single file, so a section named that way may now be in a sibling guide.

## Release and packaging: `tools/build-release.sh`, the `tools/smoke-installed.sh` gate, and the installed layout

- **Checkout vs installed copy is decided by ONE generated marker, `.scoursh-packaged`, never by
  install-root writability** (`docs/adr/0002-installed-layout.md`; `docs/FOUNDATION.md` tension 26's
  2026-09-23 packaging amendment). `lib/layout.sh` (sourced by `lib/core.sh`) resolves and exports
  `SCOURSH_CONF_DIR`/`SCOURSH_DATA_DIR`/`SCOURSH_STATE_DIR`/`SCOURSH_REPORTS_DIR`: a checkout (no marker)
  keeps in-tree `config/`, `data/`, `state/`, `reports/` exactly as before; an installed copy uses
  `${XDG_CONFIG_HOME:-~/.config}/scoursh`, `${XDG_DATA_HOME:-~/.local/share}/scoursh` and
  `${XDG_STATE_HOME:-~/.local/state}/scoursh/{state,reports}`; `SCOURSH_HOME` wins in either mode as one
  `{config,data,state,reports}` root. Rules, payloads, wordlists and compliance data always stay under
  the install root; generated databases (`scoursh_data_file`) and vendored engine assets
  (`scoursh_engine_dir`) prefer the user data dir and fall back to the install root, and the per-file
  environment overrides still win. `scan.sh paths` (`scoursh paths` once installed) prints every
  resolved location; `scan.sh --version` prints `VERSION`. New code that reads or writes operator data
  resolves through these variables, never `$SCOURSH_INSTALL_ROOT/config` and friends -
  `tests/suites/layout.sh` is the read-only installed-copy regression suite.
- **The tarball ships only `BR_RELEASE_PATHS` (`tools/build-release.sh`), and only COMMITTED bytes at the ref.** A new runtime file outside `lib/`, `modules/`, `rules/`, `data/`, `docs/`, `config/*.example` and the three listed `tools/` scripts will NOT ship until it is added there - and a runtime read from `tests/` or `bench/` breaks every installed copy (the reason the AWS allowlist moved to `data/`).
- **The build refuses forbidden shapes even when committed**: vendored engine `bin/`/`rules/`, `*.db`, non-example config, a committed `.scoursh-packaged`. The marker and the four `bin/` links (`scoursh`, `scoursh-vendor`, `scoursh-sandbox`, `scoursh-netns`) are generated, never committed.
- **The gate (`tools/smoke-installed.sh`) is strict**: read-only extraction, a symlinked entry point, `scoursh paths` must place state and reports outside the install root, a real `sast` scan must succeed, and the install tree must be unchanged afterwards. Since the installed-layout resolver landed (#340) it PASSES on this tree (measured 2026-09-24: `tools/build-release.sh "$(cat VERSION)" DIR` then `tools/smoke-installed.sh DIR/scoursh-*.tar.gz`, about 40s). `tests/suites/build-release.sh` section E still decides "has the resolver landed" by grepping `lib/core.sh` for `SCOURSH_STATE_DIR`, which now lives in `lib/layout.sh`, so a regression that made the gate refuse would fall into its pre-resolver "refusal accepted" branch - a filed follow-up; do not trust a green section E alone.
- **The macOS Bash companion is a separate, GPLv3+ overlay asset, never part of `tools/build-release.sh`'s neutral tarball.** `tools/build-macos-bash.sh` checksum-verifies unmodified Bash 5.3, builds arm64 (macOS 11.0) plus x86_64 (10.13), checks the universal binary's linkage, and release CI passes `--verify-reproducible` to require a byte-identical independent rebuild. `tools/package-macos-bash.sh` writes `scoursh-VERSION-macos-bash.tar.gz` with only `libexec/bash`, Bash's exact `COPYING`, and `README-bash.txt`, plus same-release `bash-5.3.tar.gz`, `build-macos-bash.sh`, and their checksum manifest. `scan.sh` resolves its own physical directory before the Bash gate, so its candidate order is `SCOURSH_BASH`, adjacent `libexec/bash`, Homebrew, then `PATH`; it never trusts the bundled binary without the ordinary version check. `tools/smoke-macos-bash.sh` is the release proof: read-only overlay, stock `/bin/bash`, no `SCOURSH_BASH`, a fake failing PATH `bash`, and equal normalized findings against the neutral tarball.
- **`.github/workflows/release.yml` is DORMANT**: it runs only on a pushed `vX.Y.Z`/`vX.Y.Z-*` tag whose commit is on `main` with a green push-to-main `ci.yml` run (a `workflow_dispatch` run is a dry run that publishes nothing); the Linux build and credential-less macOS Bash jobs run repository code, while the publish job runs none, verifies the companion's source/build-script/license material structurally, attests every release asset, and publishes an immutable release. No tag has been pushed. `docs/USAGE.md` "Installing from a release" is the operator/maintainer procedure.
- **Homebrew**: `packaging/homebrew/scoursh.rb` is a formula TEMPLATE (`@VERSION@`/`@SHA256@` placeholders) that installs into `libexec` behind a wrapper pinning Homebrew's bash, and must install `.scoursh-packaged` explicitly (Ruby's `Dir["*"]` skips dotfiles). `packaging/homebrew/self-check.sh` audits/installs/tests it against a local tarball and skips cleanly without Homebrew. No tap repository exists yet; `packaging/homebrew/README.md` is the publication handoff.
- **Not built yet** (see `ROADMAP.md`): a published container image, an `install.sh`, a setup-time engine install (for example semgrep), and an `engines.lock` pinning vendored engine versions/checksums.
