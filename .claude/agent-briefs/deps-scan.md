# Brief: dependency-vulnerability gate for the vendored OpenConnect stack

- **Base:** `main` @ `ad512bd` (PRD #3 Phase 1 merged). Branch `feature/deps-scan`, worktree `../zeo-vpn-bar-deps-scan`.
- **Origin:** PRD #3 Phase 1 integrated audit, auditor-int N1 (`.claude/agent-briefs/prd-3-phase1-reviews.md`); the user approved it on 2026-09-27.
- **Why:** M2 statically links OpenConnect, GnuTLS, nettle, gmp and libtasn1 into a runner that parses hostile TLS. The repository has no SwiftPM package dependencies, and the gate has no vulnerability slot, so a published CVE in a pinned version would go unnoticed.

## Roster

- units: 1 — one small tooling change
- coder-deps: pending
- reviewer: after the coder's report (single reviewer; tooling change, one clean round)
- auditor / tester / architect / documenter / fact-checker: closed — tooling-only change with no product behaviour; the reviewer checks the planted control and the CI job

## Deliverable

1. `devbox.json` / `devbox.lock`: add the scanner at a pinned version (`grype` preferred; it matches CycloneDX components by CPE, which C libraries need since they have no package-ecosystem purl; justify in the commit if you pick `osv-scanner` instead).
2. A script that generates a CycloneDX SBOM from `ThirdParty/openconnect-stack.pins` (the single source of versions): one component per pin line, with a CPE for each (verify each vendor/product string against the NVD CPE dictionary, e.g. `cpe:2.3:a:gnu:gnutls`, `cpe:2.3:a:infradead:openconnect`, and say which you verified) and the SHA-256 as a hash. Also include the system `libxml2` and `zlib` the runner links dynamically only if the scanner can resolve their versions meaningfully; otherwise record them as out of scope in the script's comment.
3. `task scan:deps`: generate the SBOM and run the scanner with a failing severity threshold (propose one; default `--fail-on high`), a pinned, cached vulnerability database, and a clear message naming the component and CVE. Add it to `gate` only if it does not require network access on every run; otherwise keep it out of `gate` like `check:private-content` and say so in CONTRIBUTING.
4. A planted control: a test mode or fixture that scans an SBOM with a known-vulnerable old version (e.g. an old GnuTLS with a published high CVE) and must fail; run it as part of the target or its own `task` target.
5. A CI job in `.github/workflows/test.yml` running `task scan:deps` (pinned actions by SHA, `contents: read`, no `pull_request_target`), plus a scheduled trigger (weekly) so new CVEs against unchanged pins surface.
6. CONTRIBUTING's gate table gains the target; `.claude/agent-team.md`'s Quality gates get a `dependency scan:` line.

## Rules

- Stage by explicit path; no `git add -A`; no amends after reporting a SHA. Conventional commit messages, no em dashes, ending with `Co-Authored-By: Claude Opus 5.5 (1M context) <noreply@anthropic.com>`.
- No private names, hosts, credentials or local absolute paths in anything tracked.
- Gates: `devbox install`, then `PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" task <target>` outside devbox shell. Run `task check:public-content`, `task scan:secrets`, the new target and its control; a full `task gate` only with the lead's token.
- Report measured vs inferred, with the scanner's actual output for the real pins (list any CVEs it finds against the pinned versions; do not suppress them).

## Amendments

(none yet)

### A1 — 2026-09-28: rulings on coder-deps's four questions (lead + user)

1. **User decision: version-scoped ignore list.** A committed grype ignore file with one rule per CVE, each pinned to package `gnutls` at version `3.8.13` and the exact CVE ID, with the upstream advisory reference (gnutls.org security-new.html, the fixing version) as the reason. A version bump makes every rule stop matching, so the CVEs come back for review; any new CVE is still reported. The script's comment says why the rules exist (NVD configurations carry `cpe:2.3:a:gnu:gnutls:-` with no version range).
2. **User decision: CI only.** No local vulnerability database. `task scan:deps` refuses to run outside CI (e.g. without `CI=true`) with a message saying it is a CI job, and never downloads a database locally; the planted control still runs locally if it needs no database (otherwise it runs in CI too). **Delete the 3 GB database you created under `~/Library/Caches/zeo-vpn-bar/grype-db`.** In CI the database lives in the runner's temporary cache, downloaded per run.
3. **Lead ruling: out of `gate`**, like `check:private-content` (a time-varying verdict must not break unrelated changes). CONTRIBUTING says so. "Pinned database" means: the grype version pins the schema, and grype verifies the archive checksum; no snapshot.
4. **Lead ruling: a separate `.github/workflows/scan-deps.yml`** (push to main, pull request, weekly schedule, manual dispatch; ubuntu; the grype release binary pinned by version and SHA-256, as gitleaks is; actions pinned by SHA; `contents: read`). The weekly run on the private repository costs a few minutes a week; accepted.

### A2 — 2026-09-28: reviewer-deps findings at `2d8ce5c` (nothing Blocking)

reviewer-deps measured: the grype SHA-256 matches upstream; the SBOM is deterministic and pin-derived; CPEs confirmed; the refusal works; a stub-grype run exercises every scan branch correctly; no workflow-injection surface. Worklist (new commits, no amends):
1. Remove grype from `devbox.json`/`devbox.lock` (it pulls an 85 MB binary for every contributor and invites a bare `grype` run that downloads the 3 GB database, which A1 forbids); fix every sentence that says devbox pins it (`scan-deps.sh`, CONTRIBUTING, the Taskfile header).
2. The control's "the ignore rules hid CVE-2026-42010 on gnutls 3.6.13" message must name both possible causes (a rule hid it, or NVD gave that CVE a real version range that excludes 3.6.13).
3. Make the control prove the `high` threshold, not just some threshold: include a control component whose known CVE is High (not Critical) and assert it fails; otherwise soften the comment.
4. Require `GITHUB_ACTIONS=true` as well as `CI` and `RUNNER_TEMP`, and say in the comment that the refusal is advisory.
5. Add an offline self-test with a stub grype (like the reviewer's cases A-F: clean pass listing ignored matches, stale rule, missing probe, a named High match, a missing control CVE, control exit 0) as `task test:scan-deps`, run locally and in the workflow, needing no database.
6. Nit: "never downloads" in agent-team.md.
The `.gitignore` and agent-team.md macos-26 edits in `2d8ce5c` are correct; the lead names them in the merge commit.
