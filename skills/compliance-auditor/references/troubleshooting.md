# Troubleshooting

## Contents

- [Exit codes](#exit-codes)
- [Node older than 22](#node-older-than-22)
- [First run is slow: ast-grep download](#first-run-is-slow-ast-grep-download)
- [Offline mode](#offline-mode)
- [Missing optional scanners](#missing-optional-scanners)
- [A scanner failed or timed out](#a-scanner-failed-or-timed-out)
- [Build tools: eslint and clippy](#build-tools-eslint-and-clippy)
- [OUT is inside the audited repository](#out-is-inside-the-audited-repository)
- [Remote repositories (--repo)](#remote-repositories---repo)
- [assess.mjs and report.mjs messages](#assessmjs-and-reportmjs-messages)

## Exit codes

Every script uses the same codes.

| Code | Meaning | What to do |
|---|---|---|
| 0 | Success | Continue |
| 2 | Usage or validation error. The message says what is wrong and lists the valid options | Read the message, fix the command or the judgments file, rerun |
| 3 | Internal error (a bug, or corrupt files in `OUT/.work`) | Rerun `scan.mjs` into a fresh `OUT`. If it repeats, tell the user, quote the first lines of the error, and stop; do not hand-edit `.work` files to get past it |

A scanner problem never produces exit 2 or 3 from `scan.mjs`; it is recorded in `runs.json` and the
scan continues.

## Node older than 22

Check with `node --version`. Older versions fail with syntax or import errors. Tell the user to
install Node 22 or later (for example `nvm install 22`, `fnm install 22`, or the installer from
nodejs.org). Do not try to work around it.

## First run is slow: ast-grep download

ast-grep is the default rule scanner. It runs through
`npx --yes -p @ast-grep/cli@0.51.3 ast-grep`, so the first scan downloads the package and its
platform binary (about 57 MB unpacked, about 66 MB in the npm cache). Later runs use the npx cache
and start in under a second. Warn the user before the first scan if they are on a slow or metered
connection.

Prebuilt binaries exist for Linux (x64, arm64), macOS (x64, arm64) and Windows (x64, ia32, arm64).
On other platforms ast-grep shows `missing` and the report lists it as a limitation.

## Offline mode

```bash
node <skill-dir>/scripts/scan.mjs ROOT --out OUT --offline
```

- ast-grep runs from the npx cache. If it was never downloaded, it shows `missing` with
  "@ast-grep/cli 0.51.3 is not in the npx cache and --offline is set". Run one online scan first,
  or accept the limitation.
- Dependency audits (npm-audit) are `skipped`: they need the advisory service.
- semgrep runs with `--offline` (uvx) or `--pull never` (docker).
- clippy, if consented, runs with `cargo --offline`.
- `--repo` cannot be used with `--offline`.

## Missing optional scanners

`scan.mjs --list` shows each scanner's state and install hint. Tell the user what is missing; do
not install anything without their go-ahead.

| Scanner | Adds | Install hint |
|---|---|---|
| ast-grep | Default rules: weak hashes, SQL built by string concatenation, PII in logs, PII fields, routes and erasure inference | Needs Node 22+ with `npx`; downloaded on first run |
| semgrep (experimental: checked end to end in CI on small Python and TypeScript samples) | PII-to-log data-flow rules for Python and JS/TS | `pipx install semgrep`, or have `uvx` or `docker` on PATH (the pinned version is fetched) |
| gitleaks | Hard-coded secrets | gitleaks 8.x: https://github.com/gitleaks/gitleaks#installing |
| npm-audit | Known-vulnerable npm dependencies (`package-lock.json` only) | Comes with npm |
| eslint | Security lint rules from the project's own ESLint setup | Project's `node_modules/.bin/eslint` (any program the repo commits there); needs `--allow-build` |
| clippy | Security-related Rust lints | `rustup component add clippy`; needs `--allow-build` |

Semgrep skips `test/` and `tests/` folders by default, so PII logged only in test code is not
reported by it. Auditing a subfolder of a larger git repository that sits under a `tests/` path
(for example `repo/tests/fixtures/app`) makes Semgrep skip every file: it reports `ok` with 0
findings. Audit the repository root, or a copy outside `tests/`.

osv-scanner and cargo-audit are planned (M2). This version does not run them; installing them has
no effect on the report.

Without gitleaks, hard-coded secrets are not checked: no secret finding is produced. A built-in
secret-pattern scrub still redacts secret-looking text that is already in evidence and in the
report, and the gitleaks entry in `runs.json` says so. Report the missing check as a limitation.

## A scanner failed or timed out

The summary table shows `failed` or `timeout` with a detail, for example
`semgrep (local) exited with 2: Error while running rules:`. Each scanner has a 600 s limit. The
audit continues; controls that depended on that scanner become `unknown` unless your judgment cites
code. Report the scanner and its detail under limitations. Full detail is in `OUT/.work/runs.json`.
Do not rerun repeatedly hoping for a different result; one retry is enough.

## Build tools: eslint and clippy

They show `needs-consent` in `--list` and `skipped` ("needs the user's consent (--allow-build)") in a
scan without `--allow-build`. They run the project's own code: clippy runs `build.rs`, proc
macros, `.cargo/config.toml` and `rust-toolchain.toml`; ESLint runs the repository's own
`node_modules/.bin/eslint`, which may be any program the repository commits, with the project's
ESLint config files and plugins. They
run with a reduced environment, and build output goes outside the repository. Ask the user once
(SKILL.md step 3); pass `--allow-build` only on an explicit yes. When declined, the report says the
user declined to run them.

`scan.mjs --list` shows both as `needs-consent` whether or not they are installed. eslint applies
only when `ROOT/node_modules/.bin/eslint` exists; do not run `npm install` to make it exist. clippy
needs cargo with the clippy component: check with `(cd / && cargo clippy --version)`, from `/` so the
repo's `rust-toolchain.toml` is not read. If the component is missing, the scan reports
`cargo clippy is not installed`. clippy needs `Cargo.lock` (it runs with `--locked`).

## OUT is inside the audited repository

`scan.mjs` prints `warning: --out OUT is inside the audited repository; reports and work files will
be written there`, and `report.mjs` prints a similar warning. This is allowed (the default `OUT` is
`./compliance-reports` in the current directory). `OUT` is the only place the workflow writes;
nothing else in the repository is touched. Tell the user once, and suggest adding
`compliance-reports/` to `.gitignore` so reports and `.work/` files are not committed. Do not edit
`.gitignore` yourself. To avoid it, pass an `OUT` outside the repository.

## Remote repositories (--repo)

- Accepted URL forms: `https://`, `ssh://`, `git@host:` and `file://`. Others exit 2.
- `git` must be on PATH. The clone is shallow (`--depth 1`), without submodules or LFS content,
  into `OUT/.work/repo`; any previous clone there is replaced.
- Paths in judgments are relative to `OUT/.work/repo`. `assess.mjs` finds that root in
  `profile.json`; omit `--root`.
- A private repository needs the user's existing git credentials; the clone never prompts.
- Order: `scan.mjs --repo URL --out OUT` (never with `--allow-build`), then
  `detect.mjs OUT/.work/repo`, then, only if build tools can run and the user said yes,
  `scan.mjs OUT/.work/repo --out OUT --allow-build` (a local rescan of the clone).

## assess.mjs and report.mjs messages

| Message | Cause | Fix |
|---|---|---|
| `no OUT/.work/evidence.json; run scan.mjs with --out OUT first` | Wrong `--out`, or scan not run | Use the same `--out` as the scan |
| `--root X is not the scanned root Y (from profile.json); omit --root or pass the scanned root` (exit 2) | `--root` is not the scanned directory | Omit `--root`; it defaults to the scanned root |
| `Unknown framework "hipaa". Valid frameworks: ccpa, dpdp, euaiact, gdpr, iso27701, soc2` | No catalog for that framework | Use a listed id; see [frameworks.md](frameworks.md) |
| `N problem(s) in FILE: ...` | Invalid judgments | See [judgments-format.md](judgments-format.md#validation-errors-and-fixes) |
| `missing findings: OUT/.work/findings.gdpr.json (run scan.mjs and assess.mjs with the same --out first)` | `report.mjs` before `assess.mjs` | Run `assess.mjs` first |
| `--framework must be one of: ccpa, dpdp, euaiact, gdpr, iso27701, soc2` | Bad `--framework` for `report.mjs` | Use a listed id that has findings |
