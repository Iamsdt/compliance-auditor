# Audit workflow, step by step

## Contents

- [Before you start](#before-you-start)
- [1. Confirm ROOT, frameworks and OUT](#1-confirm-root-frameworks-and-out)
- [2. List scanners](#2-list-scanners)
- [3. Detect the project](#3-detect-the-project)
- [4. Scan](#4-scan)
- [5. Judge the controls](#5-judge-the-controls)
- [6. Write judgments and assess](#6-write-judgments-and-assess)
- [7. Build the report and summarize](#7-build-the-report-and-summarize)
- [Files in OUT](#files-in-out)

The outputs below are real, from a small FastAPI app (`app/main.py`, `app/models.py`,
`app/security.py`, `app/config.py`). Paths are shortened. Evidence ids (`EV-...`) are derived from
the scanned content, so yours will differ: always copy them from your own `evidence.json`.

## Before you start

- `<skill-dir>` is the absolute path of the directory containing `SKILL.md`.
- Check Node: `node --version` must print v22 or later.
- Work from the user's current directory. Never `cd` into the audited repository to run project
  commands; the scripts take paths.
- The only place the workflow writes is `OUT`. Nothing else in the audited repository is created,
  edited or deleted.

## 1. Confirm ROOT, frameworks and OUT

Note what the user said; the questions themselves are asked together at the STOP in step 3.
If the user named no framework ("Is this app compliant?", "audit this repo"), you must ask, even
though only GDPR ships today. Never pick a framework yourself and never assume GDPR.

If the user asks for SOC 2, DPDP or CCPA/CPRA, tell them those catalogs are not released yet
(see [frameworks.md](frameworks.md)) and run the frameworks that are available.

`OUT` defaults to `./compliance-reports`. When the user audits the project they are in, `OUT` sits
inside `ROOT`; that is allowed and the scripts print a warning. Tell the user once and suggest
adding `compliance-reports/` to `.gitignore`; do not edit it yourself or write anywhere else in the
repository.

Remote repository: there is no `ROOT` until the clone exists, so the order changes (see
[Remote repository order](#remote-repository-order) in step 3).

## 2. List scanners

```bash
node <skill-dir>/scripts/scan.mjs --list
```

```
Scanners (state, install hint):
  ast-grep   available      needs Node >= 22 with npx; the first run downloads @ast-grep/cli (network), later runs use the npx cache
  semgrep    available      optional: install semgrep (pipx install semgrep), or have uvx or docker on PATH
  gitleaks   missing        optional: install gitleaks 8.x (https://github.com/gitleaks/gitleaks#installing)
  npm-audit  available      needs npm on PATH; audits package-lock.json only (pnpm/yarn lockfiles in M2)
  eslint     needs-consent  runs the project's own node_modules/.bin/eslint; needs --allow-build
  clippy     needs-consent  needs cargo with clippy (rustup component add clippy); compiles the crate; needs --allow-build
needs-consent tools run the project's own code; pass --allow-build only after the user agrees.
```

Tell the user, for example: "gitleaks is not installed, so hard-coded secrets are only checked by
a built-in pattern scrub. Install it with the link above if you want that check; I will continue
without it." Do not install anything yourself unless asked.

## 3. Detect the project

```bash
node <skill-dir>/scripts/detect.mjs ROOT
```

```json
{
  "root": "/home/me/projects/py_fastapi_app",
  "languages": { "python": 55 },
  "frameworks": ["fastapi"],
  "packageManagers": ["pip"],
  "datastores": ["postgresql"],
  "gitSha": "4900273184691cf47c79530a8d83d6482ebf1bc3",
  "gitDirty": false
}
```

`languages` counts lines of code per language, excluding vendored and generated directories
(`node_modules/`, `vendor/`, `target/`, `.venv/`, `dist/`, minified files, files over 1 MB).

Build-tool question. `scan.mjs --list` always shows eslint and clippy as `needs-consent`, so it
does not tell you whether they can run. Check:

- clippy: `languages.rust` exists or `ROOT/Cargo.toml` exists, and `(cd / && cargo clippy --version)`
  exits 0. Run that check from `/`, never inside `ROOT`: rustup would read the repo's
  `rust-toolchain.toml` and might download a toolchain.
- ESLint: `ROOT/node_modules/.bin/eslint` exists.

### STOP: ask and wait

Skip the framework question if the request already names one: any framework name or alias counts as named ("for GDPR", "GDPR audit", "check SOC 2", "DPDP", "CCPA", "CPRA").

Send one message with every question that applies, end your turn, and run nothing further
(no `scan.mjs`) until the user replies:

| Framework named? (yes if the request mentions any framework name or alias) | Build tool can run? | What to do |
|---|---|---|
| no | no | Ask the framework question only, wait |
| no | yes | Ask both questions in one message, wait |
| yes | yes | Ask the build-tool question only, wait |
| yes | no | No stop; go to step 4 |

Example message when both apply:

> Before I scan:
> 1. Which frameworks should I audit against: GDPR, SOC 2, India DPDP or CCPA/CPRA? Only GDPR is
>    available in this version; the others are coming.
> 2. ESLint / cargo clippy run your project's own build code and config (`build.rs`, proc macros,
>    `.cargo/config.toml`, `rust-toolchain.toml`, ESLint config and plugins), with a reduced
>    environment. Run them? (yes/no)

Not asking a question that applies is a violation; silence or a skipped question is never an
answer ("I did not ask, so it counts as declined" is wrong). Ask the build-tool question once and
never again in the same audit. In the reply, only an explicit yes to the build tools allows
`--allow-build`; a reply that is unclear about them, or does not mention them, means no.

### Remote repository order

If the user named no framework, ask the framework question before the `--repo` scan and wait. The
build-tool question then comes after `detect.mjs` on the clone, as its own stop (the only case
with two stops).

```bash
node <skill-dir>/scripts/scan.mjs --repo https://github.com/org/repo --out OUT   # clone + scan, no build tools
node <skill-dir>/scripts/detect.mjs OUT/.work/repo
# only if build tools can run and the user said yes:
node <skill-dir>/scripts/scan.mjs OUT/.work/repo --out OUT --allow-build          # local rescan of the clone
```

The rescan reads the existing clone as a local path (no second clone) and overwrites
`profile.json`, `evidence.json` and `runs.json` in `OUT/.work`. Tested on a Rust project copied to
`OUT/.work/repo`: exit 0, `profile.json` root is `OUT/.work/repo`, the clone is left as it was (no
`target/`), and clippy shows as `missing` where the clippy component is not installed.

## 4. Scan

```bash
node <skill-dir>/scripts/scan.mjs ROOT --out OUT
```

```
Scanned /home/me/projects/py_fastapi_app
Languages: python (55)
Frameworks: fastapi

Scanner     Status    Evidence  Detail
ast-grep    ok              12  12 matches from @ast-grep/cli@0.51.3
semgrep     failed           0  semgrep (local) exited with 2: Error while running rules:
gitleaks    missing          0  gitleaks not found on PATH; optional: install gitleaks 8.x (https://g…
npm-audit   skipped          0  not applicable to this project
eslint      skipped          0  not applicable to this project
clippy      skipped          0  not applicable to this project

Evidence: 12 items (weak-hash 1, pii-field 6, route-inventory 3, pii-log 1, no-erasure-endpoint 1)
Limitations: semgrep failed, gitleaks missing
Wrote OUT/.work/profile.json, evidence.json, runs.json
```

Variants:

| Situation | Command |
|---|---|
| User said yes to build tools | `node <skill-dir>/scripts/scan.mjs ROOT --out OUT --allow-build` |
| No network wanted | `node <skill-dir>/scripts/scan.mjs ROOT --out OUT --offline` |
| Remote repository | `node <skill-dir>/scripts/scan.mjs --repo https://github.com/org/repo --out OUT` (step 3 order) |

With `--repo` the clone is at `OUT/.work/repo`; judgment paths are relative to it (`assess.mjs`
reads the root from `profile.json`). `--repo` and
`--offline` cannot be combined. A scanner that is missing, fails or times out does not stop the
scan; it is listed under `Limitations` and controls that relied on it become `unknown` unless you
cite code for them.

One evidence item (from `OUT/.work/evidence.json`):

```json
{"id":"EV-9f181a3129","tool":"ast-grep","ruleId":"weak-hash","category":"crypto",
 "location":{"path":"app/security.py","startLine":5,"endLine":5},
 "message":"MD5/SHA1 used (check whether it hashes passwords or other secrets)",
 "snippet":"    return hashlib.md5(password.encode()).hexdigest()",
 "severity":"medium","confidence":"high","provenance":"scanner"}
```

Some items have `"location": null`; they are inferences about the whole repository, such as
`no-erasure-endpoint` ("no DELETE route for a user/account resource among 3 HTTP routes ...").

## 5. Judge the controls

```bash
node <skill-dir>/scripts/controls.mjs --framework gdpr
```

```json
{
  "framework": "gdpr",
  "version": "gdpr-2026.12",
  "controls": [
    {
      "id": "GDPR-17",
      "title": "Right to erasure",
      "reference": "Art. 17",
      "summary": "...",
      "remediation": "...",
      "scannerCovers": [
        { "when": { "check": "no-erasure-endpoint" }, "status": "fail", "severity": "high", "overridable": true }
      ],
      "evidenceCategories": ["data_subject_rights", "personal_data_inventory", "database_access"],
      "agentQuestions": [
        "Is there a delete or anonymize path for a user account (DELETE route, admin command, background job)?",
        "Does deletion reach related records, uploaded files, caches, search indexes and third-party processors, or only the main user row?",
        "Are deletes hard deletes or anonymization, and do soft-deleted rows still hold identifiable data?",
        "Is the delete action protected so only the data subject or an authorized admin can trigger it?"
      ]
    }
  ]
}
```

GDPR v0 has six agent controls (GDPR-5.1e, 7, 15, 17, 25, 32) and two organizational ones
(GDPR-6, 30), which `--all` adds. A worked pass through GDPR-17:

1. Evidence in `data_subject_rights`: three `route-inventory` items (`app/main.py:19`, `:25`,
   `:30`) and the `no-erasure-endpoint` inference.
2. Read `app/main.py` lines 1-32: POST, GET and PATCH on `/users`, no DELETE. Search the repo for
   other delete paths (`delete`, `anonymi`, `purge`, `erase`, management commands, background
   jobs, other routers mounted with a prefix). None found.
3. Status `fail`, citing `app/main.py:19-32` (the full route list proves the absence), confidence
   `high`.
4. Had you found a real erasure path, for example `app/admin.py:40-58` deleting the user and their
   uploads, you would write `pass` or `partial` citing that range; the citation replaces the
   `no-erasure-endpoint` inference because that rule is `overridable`. Only a `pass`, `partial` or
   `fail` judgment with at least one location replaces it; `unknown` does not.

Search tips: list routes, models and migrations first; follow each personal-data field from the
model to where it is written, logged, returned and deleted. Read the whole function you cite, not
only the matched line.

## 6. Write judgments and assess

Write `OUT/.work/judgments.gdpr.json` (full example in
[judgments-format.md](judgments-format.md)), then:

```bash
node <skill-dir>/scripts/assess.mjs --framework gdpr --out OUT --judgments OUT/.work/judgments.gdpr.json
```

Success (exit 0):

```
10 findings for 8 gdpr controls (unknown 6, fail 3, partial 1)
Wrote OUT/.work/findings.gdpr.json
```

Validation failure (exit 2): every problem is listed, then the usage line.

```
2 problem(s) in OUT/.work/judgments.gdpr.json:
$.judgments[0].locations[1] app/main.py:30-999 is past the end of the file (32 lines)
$.judgments[1].missingOrgEvidence is required
Fix the judgments file and rerun assess.mjs.
```

`--root` is optional: it defaults to the scanned root in `OUT/.work/profile.json`, and if you pass
a different directory `assess.mjs` exits 2. Fix each entry, rerun, repeat until exit 0. Error meanings are in
[judgments-format.md](judgments-format.md#validation-errors-and-fixes). Running `assess.mjs`
without `--judgments` is allowed; every agent control then becomes `unknown` ("needs review").

## 7. Build the report and summarize

```bash
node <skill-dir>/scripts/report.mjs --framework gdpr --out OUT
```

```
OUT/gdpr-report.html
```

Then run the summary one-liner from SKILL.md step 7 on `OUT/.work/findings.gdpr.json`:

```
{ unknown: 6, fail: 3, partial: 1 }
high GDPR-17 No way to delete a user account app/main.py:19-32
high GDPR-32 Weak hash algorithm (MD5 or SHA-1) in use app/security.py:5-5
medium GDPR-32 Personal data written to logs app/main.py:21-21
```

Example final message. It gives no verdict: even after "Is this app compliant?" it never opens with
"Yes." or "No." and never says "compliant" or "not compliant" (SKILL.md hard rule 5).

> Report: `compliance-reports/gdpr-report.html`
>
> Findings: 3 fail, 1 partial, 6 unknown (findings, not controls; a control can have several).
>
> Top fails:
> 1. GDPR-17 (high) No way to delete a user account, `app/main.py:19-32`
> 2. GDPR-32 (high) Weak hash algorithm (MD5 or SHA-1) in use, `app/security.py:5`
> 3. GDPR-32 (medium) Personal data written to logs, `app/main.py:21`
>
> Limitations: gitleaks is not installed and semgrep failed, so secret and data-flow checks are
> incomplete. GDPR-6 (lawful basis) and GDPR-30 (records of processing) need organizational
> records: the register of processing activities and the documented lawful basis per purpose.
>
> Automated technical assessment. Not a legal opinion or certification.

## Files in OUT

| File | Written by | Content |
|---|---|---|
| `.work/profile.json` | scan.mjs | Project profile (same shape as detect.mjs output) |
| `.work/evidence.json` | scan.mjs | Evidence items from all scanners, secrets redacted |
| `.work/runs.json` | scan.mjs | One record per scanner: status, version, consent, detail |
| `.work/scan/` | scan.mjs | Raw scanner working files |
| `.work/repo/` | scan.mjs `--repo` | Shallow clone of the remote repository |
| `.work/judgments.F.json` | you | Your judgments for framework F |
| `.work/findings.F.json` | assess.mjs | Findings for framework F |
| `gdpr-report.html` | report.mjs | Standalone report (also `soc2-`, `dpdp-`, `ccpa-cpra-report.html` later) |
