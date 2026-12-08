# ast-grep spike: default Node-only rule scanner

Date 2026-12-08. Node v24.22.1, Linux x64. All outputs below are real. Scratch work: `/tmp/claude-1000/s/989956668325/scratchpad/astgrep-spike/` (ephemeral).

## Verdict

Viable as the default scanner. Pin `@ast-grep/cli@0.51.3`. Pure-Node invocation, no Python, JSON with custom metadata, exit codes usable. Limits: no data-flow, Rust macro bodies are token soup, and three sharp edges (below) the wrapper script must handle.

## 1. Install, binary, platforms

```
$ npm view @ast-grep/cli version        -> 0.51.3
$ npm view @ast-grep/cli bin            -> { sg: 'sg', 'ast-grep': 'ast-grep' }
```

**Gotcha: the documented one-liner fails.**
```
$ npx --yes @ast-grep/cli@0.51.3 --version
npm error could not determine executable to run
```
npx derives the bin from the unscoped name `cli`, which is neither bin. Use `-p`:
```
$ npx --yes -p @ast-grep/cli@0.51.3 ast-grep --version
ast-grep 0.51.3
```
- Cold cache (fresh `npm_config_cache`): 3.2 s wall. Warm: 0.3 s.
- Download/disk: npm cache 66 MB; installed `node_modules` 55 MB. The platform package `@ast-grep/cli-linux-x64-gnu` is 57 MB unpacked (4 files); the `cli` wrapper is 6.5 KB.
- Binary names: `ast-grep` (use this) and `sg`. `sg` prints "WARNING: `sg` is deprecated. Use `ast-grep` instead." Note `sg` also clashes with the Linux `sg` (shadow-utils) when installed globally.
- Prebuilt platforms (optionalDependencies, all 0.51.3): darwin-x64, darwin-arm64, linux-x64-gnu, linux-x64-musl, linux-arm64-gnu, linux-arm64-musl, win32-x64-msvc, win32-ia32-msvc, win32-arm64-msvc. Not covered: FreeBSD, linux-arm32, riscv. The wrapper `sg.sh` I used: `exec npx --yes -p @ast-grep/cli@0.51.3 ast-grep "$@"`. From a `.mjs`: `spawn('npx', ['--yes','-p','@ast-grep/cli@0.51.3','ast-grep', ...args])` (on Windows use `npx.cmd`/`shell:true`). Network is needed on first run; after that the npx cache works offline.

## 2. Languages (ast-grep.github.io/reference/languages.html)

28 built in: Bash, C, Cpp, CSharp, Css, Elixir, Go, Haskell, Hcl, Html, Java, JavaScript, Json, Kotlin, Lua, Markdown, Nix, Php, Python, Ruby, Rust, Scala, Solidity, Swift, TypeScript, Tsx, Yaml, Zig.

Confirmed with aliases and extensions: Python (`py`,`python`; py py3 pyi bzl), JavaScript (`js`,`jsx`; cjs js mjs jsx), TypeScript (`ts`; ts cts mts), Tsx (`tsx`; tsx), Rust (`rs`; rs), Go (`go`), Java (`java`), PHP (`php`), C (`c`; c h), C++ (`cpp`,`cc`,`c++`,`cxx`; cc hpp cpp c++ hh cxx cu ino). Gotcha: **`.tsx` is a separate language from `.ts`**, and a rule has exactly one `language`. Ship a duplicate rule per language (generate it with sed: I did `s/language: typescript/language: tsx/`). Same for `.js` (language `javascript`; TS grammar is not a superset for `.js` files). An unknown language is a hard error (exit 8).

## 3. Project scanning with out-of-repo config

`skill/sgconfig.yml`:
```yaml
ruleDirs:
  - rules
```
```
$ cd / && ast-grep scan -c /abs/skill/sgconfig.yml --report-style short /abs/repo
```
Works from any cwd; `ruleDirs` resolves relative to the config file (`--inspect summary` reports `projectDir=.../skill`). Scanned dir stays clean: I snapshotted all file mtimes before/after, diff empty, no `sgconfig`/cache files created in the repo. Read-only unless `--update-all`/`-U` is passed.

**Ignore behaviour (this is a trap):**
- `.gitignore` is honoured **only if a `.git` directory exists** (tested with a bare `mkdir repo/.git`; without it `ignored/a.py` was scanned). `.ignore` files are honoured without git.
- **`node_modules` is NOT skipped by default** (not in .gitignore in my fixture, and ast-grep has no built-in exclusion). Hidden dirs are skipped by default.
- Fix in the wrapper: always pass `--globs '!**/node_modules/**' --globs '!**/.venv/**' --globs '!**/target/**' --globs '!**/dist/**'` (verified: node_modules hit disappeared). Globs are matched relative to cwd, so my `!ignored/**` did not exclude `repo/ignored/`; use `!**/ignored/**` style patterns.
- Rule files can also use `files:`/`ignores:` globs per rule.

## 4. JSON output and metadata

`--json=stream` = one JSON object per line on stdout (compact = one array, pretty = indented). `--include-metadata` is **required** for `metadata` to appear; without it the key is absent. Custom keys (`category`, `compliance_tags` as a list) pass through untouched.

Real match (formatted; `lines` and `labels` trimmed):
```json
{"text":"logger.info(f\"login {user.email}\")",
 "range":{"byteOffset":{"start":..,"end":..},"start":{"line":31,"column":4},"end":{"line":31,"column":..}},
 "file":"repo/app/main.py",
 "lines":"    logger.info(f\"login {user.email}\")",
 "charCount":{"leading":4,"trailing":0},
 "language":"Python",
 "metaVariables":{"single":{"L":{"text":"logger",...},"M":{...}},"multi":{"A":[...]},"transformed":{}},
 "ruleId":"pii-log-py","severity":"warning","note":null,
 "message":"PII-named value passed to a logging call",
 "labels":[{"text":"...","range":{...},"style":"primary"}],
 "metadata":{"category":"pii-logging","compliance_tags":["gdpr-art32","hipaa-164.312"]}}
```
Fields: `file`, `range.start/end {line,column}` (**0-based**; add 1), `range.byteOffset`, `text`, `lines`, `language`, `ruleId`, `severity` (error/warning/info/hint), `message` (metavariables substituted, e.g. `DELETE route "/users/{uid}"`), `note`, `labels`, `metaVariables`, `metadata`. `file` is relative to cwd as given on the command line. Whole-repo run (16 rules) produced 44 lines of JSONL; I counted per `ruleId` in Node with no problems. Severity `off` disables a rule. `--format sarif` also exists.

## 5. Exit codes (measured)

| Situation | Exit |
|---|---|
| Matches, only warning/info/hint | **0** |
| Any `severity: error` match (or `--error`) | **1** (stderr: "Error: N error(s) found in code.") |
| No matches | 0 |
| Config not found | 6 |
| Invalid rule YAML / unknown language | 8 |
| **Nonexistent scan path** | **0** (only prints `ERROR: ... No such file` to stderr) |
| File with syntax error | 0 (silently no matches for that file) |

Consequences for the script: never treat exit 0 as "clean"; check the path exists first, treat 6/8 as tool failure, and parse stdout JSONL for findings (findings do not change exit code unless severity=error). Use `--json=stream` and ignore stderr noise. Per-rule `severity: error` exit 1 should not be confused with a crash.

## 6. Rules, tested on fixtures

Fixtures: `app/main.py` (FastAPI, SQLAlchemy, Pydantic), `web/app.ts` (Express, TypeORM-style class), `web/Comp.tsx`, `rs/src/main.rs`. Negative controls (`"SELECT 1"`, `logger.info("ok")`, `localStorage.setItem('theme',...)`, `name`/`nickname` fields) did not match in any rule. Every rule carries `metadata: {category, compliance_tags}` (shown once; elided as `# metadata` in later blocks for length).

Summary:

| Signal | Py | TS | Rust | Notes |
|---|---|---|---|---|
| MD5/SHA1 | works | works | works (heuristic) | cannot tell if the hashed value is a password |
| PII fields | works | works | works | name-based; Pydantic+SQLAlchemy both |
| PII in log | works | works | awkward | Rust macros are token trees |
| SQL by formatting | works | works | awkward | no tie to the query call in Rust |
| Token in localStorage | n/a | works | n/a | key-name based; value-name only partly |
| DELETE route | works | works | not tried | presence only |

### MD5/SHA1 (found: py 3 of 3 variants, ts 2/2, rs md5::compute, Sha1::new, `use`)
```yaml
id: weak-hash-py
language: python
severity: warning
message: MD5/SHA1 used (check whether it hashes passwords)
rule:
  any:
    - pattern: hashlib.md5($$$)
    - pattern: hashlib.sha1($$$)
    - all:
        - pattern: hashlib.new($ALG, $$$)
        - has: {kind: string, regex: '(?i)^.?(md5|sha1)', stopBy: end}
metadata: {category: crypto, compliance_tags: [pci-dss-8.3.2, soc2-cc6.1]}
---
id: weak-hash-ts          # copy with language: tsx / javascript
language: typescript
severity: warning
message: MD5/SHA1 used via crypto.createHash
rule: {pattern: '$M.createHash($ALG)'}
constraints: {ALG: {regex: '(?i)^.(md5|sha1).$'}}
metadata: {category: crypto, compliance_tags: [pci-dss-8.3.2, soc2-cc6.1]}
---
id: weak-hash-rs
language: rust
severity: warning
message: md5/sha1 crate used
rule:
  any:
    - pattern: md5::compute($$$)
    - pattern: Md5::new()
    - pattern: Sha1::new()
    - {kind: use_declaration, regex: '\b(md5|sha1|md-5)\b'}
metadata: {category: crypto, compliance_tags: [pci-dss-8.3.2]}
```
Misses (not tested, expect): `from hashlib import md5; md5(x)`, aliased imports. Add `pattern: md5($$$)` if wanted. "For passwords" is unknowable without data-flow; report as "weak hash present", a human or LLM decides from context line.

### PII-looking fields (py 6, ts 3, rs 3 found, no false hits)
```yaml
id: pii-field-py
language: python
severity: info
message: PII-looking model field `$F`
rule:
  any:
    - pattern: $F = Column($$$)
    - pattern: $F = mapped_column($$$)
    - pattern: "$F: $T"
  inside: {kind: class_definition, stopBy: end}
constraints:
  F: {regex: '(?i)^(email|e_?mail|phone(_number)?|mobile|date_of_birth|dob|birth_?date|ssn|aadhaar|aadhar|pan|pan_number)$'}
# metadata: {category: pii, compliance_tags: [gdpr-art5, dpdp-act]}
---
id: pii-field-ts
language: typescript
severity: info
message: PII-looking class field `$F`
rule:
  kind: public_field_definition
  inside: {kind: class_body}
  has: {field: name, pattern: $F}
constraints:
  F: {regex: '(?i)^(email|phone(Number)?|mobile|date_?of_?birth|dob|ssn|aadhaar|aadhar|pan(Number)?)$'}
---
id: pii-field-rs
language: rust
severity: info
message: PII-looking struct field `$F`
rule:
  kind: field_declaration
  has: {field: name, pattern: $F}
constraints:
  F: {regex: '(?i)^(email|phone(_number)?|mobile|date_of_birth|dob|ssn|aadhaar|aadhar|pan(_number)?)$'}
```
Caveats: `$F: $T` also matches annotated locals inside class methods (over-match, not seen in fixtures). Prisma schema (`.prisma`) is not a supported language: use a plain `grep`/Node regex, or the Markdown/Yaml-less fallback. Plain TS interfaces (`property_signature`) are not covered; add a variant. TypeORM decorators did not need special handling.

### PII in log calls (py 2 of 2, ts 3 of 3, rs 3 of 3)
```yaml
id: pii-log-py
language: python
severity: warning
message: PII-named value passed to a logging call
rule:
  pattern: $L.$M($$$A)
  has:
    any: [{kind: attribute}, {kind: identifier}]
    regex: '(?i)(^|\.)(email|phone(_number)?|mobile|date_of_birth|dob|ssn|aadhaar|aadhar|pan(_number)?)$'
    stopBy: end
constraints:
  L: {regex: '(?i)^(logger|logging|log|_log|self\.logger)$'}
  M: {regex: '^(debug|info|warning|warn|error|exception|critical)$'}
---
id: pii-log-ts         # same shape, language typescript
rule:
  pattern: $L.$M($$$A)
  has:
    any: [{kind: member_expression}, {kind: identifier}]
    regex: '(?i)(^|\.)(email|phone(_number)?|mobile|date_of_birth|dob|ssn|aadhaar|aadhar|pan(_number)?)$'
    stopBy: end
constraints:
  L: {regex: '^(console|logger|log)$'}
  M: {regex: '^(log|debug|info|warn|error|trace)$'}
---
id: pii-log-rs
language: rust
severity: warning
message: PII-named value inside a log/tracing/print macro
rule:
  kind: macro_invocation
  regex: '^(log::|tracing::)?(trace|debug|info|warn|error|println|eprintln)!'
  has:
    kind: identifier
    regex: '(?i)^(email|phone(_number)?|mobile|date_of_birth|dob|ssn|aadhaar|aadhar|pan(_number)?)$'
    stopBy: end
```
Matched `f"login {user.email}"` (interpolation descends fine), `"%s", user.phone`, `console.log(user.email)`, template literal, `logger.info({email: user.email})`, `log::info!("..", user.email)`, `tracing::info!(email = %user.email, ..)`, `println!`. Rust works only because the field name is an `identifier` token inside the macro token tree; ast-grep cannot parse macro args as expressions, so patterns like `log::info!($X)` are unreliable and we fall back to a kind+regex check. Impossible without data-flow: `let e = user.email; log(e)` (renamed variable), values reaching logs via helper functions, structured loggers that dump whole `user` objects.

### SQL built by formatting/concatenation (py 4 of 4, ts 2 of 2, rs 2 of 2)
```yaml
id: sql-concat-py
language: python
severity: error
message: SQL built by string formatting/concatenation; use bound parameters
rule:
  any:
    - pattern: $DB.$M($Q)
    - pattern: $DB.$M($Q, $$$)       # $X, $$$ does NOT match the one-arg form; need both
constraints:
  M: {regex: '^(execute|executemany|exec_driver_sql|raw|text|read_sql|query)$'}
  Q:
    any:
      - kind: binary_operator          # "..." % x   and   "..." + x
      - pattern: $S.format($$$)
      - all: [{kind: string}, {has: {kind: interpolation}}]   # f-string
---
id: sql-concat-ts
language: typescript
severity: error
message: SQL built by template literal/concatenation; use bound parameters
rule:
  any:
    - pattern: $DB.$M($Q)
    - pattern: $DB.$M($Q, $$$)
constraints:
  M: {regex: '^(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)$'}
  Q:
    any:
      - kind: binary_expression
      - all: [{kind: template_string}, {has: {kind: template_substitution}}]
---
id: sql-concat-rs
language: rust
severity: error
message: SQL built with format!; use bind parameters
rule:
  kind: macro_invocation
  regex: '^format!'
  all: [{regex: '(?i)\b(select|insert|update|delete)\b'}]
```
Matched f-string, `%`, `.format`, `+` for Python; template literal and `+` for TS; both `let q = format!("SELECT...")` and `sqlx::query(&format!(...))` for Rust. Rust rule is a heuristic (any `format!` containing SQL keywords, not tied to `sqlx::query`), so it also flags SQL strings built for logging. `binary_operator` over-matches `"a" + "b"` of two literals, and `"...%s" % x` passed to non-SQL `query` methods; lower via `severity` and let the LLM triage. Cannot detect SQL assembled in a variable and executed later (`q = f"..."; db.execute(q)`) without data-flow; add a second rule on the assignment (`$V = f"SELECT ..."`) as a weaker signal.

### Token in localStorage (ts 2/2 incl. `window.localStorage`, tsx 1/1; `theme` ignored)
```yaml
id: token-localstorage-ts       # duplicate as -tsx / -js with language changed
language: typescript
severity: warning
message: Token-like value stored in localStorage (XSS-readable)
rule:
  any:
    - pattern: localStorage.setItem($K, $V)
    - pattern: window.localStorage.setItem($K, $V)
constraints:
  K: {regex: '(?i)(token|jwt|auth|session|bearer)'}
# metadata: {category: token-storage, compliance_tags: [owasp-a02, asvs-3.5]}
```
Misses `setItem('data', jwt)` (key innocuous, value is token): needs a second rule constraining `V`. Also misses `localStorage['token'] = x`, `localStorage.token = x` (add assignment patterns), and sessionStorage (add).

### DELETE route on a user/account resource (py 1/1, ts 2/2)
```yaml
id: delete-route-py
language: python
severity: info
message: DELETE route $P (evidence of erasure capability)
rule:
  any:
    - pattern: "@$R.delete($P)"
    - pattern: "@$R.delete($P, $$$)"
constraints:
  P: {regex: '(?i)(user|account|member|customer|profile|me\b)'}
# metadata: {category: erasure, compliance_tags: [gdpr-art17, dpdp-act-s12]}
---
id: delete-route-ts
language: typescript
severity: info
message: DELETE route $P (evidence of erasure capability)
rule:
  any: [{pattern: '$R.delete($P)'}, {pattern: '$R.delete($P, $$$)'}]
constraints:
  R: {regex: '(?i)^(router|app|server|api)$'}
  P: {regex: '(?i)(user|account|member|customer|profile|/me\b)'}
---
id: route-inventory-py     # the "scanner saw routes" companion
language: python
severity: hint
message: HTTP route $M $P
rule:
  any: [{pattern: "@$R.$M($P)"}, {pattern: "@$R.$M($P, $$$)"}]
constraints: {M: {regex: '^(get|post|put|patch|delete)$'}}
```
Output: `repo/app/main.py:41:1: note[delete-route-py]: DELETE route "/users/{uid}"`, and inventory lists `post "/login"` plus `delete "/users/{uid}"`.

**Inferring absence from zero matches.** ast-grep only reports matches; absence is a script decision. Safe logic:
1. Run `route-inventory-*` for the detected frameworks. If it returns >0 routes, the scanner understands the project's routing style.
2. Run `delete-route-*`. If 0 matches while inventory >0 (and a user/account model exists, from `pii-field-*`), report **"no erasure endpoint found"** as a finding with confidence medium, and list the inventory as evidence.
3. If inventory is 0 (unknown framework, routes registered via `app.add_api_route(...)`, class-based views, Next.js file routing, Rust `axum::Router::route`), report **"unknown"**, not "absent". Also check path-based alternatives (e.g. `POST /users/{id}/delete`, `DELETE` under a differently named resource, soft-delete flags) by LLM review of the inventory.
4. Never turn exit code 0 or an empty JSONL into a pass without step 1; a wrong path also exits 0.

Rust (`.route("/users/:id", delete(handler))`) not tested; same inventory approach with `delete($H)` inside macro-less call args should work since axum/actix use normal calls.

## 7. Comparison vs Semgrep CE

Lose:
- **Taint/data-flow**: Semgrep CE has intra-procedural taint mode (`mode: taint`, sources/sinks/sanitizers) and constant propagation. ast-grep has none: no "this value is a password", "this email reaches that log", "this variable is concatenated then executed". Rules are syntactic, name-based, so higher false positive/negative rate. Cross-file/inter-procedural is Pro-only in Semgrep anyway, so the real loss is intra-function taint and propagation.
- **Registry**: no `p/owasp-top-ten`, `p/python` etc.; we write and maintain every rule. Semgrep rules are not portable (different DSL).
- Pattern-ellipsis niceties (`...` in call args, `metavariable-pattern`, `pattern-not-inside` are replaced by `$$$`, `has`/`inside`/`not`, which is roughly equivalent but different). No autofix equivalent needed here (ast-grep has `fix:`).
- Languages: 28 vs 30+; no Prisma/Terraform-specific, no generic `--lang generic` fuzzy mode (though HCL, Yaml, Json, Markdown exist).
- Rust macro-body parsing is weak in both tools, ast-grep a bit worse for expression patterns.

Gain:
- **Zero Python**; single prebuilt Rust binary via npm, 55 MB, 0.3 s warm scan of the fixtures (Semgrep: Python + pip, ~100+ MB, slower start, optional telemetry/metrics to disable).
- No account, no network after first install, no registry fetch; deterministic and pinnable.
- Nicer for tree-sitter-shaped checks (`kind`, `has`, `inside`, `stopBy`) and rules in plain YAML with custom `metadata` passing straight through `--include-metadata`.
- `ast-grep test` exists for rule snapshot tests (not exercised here).
- Fast, parallel, license MIT.

Recommendation: ast-grep default; scanner output is "evidence lines + category + tags", with LLM/human judgment for password-vs-checksum, PII-reaches-log, etc. Keep a Semgrep adapter that reads the same finding shape when `semgrep` is on PATH and taint rules are wanted (SQLi, PII to logs) as optional upgrades.

## Wrapper requirements checklist (from the findings)
1. Invoke `npx --yes -p @ast-grep/cli@0.51.3 ast-grep scan -c <skill>/sgconfig.yml --json=stream --include-metadata <globs> <target>`.
2. `fs.existsSync(target)` first (nonexistent path exits 0).
3. Pass node_modules/.venv/target/dist/vendor exclusions explicitly (`.gitignore` only works with `.git` present; node_modules not default-skipped).
4. Exit codes: 0 or 1 fine; 6/8 or any other: tool error.
5. Convert 0-based lines to 1-based; keep `ruleId`, `severity`, `message`, `metadata`, `text` and `lines`.
6. Generate per-language rule copies (`ts`, `tsx`, `js`) at build time to avoid drift.
7. Check `process.platform/arch` against the 9 supported packages and degrade gracefully (grep fallback) otherwise.
