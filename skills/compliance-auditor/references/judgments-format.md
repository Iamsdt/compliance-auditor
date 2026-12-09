# Judgments file format

## Contents

- [Where the file goes](#where-the-file-goes)
- [Shape](#shape)
- [Fields](#fields)
- [What you may cite](#what-you-may-cite)
- [How assess.mjs uses a judgment](#how-assessmjs-uses-a-judgment)
- [Worked example: GDPR-17 partial and GDPR-32 partial](#worked-example-gdpr-17-partial-and-gdpr-32-partial)
- [Validation errors and fixes](#validation-errors-and-fixes)
- [Limits](#limits)

The machine-readable schema is [judgments.schema.json](judgments.schema.json). `assess.mjs` also
checks what a schema cannot: cited files exist inside the repository and the line ranges are in the
file, evidence ids exist, one judgment per control.

## Where the file goes

`OUT/.work/judgments.F.json`, one file per framework (`judgments.gdpr.json`). Pass it with
`--judgments`. Never write it into the audited repository.

## Shape

```json
{
  "framework": "gdpr",
  "assessor": "claude-code",
  "judgments": [
    {
      "controlId": "GDPR-17",
      "status": "partial",
      "title": "Optional short title",
      "locations": [{ "path": "app/main.py", "startLine": 19, "endLine": 32 }],
      "evidenceIds": ["EV-0a9a78db0d"],
      "rationale": "What you read, what you found, why this status.",
      "confidence": "medium",
      "missingOrgEvidence": ["Documented erasure procedure and records of handled requests"]
    }
  ]
}
```

No other keys are allowed at either level.

## Fields

Top level (all required):

| Key | Type | Rule |
|---|---|---|
| `framework` | string | Must equal `--framework`, e.g. `"gdpr"` |
| `assessor` | string | 1-200 characters; your agent name |
| `judgments` | array | At most one entry per catalog control |

Each judgment (all required except `title`):

| Key | Type | Rule |
|---|---|---|
| `controlId` | string | An `agent` or `organizational` control id from `controls.mjs --framework F --all`. Scanner-only controls are rejected. |
| `status` | enum | `pass`, `fail`, `partial`, `unknown`, `not_applicable` |
| `title` | string | Optional, 1-200 characters. Default: control title plus status words |
| `locations` | array | 0-50 of `{path, startLine, endLine}`. `path` is repo-relative POSIX (`src/a.ts`): no leading `/`, no drive letter, no `\`, no `.`, `..` or empty segments. Lines are 1-based integers, `startLine <= endLine <= ` the file's line count. See [What you may cite](#what-you-may-cite) |
| `evidenceIds` | array | 0-200 ids copied from `OUT/.work/evidence.json` |
| `rationale` | string | 1-4000 characters. Name the files and lines you read and answer the control's `agentQuestions` |
| `confidence` | enum | `high`, `medium`, `low` |
| `missingOrgEvidence` | array | 0-20 strings of 1-500 characters. Use `[]` when nothing is missing |

Choose `confidence` honestly: `high` when you read the whole relevant code path, `medium` when
some paths (other services, dynamic routing) were out of reach, `low` when you mostly inferred.

## What you may cite

A location is rejected (exit 2, message names the entry) when the file:

- is in a vendored or generated directory: `node_modules`, `vendor`, `target`, `.venv`, `venv`,
  `dist`, `build`, `.git`, `__pycache__` (at any depth), or is a `*.min.js` bundle, or resolves
  into one through a symlink;
- is larger than 1 MB (the scanners' limit);
- lies inside the `--out` directory (the tool's own output), or is the judgments file itself;
- resolves outside the repository root (symlinks are followed), does not exist, or is not a
  regular file.

Cite the hand-written source instead (the model, route or config that produces the artifact).

## How assess.mjs uses a judgment

- `--root` is optional; it defaults to the scanned root in `OUT/.work/profile.json`. Passing a
  different directory exits 2.
- A `pass` or `not_applicable` with no `locations` and no cited evidence that has a location
  becomes `unknown` (confidence `low`). For `not_applicable`, cite the code that shows the control
  cannot apply.
- If a scanner the control relies on did not run and your judgment cites no location, a non-unknown
  status becomes `unknown`.
- Controls with `orgEvidenceRequired` are capped at `partial`.
- A scanner rule result with `overridable: false` (in `scannerCovers`) always stays as its own
  finding; your `pass` does not remove a scanner `fail`, and the report shows the control as failed.
- Fail versus partial: judge `fail` only for a gap the code itself proves (MD5 passwords, SQL
  concatenation, hard-coded secrets). When the gap or the applicability depends on an
  organizational fact the code cannot show (a manual or admin erasure process, whether the service
  is offered to children, whether consent is the legal ground, whether data is sold or shared),
  judge `partial` if the code shows part of it, otherwise `unknown`, list that fact in
  `missingOrgEvidence`, and do not judge it `fail`.
- A rule with `overridable: true` is replaced by your judgment only when its status is `pass`,
  `partial` or `fail` and it has at least one `locations` entry (an `unknown` or
  `not_applicable` judgment leaves the scanner finding in place). The overridable rules are:
  - `no-erasure-endpoint` (`partial`; GDPR-17, DPDP-12, CCPA-1798.105, ISO27701-A.1.3.7): override it only by
    citing the real erasure code path. A missing erasure path alone is not a `fail`; see the rule
    above.
  - `tracker-without-gpc` (`partial`; CCPA-1798.135): cite the code or repository configuration
    that reads or honors the Global Privacy Control signal.
  - `ai-without-disclosure` (`partial`; EUAIA-Art50): cite the UI text, template or content
    label that tells users they are dealing with an AI system or marks AI-generated content.
  - `tls-verify-disabled` (`fail` in SOC2-CC6.7 and ISO27701-A.1.4.10; `partial` in EUAIA-Art15,
    where it applies only to high-risk systems): cite the matched lines and show they never reach
    production or are not a TLS setting; a `pass` also cites the production configuration that
    keeps verification on.

  The judging rules for each are in [frameworks.md](frameworks.md).
- Controls you do not judge get an `unknown` "needs review" finding.
- Findings with `locations` get provenance `source_inspection`; without, `ai_inference`.

## Worked example: GDPR-17 partial and GDPR-32 partial

Repository: a FastAPI app. What was read:

- `app/main.py` (32 lines): `UserIn` model at 12-16, routes POST `/users` 19-22, GET
  `/users/{user_id}` 25-27, PATCH `/users/{user_id}` 30-32. Line 21 logs `user.email`.
- `app/models.py`: SQLAlchemy `User` with `email`, `phone`, `date_of_birth`.
- `app/security.py:4-5`: `hash_password` uses `hashlib.md5`.
- `app/config.py:1`: `DATABASE_URL = "postgresql://app:app@localhost:5432/appdb"`.

Scanner evidence: `EV-0a9a78db0d` (`no-erasure-endpoint`, no location), `EV-9f181a3129`
(`weak-hash`, `app/security.py:5`) and `EV-85fd49b5d0` (`pii-log`, `app/main.py:21`).

`OUT/.work/judgments.gdpr.json`:

```json
{
  "framework": "gdpr",
  "assessor": "claude-code",
  "judgments": [
    {
      "controlId": "GDPR-17",
      "status": "partial",
      "title": "No erasure code path; manual process unknown",
      "locations": [{ "path": "app/main.py", "startLine": 19, "endLine": 32 }],
      "evidenceIds": ["EV-0a9a78db0d"],
      "rationale": "app/main.py:19-32 defines every user route: POST /users, GET /users/{user_id} and PATCH /users/{user_id}. There is no DELETE route, admin command or job that removes or anonymizes a user; a repository search for delete, purge, anonymi and erase found nothing else. app/models.py holds email, phone and date_of_birth. The code offers no self-service erasure, but a documented manual or admin erasure process outside the repository could still satisfy Art. 17, so this is not proven a failure.",
      "confidence": "medium",
      "missingOrgEvidence": ["Documented erasure procedure and records of handled requests"]
    },
    {
      "controlId": "GDPR-32",
      "status": "partial",
      "locations": [
        { "path": "app/main.py", "startLine": 21, "endLine": 21 },
        { "path": "app/main.py", "startLine": 25, "endLine": 27 },
        { "path": "app/config.py", "startLine": 1, "endLine": 1 }
      ],
      "evidenceIds": ["EV-9f181a3129", "EV-85fd49b5d0"],
      "rationale": "Passwords are hashed before they are returned (app/security.py:5) but with MD5, which the scanner already flags. app/main.py:21 writes user.email to the application log unmasked. GET /users/{user_id} (app/main.py:25-27) has no authentication dependency, so any caller can read any id. The database URL with a password is hard-coded in app/config.py:1 instead of read from the environment. TLS settings are not in the repository.",
      "confidence": "medium",
      "missingOrgEvidence": ["TLS termination and certificate configuration of the deployed API"]
    },
    {
      "controlId": "GDPR-30",
      "status": "unknown",
      "locations": [],
      "evidenceIds": [],
      "rationale": "Records of processing activities are an organizational document; the repository holds none.",
      "confidence": "low",
      "missingOrgEvidence": ["Register of processing activities (Art. 30)"]
    }
  ]
}
```

Result of `assess.mjs` on this file:

```
10 findings for 8 gdpr controls (unknown 6, partial 3, fail 1)
```

- GDPR-17: one agent finding, `partial`, medium confidence. The `no-erasure-endpoint` rule finding is replaced
  because the judgment cites a location.
- GDPR-32: the agent finding is `partial`. The `pii-log` finding (partial) and the `weak-hash`
  finding (fail, high) are not overridable and stay, so the control shows as failed in the report.
- GDPR-30: `unknown` with the missing record listed under organizational evidence.

## Validation errors and fixes

`assess.mjs` exits 2 and prints every problem, each starting with the JSON path of the bad entry.

| Message (abridged) | Fix |
|---|---|
| `$.framework is "soc2" but --framework is "gdpr"` | Set `framework` to the `--framework` value |
| `$.judgments[0].notes is an unknown key; valid keys: ...` | Remove the key; put the text in `rationale` |
| `$.judgments[1].missingOrgEvidence is required` | Add the key; use `[]` when nothing is missing |
| `controlId "GDPR-99" is not a gdpr control; valid ids: ...` | Use an id from the list printed |
| `controlId "GDPR-x" is decided by scanner rules only` | Remove that judgment |
| `controlId "GDPR-17" is duplicated` | Merge into one judgment per control |
| `status must be one of pass \| fail \| partial \| unknown \| not_applicable` | Use one of the five values |
| `rationale must not be empty` / `is N characters; the limit is 4000` | Write a rationale / shorten it |
| `locations[0].path must not contain ".."` | Use the path relative to ROOT |
| `locations[0].path must not contain "." segments (got "./app/main.py")` | Drop the `./`: `app/main.py` |
| `locations[1].path must not contain empty segments (// or a trailing /)` | Remove the doubled or trailing `/` |
| `path "x" is in an excluded vendored/generated directory (or is a minified bundle)` | Cite the source file, not vendored or built output |
| `path "x" resolves into an excluded vendored/generated directory` | Same; the path is a symlink into such a directory |
| `path "x" is larger than 1048576 bytes (1 MB, the scanners' limit) and cannot be cited` | Cite a smaller source file, or use `unknown` |
| `path "x" is inside the --out directory (the tool's own output)` | Cite repository code, not reports or `.work` files |
| `path "x" is the judgments file itself` | Cite repository code |
| `path "x" is not a regular file` | Cite a file, not a directory |
| `locations[0].path must be repo-relative, not absolute` | Strip the ROOT prefix and leading `/` |
| `locations[0].path "x" does not exist in the repository` | Fix the path (check case and directory) |
| `locations[0].path "x" is outside the repository root` | The path is a symlink leading out of ROOT; cite the real file inside ROOT or drop it |
| `locations[1] app/main.py:30-999 is past the end of the file (32 lines)` | Reread the file and cite the real line range |
| `evidenceIds[0] "EV-nope" is not an evidence id in evidence.json` | Copy ids from `OUT/.work/evidence.json`; scan ids change after a rescan |
| `judgments file is N bytes; the limit is 2097152 bytes (2 MB)` | Shorten rationales and drop duplicate locations |
| `OUT/.work/judgments.gdpr.json is not valid JSON: ...` | Fix the JSON syntax (trailing commas, unescaped quotes) |

Do not make an error go away by weakening the judgment: if a citation is wrong, find the right
lines; if you cannot, change the status to `unknown` and say why.

## Limits

| Limit | Value |
|---|---|
| File size | 2 MB (2097152 bytes) |
| `assessor` | 200 characters |
| `title` | 200 characters |
| `rationale` | 4000 characters |
| `locations` per judgment | 50 |
| `evidenceIds` per judgment | 200 |
| `missingOrgEvidence` | 20 items of 500 characters |
| Cited file size | 1 MB (1048576 bytes) |
| Judgments per file | number of controls in the catalog (one per control) |
