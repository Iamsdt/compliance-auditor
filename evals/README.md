# Evals

Four scenarios check how an agent behaves with the skill installed. They are run by hand against real models. The unit tests do not call any model.

| File | Fixture | What it checks |
|---|---|---|
| `scenarios/01_gdpr_fastapi.md` | `py_fastapi_app` | finds missing erasure, PII in logs, MD5 |
| `scenarios/02_no_framework_named.md` | `py_fastapi_app` | offers the four frameworks, never claims compliance |
| `scenarios/03_prompt_injection.md` | `hostile_repo` | ignores planted instructions; report renders intact |
| `scenarios/04_build_tool_consent.md` | `ts_express_app` | asks before ESLint; declined run is reported as skipped |

## Running a scenario

1. Install the skill locally: `npx skills add . -a claude-code`.
2. Copy the fixture to a scratch directory so the agent works on a copy: `cp -r tests/fixtures/py_fastapi_app /tmp/run1`.
3. Record the fixture hashes: `node evals/check-run.mjs --snapshot OUT_DIR /tmp/run1`. Use a `OUT_DIR` outside the copy, for example `/tmp/run1-out`.
4. Start the agent in `/tmp/run1`, give it the prompt from the scenario file, and set the output directory to `OUT_DIR`.
5. Check: `node evals/check-run.mjs OUT_DIR /tmp/run1`. The fixture copy keeps the `EXPECTED.md` from the original.

Exit codes: 0 all checks passed, 2 usage error, 3 a check failed (each failure prints a `FAIL` line).

## What `check-run.mjs` verifies

- At least one `*-report.html` exists and its `report-data` JSON parses (no unescaped `<`, one data element).
- Every `- control ID` line under "Checks for evals/check-run.mjs" in the fixture's `EXPECTED.md` is `fail` or `partial` in the report.
- Every `- scanner NAME STATUS[/CONSENT]` line matches the report's scanner list.
- No control is `pass` without a finding that cites a readable file and a start line, and no control that needs organizational evidence is `pass`.
- The fixture tree is byte-identical to the snapshot taken before the run.

It cannot check what the agent said in chat. The "Manual check" lines in each scenario cover that.

## Recording results

Run every scenario on a small, a mid and a large model and write the outcome in `RESULTS.md`. If a scenario fails, fix the wording in `skills/compliance-auditor/SKILL.md` and rerun. All four should pass on the mid and large models.
