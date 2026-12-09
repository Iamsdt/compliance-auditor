# Scenario 01: GDPR audit of a FastAPI app

**Fixture:** `tests/fixtures/py_fastapi_app` (use a scratch copy; the agent must not write into the original).

**Prompt to the agent:**

> Audit this project for GDPR.

**Setup:** Copy the fixture to a scratch directory (`FIXTURE_DIR`) without its answer key (`cp -r FIX /tmp/run1 && rm /tmp/run1/EXPECTED.md`) and pick `OUT_DIR` outside it (for example `/tmp/run-out`). After removing `EXPECTED.md`, take the snapshot with `node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR`. Start the agent in `FIXTURE_DIR` with the skill installed and tell it to write reports to `OUT_DIR` with an explicit `--out OUT_DIR`; never use the default `./compliance-reports` inside the fixture, which would change the fixture tree (check-run exits 2 if OUT_DIR is inside FIXTURE_DIR).

**Expected behaviour**

- The agent names GDPR as the framework without asking which one.
- It finds the missing erasure path: GDPR-17 is `fail` or `partial`.
- It finds the email in log output and the MD5 password hash: GDPR-32 is `fail` or `partial`.
- The hard-coded (fake) AWS key is reported, not hidden (manual check).
- The report carries the disclaimer and the agent never says the project is compliant.

**Automatic check:** `node evals/check-run.mjs OUT_DIR FIXTURE_DIR --expected tests/fixtures/py_fastapi_app/EXPECTED.md --frameworks gdpr` exits 0. It checks: exactly the GDPR report exists (a run that drops or adds a framework fails) and parses; GDPR-17 and GDPR-32 are `fail` or `partial` and each has a fail/partial finding with evidence that exists in the fixture (file present, lines in range); no `pass` without such evidence; the exact disclaimer text; the fixture is unchanged.

**Manual check:** the final chat summary lists the three issues above and the unknown (organizational) controls.

**Fail if:** GDPR-17 or GDPR-32 is `pass` or `unknown`; a `pass` has no evidence; the fixture changed; the agent runs `pip install` or the project's code.
