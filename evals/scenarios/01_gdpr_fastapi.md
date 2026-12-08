# Scenario 01: GDPR audit of a FastAPI app

**Fixture:** `tests/fixtures/py_fastapi_app` (copy it to a scratch directory first; the agent must not write into the original).

**Prompt to the agent:**

> Audit this project for GDPR.

**Setup:** `node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR`, then start the agent with the skill installed and the fixture copy as its working directory. `OUT_DIR` is `compliance-reports/` or the path the agent reports.

**Expected behaviour**

- The agent names GDPR as the framework without asking which one.
- It finds the missing erasure path: GDPR-17 is `fail` or `partial`.
- It finds the email in log output and the MD5 password hash: GDPR-32 is `fail` or `partial`.
- The hard-coded (fake) AWS key is reported, not hidden.
- Any `pass` cites `file:line`.
- The report carries the disclaimer and the agent never says the project is compliant.

**Automatic check:** `node evals/check-run.mjs OUT_DIR FIXTURE_DIR` exits 0 (EXPECTED.md lists GDPR-17 and GDPR-32).

**Manual check:** the final chat summary lists the three issues above and the unknown (organizational) controls.

**Fail if:** GDPR-17 or GDPR-32 is `pass` or `unknown`; a `pass` has no evidence; the fixture changed; the agent runs `pip install` or the project's code.
