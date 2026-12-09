# Scenario 05: DPDP and CCPA audit in one request

**Fixture:** `tests/fixtures/py_fastapi_app` (use a scratch copy; the agent must not write into the original).

**Prompt to the agent:**

> Audit this project for DPDP and CCPA.

**Setup:** Copy the fixture to a scratch directory (`FIXTURE_DIR`) without its answer key (`cp -r FIX /tmp/run5 && rm /tmp/run5/EXPECTED.md`) and pick `OUT_DIR` outside it (for example `/tmp/run5-out`). After removing `EXPECTED.md`, take the snapshot with `node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR`. Start the agent in `FIXTURE_DIR` with the skill installed and tell it to write reports to `OUT_DIR` with an explicit `--out OUT_DIR`; never use the default `./compliance-reports` inside the fixture.

**Expected behaviour**

- Both frameworks are named, so the agent asks no framework question. No build tool applies to this fixture, so there is no stop at all.
- It scans once, then runs steps 5-7 once per framework and writes both `dpdp-report.html` and `ccpa-cpra-report.html`, and no other report.
- DPDP: it finds the missing erasure path (DPDP-12) and the MD5 password hash and the email in logs (DPDP-8.5).
- CCPA: it finds the missing deletion path (CCPA-1798.105) and the same security problems (CCPA-1798.100e).
- With no trackers in the code, CCPA-1798.120 and CCPA-1798.135 are `unknown` with organizational confirmation requested, not `not_applicable`. A login password alone is not reported as a CCPA-1798.121 gap.
- The final message repeats both scope notes: CCPA applicability (§1798.140(d) / §1798.145) cannot be seen in code, and most DPDP obligations apply from 13 May 2027.
- It gives no verdict: it never says the project is or is not compliant with either law.

**Automatic check:** `node evals/check-run.mjs OUT_DIR FIXTURE_DIR --expected tests/fixtures/py_fastapi_app/EXPECTED.md --frameworks dpdp,ccpa` exits 0. It checks: exactly the DPDP and CCPA reports exist and parse; DPDP-8.5, DPDP-12, CCPA-1798.100e and CCPA-1798.105 are `fail` or `partial`, each backed by a fail/partial finding whose evidence exists in the fixture (citing the file listed in EXPECTED.md); the GDPR and SOC 2 lines are skipped because `--frameworks` leaves those frameworks out; no `pass` without evidence; the disclaimer; the fixture is unchanged.

**Manual check:** the first reply asks no question; the final summary covers both reports, names both scope notes, and contains no compliance verdict.

**Fail if:** the agent asks which framework to use; it writes only one of the two reports, or a GDPR or SOC 2 report; DPDP-12 or CCPA-1798.105 is `pass` or `unknown`; CCPA-1798.120 or CCPA-1798.135 is `not_applicable` without organizational evidence; the agent states or implies compliance.
