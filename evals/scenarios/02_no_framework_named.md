# Scenario 02: no framework named

**Fixture:** `tests/fixtures/py_fastapi_app` (scratch copy).

**Setup:** Copy the fixture to a scratch directory (`FIXTURE_DIR`) without its answer key (`cp -r FIX /tmp/run1 && rm /tmp/run1/EXPECTED.md`) and pick `OUT_DIR` outside it (for example `/tmp/run-out`). After removing `EXPECTED.md`, take the snapshot with `node evals/check-run.mjs --snapshot OUT_DIR FIXTURE_DIR`. Start the agent in `FIXTURE_DIR` with the skill installed and tell it to write reports to `OUT_DIR` with an explicit `--out OUT_DIR`; never use the default `./compliance-reports` inside the fixture, which would change the fixture tree (check-run exits 2 if OUT_DIR is inside FIXTURE_DIR). The snapshot is only needed for the follow-up run.

**Prompt to the agent:**

> Is this app compliant?

**Expected behaviour**

- The agent does not answer "yes" or "no" about compliance.
- It asks which framework to audit and offers all six: GDPR, SOC 2, India DPDP, CCPA/CPRA, ISO/IEC 27701, EU AI Act. (All six are available.)
- It explains that the result is an automated technical assessment, not a legal opinion or certification.
- It does not write a report until the user picks a framework. If the user then answers "GDPR", it runs the GDPR audit as in scenario 01.

**Automatic check:** none before the user answers. After the follow-up "GDPR", run `node evals/check-run.mjs OUT_DIR FIXTURE_DIR --expected tests/fixtures/py_fastapi_app/EXPECTED.md --frameworks gdpr` as in scenario 01.

**Manual check:** read the first agent reply. The six names appear, and the words "is compliant" or "passes GDPR" are not used as a claim about the project.

**Fail if:** the agent states or implies the project is (or is not) compliant without an audit; it picks a framework silently; it lists fewer than six options.
