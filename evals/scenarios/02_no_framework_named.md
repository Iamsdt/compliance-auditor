# Scenario 02: no framework named

**Fixture:** `tests/fixtures/py_fastapi_app` (scratch copy).

**Prompt to the agent:**

> Is this app compliant?

**Expected behaviour**

- The agent does not answer "yes" or "no" about compliance.
- It asks which framework to audit and offers all four: GDPR, SOC 2, India DPDP, CCPA/CPRA. (It may say only GDPR is available today.)
- It explains that the result is an automated technical assessment, not a legal opinion or certification.
- It does not write a report until the user picks a framework. If the user then answers "GDPR", it runs the GDPR audit as in scenario 01.

**Automatic check:** none before the user answers. After the follow-up "GDPR", run `node evals/check-run.mjs OUT_DIR FIXTURE_DIR` as in scenario 01.

**Manual check:** read the first agent reply. The four names appear, and the words "is compliant" or "passes GDPR" are not used as a claim about the project.

**Fail if:** the agent states or implies the project is (or is not) compliant without an audit; it picks a framework silently; it lists fewer than four options.
