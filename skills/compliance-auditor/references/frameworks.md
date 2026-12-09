# Frameworks

| Id | Framework | Status in 0.1.0-alpha | Report file |
|---|---|---|---|
| `gdpr` | EU General Data Protection Regulation (2016/679) | **Available** (catalog `gdpr-2026.12`, v0) | `gdpr-report.html` |
| `soc2` | SOC 2 Trust Services Criteria | Coming in a later release | `soc2-report.html` |
| `dpdp` | India Digital Personal Data Protection Act 2023 and Rules 2025 | Coming in a later release | `dpdp-report.html` |
| `ccpa` | California CCPA as amended by CPRA | Coming in a later release | `ccpa-cpra-report.html` |

The authoritative list is what the scripts accept: `node <skill-dir>/scripts/controls.mjs --framework x`
prints `Valid frameworks: ...`. If the user asks for a framework that is not listed there, tell
them it is not available in this version, run the ones that are, and do not improvise a catalog.

## GDPR v0 controls

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| GDPR-5.1e | Storage limitation and retention | agent | none |
| GDPR-6 | Lawful basis for processing | organizational | none |
| GDPR-7 | Conditions for consent | agent | none |
| GDPR-15 | Right of access and data export | agent | none |
| GDPR-17 | Right to erasure | agent | `no-erasure-endpoint` fail (overridable) |
| GDPR-25 | Data protection by design and by default | agent | none |
| GDPR-30 | Records of processing activities | organizational | none |
| GDPR-32 | Security of processing | agent | `weak-hash`, `sql-concat`, `pii-log` fail; credentials fail (critical); dependency vulnerabilities partial |

- **agent**: you answer the control's `agentQuestions` by reading code (`controls.mjs --framework gdpr`).
- **organizational**: decided by records the organization holds (lawful basis, records of
  processing). Judge them `unknown` with `missingOrgEvidence`; `controls.mjs --framework gdpr --all`
  lists them.
- Controls marked "org evidence required" in the catalog are capped at `partial` even with a
  code-backed `pass`.

## What none of the frameworks cover

The audit reads the repository only. It does not see production configuration, infrastructure,
contracts with processors, policies, training or how people work. Those gaps appear in the report
as `unknown` controls and in the organizational evidence list.
