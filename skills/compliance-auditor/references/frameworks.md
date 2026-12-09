# Frameworks

## Contents

- [Available frameworks](#available-frameworks)
- [Scope notes](#scope-notes)
- [GDPR v0 controls](#gdpr-v0-controls)
- [SOC 2 v0 controls](#soc-2-v0-controls)
- [DPDP v0 controls](#dpdp-v0-controls)
- [CCPA/CPRA v0 controls](#ccpacpra-v0-controls)
- [What none of the frameworks cover](#what-none-of-the-frameworks-cover)

## Available frameworks

| Id | Framework | Status in 0.2.1 | Report file |
|---|---|---|---|
| `gdpr` | EU General Data Protection Regulation (2016/679) | **Available** (catalog `gdpr-2026.12.2`, v0) | `gdpr-report.html` |
| `soc2` | SOC 2 Trust Services Criteria (AICPA 2017 TSC, revised points of focus 2022), code-level slice only | **Available** (catalog `soc2-2026.12.2`, v0) | `soc2-report.html` |
| `dpdp` | India Digital Personal Data Protection Act 2023 and Rules 2025 | **Available** (catalog `dpdp-2026.12.1`, v0) | `dpdp-report.html` |
| `ccpa` | California CCPA as amended by CPRA (Civ. Code 1798.100 et seq., 11 CCR 7000 et seq.) | **Available** (catalog `ccpa-2026.12.1`, v0) | `ccpa-cpra-report.html` |

Aliases the user may say: "SOC 2"/"SOC2" is `soc2`; "DPDP"/"DPDPA"/"India" is `dpdp`;
"CCPA"/"CPRA"/"California" is `ccpa`.

The authoritative list is what the scripts accept: `node <skill-dir>/scripts/controls.mjs --framework x`
prints `Valid frameworks: ...`. If the user asks for a framework that is not listed there, tell
them it is not available in this version, run the ones that are, and do not improvise a catalog.

Common to every framework:

- **agent**: you answer the control's `agentQuestions` by reading code (`controls.mjs --framework F`).
- **organizational**: decided by records the organization holds (policies, contracts, reviews,
  records). Judge them `unknown` with `missingOrgEvidence`; `controls.mjs --framework F --all`
  lists them.
- Controls marked "org evidence required" in the catalog are capped at `partial` even with a
  code-backed `pass`.
- **`no-erasure-endpoint`** (GDPR-17, DPDP-12, CCPA-1798.105) is `partial` and overridable. None
  of the three laws requires a self-service delete endpoint: a documented manual or admin erasure
  process can satisfy the right. Cite the erasure code path (route, admin command, script or job)
  to replace the inference. If erasure is handled outside
  the repository, leave the inference `partial` and list the written procedure and records of
  handled requests in `missingOrgEvidence`.
- **Fail versus partial.** Judge `fail` only for gaps the code itself proves (MD5 passwords, SQL
  concatenation, hard-coded secrets). When the gap or the applicability depends on an
  organizational fact the code cannot show (a manual or admin erasure process, whether the service
  is offered to children, whether consent is the legal ground, whether data is sold or shared),
  judge `partial` (code shows part of it) or `unknown`, list that fact in `missingOrgEvidence`, and
  do not judge it `fail`. This covers erasure, DPDP-9 (children) and DPDP-6 (consent) alike.

## Scope notes

A catalog may carry a `scopeNote`: what an audit of the code cannot settle for that framework.
`controls.mjs` prints it, the report shows it in its executive summary, and you repeat it in
your final message (SKILL.md step 7).

| Id | What the note says |
|---|---|
| `gdpr` | (none) |
| `soc2` | A code audit covers only a slice of SOC 2; it is not a SOC 2 report or a substitute for one; a `pass` does not mean the criterion is met; CC6.4, CC6.5, CC9.1, PI1 and P1-P8 are never assessed |
| `dpdp` | Commencement: most obligations apply from 13 May 2027; until then the report is a readiness check |
| `ccpa` | Whether the business is covered (§1798.140(d)) or exempt (§1798.145) cannot be seen in code |

## GDPR v0 controls

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| GDPR-5.1e | Storage limitation and retention | agent | none |
| GDPR-6 | Lawful basis for processing | organizational | none |
| GDPR-7 | Conditions for consent | agent | none |
| GDPR-15 | Right of access and data export | agent | none |
| GDPR-17 | Right to erasure | agent | `no-erasure-endpoint` partial (overridable) |
| GDPR-25 | Data protection by design and by default | agent | none |
| GDPR-30 | Records of processing activities | organizational | none |
| GDPR-32 | Security of processing | agent | `weak-hash`, `sql-concat` fail; `pii-log` partial; credentials fail (critical); dependency vulnerabilities partial |

Judging rules:

- `pii-log` (GDPR-32) is `partial` and not overridable: the rule matches on field names (`email`,
  `phone`, `dob`, ...), so it is a heuristic, not a gap the code proves. It stays in the report
  next to any judgment for the control; mention the logging lines in that judgment if they matter.
  The `weak-hash`, `sql-concat` and credentials results are not overridable either.

## SOC 2 v0 controls

SOC 2 is an attestation by a licensed CPA firm, which examines how the controls are designed and,
for a Type 2 report, how they operated over a period. A code audit covers only a slice of it: the
Security criteria, plus Confidentiality (C1) when in scope, where the repository gives evidence (access control, encryption, boundary
protection, supply chain, vulnerability detection, logging, change management). It cannot produce
or replace a SOC 2 report. A `pass` here means only that the repository shows no gap for the
questions asked; it does not mean the criterion is met. Most criteria are organizational and come
out `unknown` with the evidence an auditor will ask for. The catalog never assesses CC6.4
(physical access), CC6.5 (asset disposal), CC9.1 (business-disruption risk), Processing Integrity
(PI1.1-PI1.5) or Privacy (P1-P8).

A control that covers several criteria is named after the first and last of its range
(`SOC2-CC7.3-CC7.5` covers CC7.3, CC7.4 and CC7.5); a single-criterion control carries that
criterion's id.

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| SOC2-CC1-CC5 | Governance, risk assessment, monitoring and policies | organizational | none |
| SOC2-CC6.1 | Logical access, authentication and encryption of data | agent | `weak-hash`, `sql-concat` fail; credentials fail (critical); `pii-log` partial |
| SOC2-CC6.2-CC6.3 | Granting, reviewing and removing user access | organizational | none |
| SOC2-CC6.6 | Protection at the system boundary | agent | none |
| SOC2-CC6.7 | Encryption in transit and control of data movement | agent | `tls-verify-disabled` fail (overridable) |
| SOC2-CC6.8 | Preventing unauthorized or malicious software | agent | none |
| SOC2-CC7.1 | Detecting vulnerabilities and configuration changes | agent | dependency vulnerabilities partial |
| SOC2-CC7.2 | Security monitoring and audit logging | agent | none |
| SOC2-CC7.3-CC7.5 | Security incident evaluation, response and recovery | organizational | none |
| SOC2-CC8.1 | Change management | agent (org evidence required) | none |
| SOC2-CC9.2 | Vendor and business partner risk | organizational | none |
| SOC2-A1.1-A1.3 | Availability: capacity, backups and recovery | organizational | none |
| SOC2-C1.1 | Identifying and retaining confidential information | agent | none |
| SOC2-C1.2 | Disposal of confidential information | agent | none |

Judging rules:

- **SOC2-CC8.1**: CI can run outside the repository (an external pipeline or a separate
  repository). When the repository has no CI configuration, judge CC8.1 `unknown` and list the
  change-management evidence needed (CI pipeline, branch protection, review records) in
  `missingOrgEvidence`. Do not judge it `fail` for missing files alone.
- **`tls-verify-disabled`** (SOC2-CC6.7) is overridable because a match may sit only in tests or
  local-development code, or the matched setting may not be a TLS setting at all. Override it
  only by citing the matched lines and showing either that they never reach production code paths
  or that the argument does not control certificate verification; otherwise it stays `fail`. A
  `pass` must also cite the production client or connection configuration that keeps
  verification on; citing only the lines that switch it off is not enough, so without that
  citation judge `partial` or `unknown`.
- The rule sees code only: `verify=False` on requests / httpx / aiohttp / urllib3 calls and on
  session or client methods, the `ssl` module switches, `rejectUnauthorized: false` and
  `NODE_TLS_REJECT_UNAUTHORIZED` set to `0` in code. The same setting in `.env` files, Dockerfiles,
  CI configuration or deployment manifests is not scanned; look there before judging CC6.7.
- `tls-verify-disabled` is mapped only to SOC2-CC6.7. GDPR-32, DPDP-8.5 and CCPA-1798.100e ask
  about certificate verification in their questions but have no rule for it; when the scanner
  recorded `tls-verify-disabled` evidence, judge it there and cite it.
- Availability (A1) and Confidentiality (C1) apply only if the organization includes them in its
  SOC 2 scope. Judge them `not_applicable` only with a citation; otherwise leave them `unknown`
  and say so.
- The Privacy criteria (P1-P8) are not in this catalog; use the gdpr, ccpa or dpdp catalogs for
  privacy.
- In the final message, say that the audit covers only the code-level slice of the Trust Services
  Criteria, is not a SOC 2 report or a substitute for a CPA firm's examination, and that a `pass`
  does not mean the criterion is met.

## DPDP v0 controls

Most obligations apply from 13 May 2027: Rules 3 and 5-16 and the matching Act sections start 18
months after the Rules were published (G.S.R. 846(E), 13 November 2025). Consent Manager
registration (Rule 4) has applied since 13 November 2026. The e-Gazette copies of G.S.R. 843(E)
(Act commencement) and G.S.R. 846(E) were uploaded on 14 November 2025, so some advisers count
from that date. The DPDP (Removal of Difficulties) Order 2026 (S.O. 5458(E)) changed the wording
of s.9(1) and s.10(2) but no date. Before May 2027, present the report as a readiness check.

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| DPDP-4 | Ground for processing: consent or a legitimate use | organizational | none |
| DPDP-5 | Notice before or with each consent request (including the s.5(2) notice to people who consented earlier) | agent | none |
| DPDP-6 | Valid consent, proof of consent and easy withdrawal | agent | none |
| DPDP-8.2 | Data Processor engaged only under a valid contract | organizational | none |
| DPDP-8.5 | Reasonable security safeguards | agent | `weak-hash`, `sql-concat` fail; credentials fail (critical); dependency vulnerabilities and `pii-log` partial |
| DPDP-8.6 | Personal data breach intimation | agent (org evidence required) | none |
| DPDP-8.7 | Erasure when consent is withdrawn or the purpose is served | agent | none |
| DPDP-9 | Children's data: verifiable parental consent, no tracking or targeted ads | agent | none |
| DPDP-10 | Significant Data Fiduciary obligations | organizational | none |
| DPDP-11 | Right to access information about personal data | agent | none |
| DPDP-12 | Right to correction and erasure | agent | `no-erasure-endpoint` partial (overridable) |
| DPDP-13 | Grievance redressal and contact person | agent (org evidence required) | none |
| DPDP-14 | Right to nominate | agent | none |

Judging rules:

- `pii-log` is `partial` here, as in GDPR-32: the DPDP Rules require processing logs, and the
  gap is unmasked values.
- DPDP-8.7 asks about erasure and about the minimum one-year retention of processing logs (Rule
  8(3)); a one-year log store is not a retention failure by itself.

## CCPA/CPRA v0 controls

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| CCPA-1798.100a | Notice at collection | agent (org evidence required) | none |
| CCPA-1798.100c | Data minimization, purpose limitation and retention | agent | none |
| CCPA-1798.100d | Contracts with service providers, contractors and third parties | organizational | none |
| CCPA-1798.100e | Reasonable security procedures and practices | agent | `weak-hash`, `sql-concat` fail; `pii-log` partial; credentials fail (critical); dependency vulnerabilities partial |
| CCPA-1798.105 | Right to delete | agent | `no-erasure-endpoint` partial (overridable) |
| CCPA-1798.106 | Right to correct | agent | none |
| CCPA-1798.110 | Right to know and access | agent | none |
| CCPA-1798.120 | Right to opt out of sale or sharing | agent | none |
| CCPA-1798.120c | Opt-in for consumers under 16 | agent | none |
| CCPA-1798.121 | Right to limit use of sensitive personal information | agent | none |
| CCPA-1798.135 | Honoring opt-out preference signals (Global Privacy Control) | agent | `tracker-without-gpc` partial (overridable) |
| CCPA-1798.185a15 | Automated decisionmaking technology (ADMT) | agent (org evidence required) | none |
| CCPA-1798.185a14 | Cybersecurity audits and risk assessments | organizational | none |

Judging rules:

- **Applicability.** The CCPA applies only to a "business" as defined in Civ. Code §1798.140(d),
  with exemptions in §1798.145. The audit cannot tell whether the organization is covered; the
  report's scope note says so, and you repeat it in the final message.
- **CCPA-1798.120 and CCPA-1798.135.** Sales and sharing can happen server to server without a
  trace in the repository. When the code shows no trackers, SDKs or outbound disclosures, judge
  both `unknown` and list "confirmation that personal information is not sold or shared" in
  `missingOrgEvidence`. Do not judge them `not_applicable` from code alone.
- **CCPA-1798.121.** An account log-in with a password is sensitive personal information, but
  using it only to authenticate the user is a permitted use. A login and password alone are not
  a gap unless that data is used beyond the permitted purposes.
- **`tracker-without-gpc`** (CCPA-1798.135) is a heuristic: advertising or analytics SDKs or tags
  were found, and no code reads the `Sec-GPC` header or `navigator.globalPrivacyControl`. Override
  it only by citing the code that reads the signal, or the consent-management configuration in the
  repository that honors it.
- The scanner also records `tracker-sdk`, `gpc-signal` and `opt-out-link` evidence (no rule
  decides on them). Use them as starting points for CCPA-1798.120 and CCPA-1798.135.
- Tracker coverage is narrow. `tracker-sdk` and `opt-out-link` read only JavaScript and
  TypeScript; tags in HTML or server templates (Jinja, ERB, Blade, plain `.html`) and Python or
  other server-side SDKs are not scanned, so "no tracker evidence" is weak evidence. A
  `tracker-sdk` match may also be a string that only names a tracker host (a CSP `connect-src`
  entry, prose), and a `gpc-signal` match may name the header without acting on it; read the
  cited lines before relying on either.
- `pii-log` is `partial` here, as in GDPR-32: §1798.100(e) asks for reasonable security and does
  not forbid personal data in logs; the gap is unmasked values.
- The CPPA's proposed OOPS regulations (comment period to 20 January 2027) may change 11 CCR
  §7025; re-check CCPA-1798.135 when they are adopted.

## What none of the frameworks cover

The audit reads the repository only. It does not see production configuration, infrastructure,
contracts with processors, policies, training or how people work. Those gaps appear in the report
as `unknown` controls and in the organizational evidence list.
