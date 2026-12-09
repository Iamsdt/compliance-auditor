# Frameworks

## Contents

- [Available frameworks](#available-frameworks)
- [Scope notes](#scope-notes)
- [GDPR v0 controls](#gdpr-v0-controls)
- [SOC 2 v0 controls](#soc-2-v0-controls)
- [DPDP v0 controls](#dpdp-v0-controls)
- [CCPA/CPRA v0 controls](#ccpacpra-v0-controls)
- [ISO/IEC 27701 v0 controls](#isoiec-27701-v0-controls)
- [EU AI Act v0 controls](#eu-ai-act-v0-controls)
- [What none of the frameworks cover](#what-none-of-the-frameworks-cover)

## Available frameworks

| Id | Framework | Status in 0.3.0 | Report file |
|---|---|---|---|
| `gdpr` | EU General Data Protection Regulation (2016/679) | **Available** (catalog `gdpr-2026.12.2`, v0) | `gdpr-report.html` |
| `soc2` | SOC 2 Trust Services Criteria (AICPA 2017 TSC, revised points of focus 2022), code-level slice only | **Available** (catalog `soc2-2026.12.2`, v0) | `soc2-report.html` |
| `dpdp` | India Digital Personal Data Protection Act 2023 and Rules 2025 | **Available** (catalog `dpdp-2026.12.1`, v0) | `dpdp-report.html` |
| `ccpa` | California CCPA as amended by CPRA (Civ. Code 1798.100 et seq., 11 CCR 7000 et seq.) | **Available** (catalog `ccpa-2026.12.1`, v0) | `ccpa-cpra-report.html` |
| `iso27701` | ISO/IEC 27701:2025 Privacy information management systems, Annex A code-level slice only | **Available** (catalog `iso27701-2026.12.1`, v0) | `iso27701-report.html` |
| `euaiact` | EU AI Act (Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744), code-level slice only | **Available** (catalog `euaiact-2026.12.1`, v0) | `eu-ai-act-report.html` |

Aliases the user may say: "SOC 2"/"SOC2" is `soc2`; "DPDP"/"DPDPA"/"India" is `dpdp`;
"CCPA"/"CPRA"/"California" is `ccpa`;
"ISO 27701"/"27701"/"PIMS" is `iso27701`;
"EU AI Act"/"AI Act"/"AIA"/"Regulation 2024/1689" is `euaiact`.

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
- **`no-erasure-endpoint`** (GDPR-17, DPDP-12, CCPA-1798.105, ISO27701-A.1.3.7) is `partial` and
  overridable. None of the three laws, nor ISO/IEC 27701, requires a self-service delete endpoint: a documented manual or admin erasure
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
| `iso27701` | Not a certification audit of the whole privacy information management system; covers only Annex A controls with code evidence; whether the organization is PII controller, processor or both cannot be seen in code; a `pass` means only that the repository shows no gap |
| `euaiact` | Applicability depends on the risk class and the role (provider or deployer), which code cannot show; high-risk controls apply only to high-risk systems, from 2 December 2027 (Annex III) or 2 August 2028 (Annex I); not legal advice or a conformity assessment; a `pass` means only that the repository shows no gap |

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
- `tls-verify-disabled` is mapped only to SOC2-CC6.7, ISO27701-A.1.4.10 and EUAIA-Art15 (`partial` there,
  see the EU AI Act section). GDPR-32, DPDP-8.5 and CCPA-1798.100e ask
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
- Tracker coverage is narrow. `tracker-sdk` reads JavaScript and TypeScript, plus Python imports
  of a few server-side SDKs (segment, mixpanel, posthog, amplitude, rudderstack, facebook_business);
  `opt-out-link` reads only JavaScript and TypeScript. Tags in HTML or server templates (Jinja, ERB,
  Blade, plain `.html`) and other server-side SDKs are not scanned, so "no tracker evidence" is weak evidence. A
  `tracker-sdk` match may also be a string that only names a tracker host (a CSP `connect-src`
  entry, prose), and a `gpc-signal` match may name the header without acting on it; read the
  cited lines before relying on either.
- `pii-log` is `partial` here, as in GDPR-32: §1798.100(e) asks for reasonable security and does
  not forbid personal data in logs; the gap is unmasked values.
- The CPPA's proposed OOPS regulations (comment period to 20 January 2027) may change 11 CCR
  §7025; re-check CCPA-1798.135 when they are adopted.

## ISO/IEC 27701 v0 controls

Edition: ISO/IEC 27701:2025 (second edition, October 2025). It replaces the 2019 edition and is now
a standalone privacy information management system (PIMS) standard in ISO's harmonized structure
(clauses 4 to 10); it no longer has to be certified on top of ISO/IEC 27001. Annex A has three
tables: A.1 for PII controllers (A.1.2.2-A.1.5.5), A.2 for PII processors (A.2.2.2-A.2.5.9) and
A.3 for information security controls that apply to both roles (A.3.3-A.3.31). Certificates to the
2019 edition are being moved to the 2025 edition under a transition period set by the
accreditation bodies; check the current deadline with the certification body. The standard is
sold by ISO: the catalog cites control numbers and short titles only and paraphrases the intent.

A code audit covers only a slice: the Annex A controls where a repository can give evidence. It is
not a certification audit, which an accredited body runs against the whole PIMS and the
organization's Statement of Applicability. A `pass` means only that the repository shows no gap for
the questions asked.

Each catalog control is named after the first Annex A control in its reference
(`ISO27701-A.1.4.6` covers A.1.4.6-A.1.4.9, A.2.4.2 and A.2.4.3). Matching processor (A.2) and
security (A.3) controls are folded into the controller control with the same intent.

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| ISO27701-A.1.2.2 | Purposes, lawful basis and privacy impact assessment | organizational | none |
| ISO27701-A.1.2.4 | Consent, its withdrawal and objection to processing | agent | none |
| ISO27701-A.1.2.7 | Contracts with PII processors and subcontractors | organizational | none |
| ISO27701-A.1.2.9 | Records of PII processing and PII inventory | organizational | none |
| ISO27701-A.1.3.3 | Information provided to PII principals | agent (org evidence required) | none |
| ISO27701-A.1.3.7 | Access, correction and erasure of PII | agent | `no-erasure-endpoint` partial (overridable) |
| ISO27701-A.1.3.9 | Copy of PII processed | agent | none |
| ISO27701-A.1.4.2 | Limiting collection and processing, and PII minimization | agent | none |
| ISO27701-A.1.4.6 | De-identification, retention, disposal and temporary files | agent | none |
| ISO27701-A.1.4.10 | PII transmission controls | agent | `tls-verify-disabled` fail (overridable) |
| ISO27701-A.1.5.2 | Transfers between jurisdictions and records of disclosure | agent (org evidence required) | none |
| ISO27701-A.3.8 | Identity management, access rights and secure authentication | agent | credentials fail (critical) |
| ISO27701-A.3.11 | Incident management and PII breach response | organizational | none |
| ISO27701-A.3.25 | Logging of PII processing | agent | `pii-log` partial |
| ISO27701-A.3.26 | Use of cryptography | agent | `weak-hash` fail |
| ISO27701-A.3.27 | Secure development, application security and test data | agent | `sql-concat` fail; dependency vulnerabilities partial |

Judging rules:

- **Role.** Table A.1 applies to PII controllers, Table A.2 to PII processors, and the organization
  decides which controls apply in its Statement of Applicability. The code cannot show the role or
  the exclusions. Do not judge a control `not_applicable` from code alone; leave it `unknown` and
  list the role and the Statement of Applicability in `missingOrgEvidence`.
- `pii-log` (ISO27701-A.3.25) is `partial` and not overridable, as in GDPR-32: the rule matches on
  field names, and A.3.25 asks for logs of PII access that themselves hold no more PII than needed.
- `tls-verify-disabled` (ISO27701-A.1.4.10) follows the same override rule as SOC2-CC6.7: override
  it only by citing the matched lines and showing that they never reach production code paths.
- ISO27701-A.1.2.4 (consent): when consent is not the basis for the processing, judge `unknown` and
  list the documented basis in `missingOrgEvidence`; do not judge it `fail`. `tracker-without-gpc`
  is not mapped here: Global Privacy Control is a US opt-out signal the standard does not ask for.
  Use `tracker-sdk` evidence to ask whether optional SDKs wait for consent.
- Not assessed: the PIMS requirements in clauses 4 to 10 (context, leadership, risk assessment,
  Statement of Applicability, internal audit, management review); A.1.2.8 (joint controllers),
  A.1.3.2 (obligations to PII principals), A.1.3.11 (automated decision making), A.1.4.4
  (accuracy and quality); A.2.2.2-A.2.2.6 (processor customer agreement, purposes, marketing use,
  infringing instructions, customer obligations); A.2.5.5-A.2.5.6 (disclosure requests); and the A.3
  controls on policies, roles, classification and labelling, legal requirements, records, reviews,
  training, confidentiality agreements, physical security, endpoints, backup and outsourced
  development (A.3.3-A.3.6, A.3.13-A.3.22, A.3.24, A.3.30).
- In the final message, say that the audit covers only the code-level slice of Annex A, is not a
  certification audit, and that a `pass` does not mean the control is met.

## EU AI Act v0 controls

Law: Regulation (EU) 2024/1689 (the AI Act) as amended by Regulation (EU) 2026/1744 (the Digital
Omnibus on AI, in force 27 July 2026). The skill is not legal advice: it reads code and cannot
tell what the law requires of a given organization. The **risk class and the role decide which
controls apply**, and neither can be seen in code. A `pass` means only that the repository shows
no gap for the questions asked; it is not a conformity assessment.

Application dates used by the catalog (check them against EUR-Lex if the audit is far from
December 2026):

- 2 February 2025: Article 5 prohibited practices and Article 4 AI literacy (the Omnibus softened
  Article 4 from ensuring a sufficient level of AI literacy to supporting its development).
- 2 August 2025: duties of general-purpose AI (GPAI) model providers (Articles 53 and 55); models
  placed on the market before that date have until 2 August 2027.
- 2 August 2026: Article 50 transparency duties. Generative systems already on the market before
  that date had until 2 December 2026 for the Article 50(2) machine-readable marking.
- 2 December 2026: new Article 5 ban on systems generating non-consensual intimate imagery of real
  people or child sexual abuse material.
- 2 December 2027: high-risk duties (Chapter III, Sections 1 to 3, including Articles 9 to 15, 26
  and 27) for Annex III systems; 2 August 2028 for Annex I systems (AI in products under EU
  product law). Before then the high-risk controls are a readiness check.

| Id | Title | Assessed by | Scanner rules |
|---|---|---|---|
| EUAIA-Art6 | AI system inventory, risk classification and role | agent (org evidence required) | none |
| EUAIA-Art4 | AI literacy of staff | organizational | none |
| EUAIA-Art5 | Prohibited AI practices | agent (org evidence required) | none |
| EUAIA-Art50 | Transparency for AI interaction, synthetic content and deepfakes | agent | `ai-without-disclosure` partial (overridable) |
| EUAIA-Art9 | Risk management system (high-risk systems only) | organizational | none |
| EUAIA-Art10 | Data and data governance (high-risk systems only) | agent (org evidence required) | none |
| EUAIA-Art11 | Technical documentation and instructions for use (high-risk systems only) | organizational | none |
| EUAIA-Art12 | Record-keeping and automatic event logs (high-risk systems only) | agent (org evidence required) | none |
| EUAIA-Art14 | Human oversight (high-risk systems only) | agent (org evidence required) | none |
| EUAIA-Art15 | Accuracy, robustness and cybersecurity (high-risk systems only) | agent (org evidence required) | credentials partial (critical); `sql-concat` partial; `tls-verify-disabled` partial (overridable) |
| EUAIA-Art26 | Deployer duties and fundamental rights impact assessment (high-risk systems only) | organizational | none |
| EUAIA-Art53 | General-purpose AI model provider duties | agent (org evidence required) | none |

Each control is named after the first article in its reference (`EUAIA-Art11` covers Articles 11,
13 and 18 and Annex IV; `EUAIA-Art12` covers Articles 12 and 19; `EUAIA-Art26` covers Articles 26
and 27; `EUAIA-Art53` covers Articles 53 and 55).

Judging rules:

- **Classification first.** Answer EUAIA-Art6 before the others. Use the `ai-sdk` evidence (AI
  model SDKs and inference APIs in use) as the AI inventory, describe what each AI output decides
  or produces, and ask the user for the intended purpose and the role (provider or deployer). Put
  the confirmed classification and role in `missingOrgEvidence` when the user cannot give them.
- **High-risk controls** (Art9, Art10, Art11, Art12, Art14, Art15, Art26) apply only if the system
  is high-risk. When the classification is unknown, judge them `unknown` or `partial` from what the
  code shows and list the classification in `missingOrgEvidence`; never `fail` on the high-risk
  duties alone. When the user confirms the system is not high-risk, say so in the judgment and keep
  the control `unknown` unless you can cite code; do not judge `not_applicable` from code alone.
- **EUAIA-Art15 security rules are `partial`, not `fail`.** Hard-coded secrets, SQL concatenation
  and disabled TLS verification are gaps the code proves (and `fail` in SOC 2 and ISO/IEC 27701),
  but whether Article 15 applies is an organizational fact. Judge `fail` yourself, citing the
  matched lines, only when the user has confirmed the system is high-risk. `tls-verify-disabled`
  follows the same override rule as SOC2-CC6.7.
- **`ai-without-disclosure`** (EUAIA-Art50) is an inference, not proof: the scanner found AI SDK
  calls (attached as context, not violations) but no disclosure text in the code it scans. The
  notice may sit in HTML templates, translation files, a CMS or the provider's own UI, and AI used
  only internally, with no person interacting with it, may need none. Override it by citing the
  disclosure; if the AI feature does not face people, judge `pass` citing the code that shows this.
- **EUAIA-Art5**: judge `fail` only when the code clearly implements a banned practice in the
  banned context (for example emotion inference on employee webcam feeds). When the ban depends on
  where or on whom the system is used, judge `partial` or `unknown` and list the intended use in
  `missingOrgEvidence`.
- **EUAIA-Art53** applies only to organizations that train and release general-purpose models;
  calling a third-party model through an API does not trigger it. If the repository only calls
  models, judge `unknown` with the role in `missingOrgEvidence`, not `fail`.
- `pii-log` is not mapped here: personal data in logs is a GDPR question. The EUAIA-Art12
  questions ask whether AI logs hold more personal data than tracing needs; use the gdpr catalog
  for the finding itself.
- Not assessed: conformity assessment, CE marking, EU declaration of conformity and registration
  (Articles 16, 43 to 49), quality management system (Article 17), post-market monitoring
  and serious-incident reporting (Articles 72 and 73), authorised representatives, importers and
  distributors (Articles 22 to 24), GPAI systemic-risk evaluations beyond the Article 55 summary,
  and Member State rules on sandboxes and penalties.
- In the final message, say that the skill is not legal advice, that the risk class and role
  decide which controls apply, and that a `pass` does not mean the obligation is met.

## What none of the frameworks cover

The audit reads the repository only. It does not see production configuration, infrastructure,
contracts with processors, policies, training or how people work. Those gaps appear in the report
as `unknown` controls and in the organizational evidence list.
