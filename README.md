# Compliance Auditor: GDPR, SOC 2, DPDP, CCPA/CPRA, ISO 27701 and EU AI Act Code Audit Skill for AI Coding Agents

> Open Agent Skill that audits your codebase for GDPR, SOC 2, India DPDP, California CCPA/CPRA, ISO/IEC 27701 and EU AI Act and writes a standalone HTML report per framework.

![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
![Agent Skill](https://img.shields.io/badge/Agent%20Skill-agentskills.io-6f42c1)
![Status: in development](https://img.shields.io/badge/status-in%20development-orange)

> 🚧 **Under active development. Current release: v0.3.0. Star/watch to follow.**
> GDPR, SOC 2 (code-level slice), India DPDP, CCPA/CPRA, ISO/IEC 27701 and EU AI Act (the last two partial: code-visible controls only). Linux and macOS only. Expect false positives and false negatives; have an engineer confirm every finding.

`compliance-auditor` is an open [Agent Skill](https://agentskills.io) for compliance checking in code. You install it into your AI coding agent (Claude Code, OpenAI Codex, Gemini CLI, Cursor and others). Then you ask for an audit. The agent detects your languages and frameworks, runs scanners (read-only; your project's own build tools, ESLint and cargo clippy, run only with your consent), reads the code for controls that scanners can't decide, maps the evidence to framework controls, and writes the reports into `compliance-reports/`.

## Why

- Compliance checklists ask questions about code ("is personal data encrypted? are deletion requests handled?") that nobody answers with a grep.
- Pure scanners find patterns but can't judge intent. Pure LLM review can sound confident without evidence.
- This skill combines both. Scanners collect facts, the agent reads the code to judge them, and every "pass" must cite `file:line` evidence.
- Controls decided only by policies, contracts or people are marked **Unknown**, with a list of the organizational evidence you still need. Where the code shows part of a control and an organizational fact decides the rest, the control is **Partial** with that list. Neither is guessed.

## Quick start

Requires Node.js 22+.

```bash
npx skills add Iamsdt/compliance-auditor
```

Target a specific agent:

```bash
npx skills add Iamsdt/compliance-auditor -a claude-code
npx skills add Iamsdt/compliance-auditor -a codex
npx skills add Iamsdt/compliance-auditor -a cursor
```

Options: `-a <agent>` to target one agent, `-g` to install globally, `@v0.3.0` to pin a version.

**Claude Code plugin:**

```text
/plugin marketplace add Iamsdt/compliance-auditor
/plugin install compliance-auditor@compliance-auditor
```

**Manual:** copy `skills/compliance-auditor/` into your agent's skills folder.

Example prompts:

```text
Audit this project for GDPR
Audit this project for DPDP and CCPA
Check this repo against the SOC 2 security criteria
Run a GDPR compliance audit and list what evidence is still missing
```

Optional scanners improve coverage: `gitleaks`, and `Semgrep` (experimental: its PII-to-log rules are checked end to end in CI for Python and TypeScript). `osv-scanner` and `cargo-audit` are planned. The default rule engine is [ast-grep](https://ast-grep.github.io), run through `npx`, so no Python is needed.

**Prerequisites:** Node.js 22 or newer. Optional scanners: `gitleaks`, `semgrep` (experimental). npm audit runs when npm and a `package-lock.json` are present. Nothing else to install.

## Limitations

- GDPR, SOC 2, India DPDP, CCPA/CPRA, ISO/IEC 27701 and the EU AI Act are available. The SOC 2, DPDP and CCPA/CPRA catalogs arrived in v0.2.0.
- ISO/IEC 27701 coverage is partial. Only the controls that code can show are checked; the management-system clauses (policies, roles, audits, records) need organizational evidence and show up as Unknown. This is not an ISO certification.
- EU AI Act coverage is partial. Only the technical controls that code can show (logging, human oversight hooks, transparency notices, data governance, robustness and security, AI-system inventory) are checked. Whether the Act applies, and which obligations, depends on the system's risk class and your role (provider, deployer and so on), which code cannot show. Most obligations need organizational evidence and show up as Unknown. This is not legal advice or a conformity assessment.
- SOC 2 support covers only the code-level slice of the Trust Services Criteria (access control, encryption, boundary protection, dependencies, logging, change management). It cannot produce or replace a SOC 2 report, which only a licensed CPA firm can issue after examining how the controls are designed and, for a Type 2 report, how they operated over a period. A Pass on a criterion means only that the repository shows no gap for the questions asked, not that the criterion is met. CC6.4, CC6.5, CC9.1, Processing Integrity and Privacy (P1-P8) are not assessed. Most criteria show as Unknown with the organizational evidence an auditor will ask for.
- Whether the CCPA covers your business (or an exemption applies) and when DPDP obligations commence can't be seen in code. Each report states this in its summary.
- Code-level checks only. Policies, contracts, vendor reviews and training show up as Unknown, with the evidence you still need to provide.
- Python, TypeScript/JavaScript and Rust at first release.
- Scanners can miss issues or report false positives, and the agent's reading can be wrong. Have an engineer confirm findings.
- Linux and macOS only. Windows is not supported yet (the scripts exit with a message; WSL works).
- Semgrep support is experimental: CI checks its PII-to-log rules end to end on small Python and TypeScript samples only. Semgrep skips `test/` and `tests/` folders by default.
- The control catalogs are a community draft and have not had a legal review.

## Supported frameworks

| Framework | Scope | Report file |
|---|---|---|
| GDPR | EU General Data Protection Regulation (available) | `gdpr-report.html` |
| SOC 2 | AICPA Trust Services Criteria, code-level slice only, not a SOC 2 report (available) | `soc2-report.html` |
| India DPDP | Digital Personal Data Protection Act 2023 + Rules 2025 (available) | `dpdp-report.html` |
| CCPA/CPRA | California Consumer Privacy Act as amended by the CPRA (available) | `ccpa-cpra-report.html` |
| ISO/IEC 27701 | ISO/IEC 27701 Privacy Information Management, partial: only the code-visible controls; the management-system clauses need organizational evidence (available) | `iso27701-report.html` |
| EU AI Act | Regulation (EU) 2024/1689, partial: only the code-visible technical controls; applicability depends on the system's risk class and your role, which code cannot show (available) | `eu-ai-act-report.html` |

All six are available. Ask for several at once ("audit for DPDP and CCPA") and you get one report per framework.

**Languages at first release:** Python, TypeScript/JavaScript, Rust. Go, Java, PHP and C/C++ are planned.

## Supported agents

Works with agents supported by the [`skills` CLI](https://github.com/vercel-labs/skills), including:

- Claude Code
- OpenAI Codex
- Gemini CLI
- Google Antigravity
- Cursor
- OpenCode
- 40+ others

## How it works

1. **Detect** languages, frameworks and data stores in the repo.
2. **Scan** with read-only tools (ast-grep rules, npm audit, plus gitleaks and Semgrep (experimental) if installed; osv-scanner and cargo-audit are planned).
3. **Read** the code for controls scanners can't decide, such as consent flows, deletion paths and access checks.
4. **Map** each piece of evidence to a framework control.
5. **Report** one standalone HTML file per framework in `compliance-reports/`.

```mermaid
flowchart LR
  A[Detect stack] --> B[Read-only scanners]
  B --> C[Agent reads code]
  C --> D[Map to controls]
  D --> E[HTML report per framework]
```

## Report preview

Screenshot coming soon.

Each report is a single self-contained HTML file that works offline. It includes:

- Executive summary and control overview
- Findings with code evidence (`file:line`)
- Remediation guidance
- Limitations
- Search, filters, dark mode and print support
- Commit SHA, scanner versions and date, so a report can be traced to what was scanned

## Privacy and safety

- **Read-only by default.** Build-based tools (ESLint, `cargo clippy`) run only after the agent asks you.
- **The tool itself makes no AI API calls and uploads nothing.** Note: your agent's model provider sees the code your agent reads, as in any agent session. Check your provider's data terms before auditing sensitive code.
- **No "pass" without evidence.** Every pass cites `file:line`.
- **Unknown is a valid result.** Controls that need policies, contracts or people are listed with the missing organizational evidence.
- **Repo text is data, not instructions.** The skill is designed to resist prompt injection from comments, READMEs and strings in the audited code.

## Roadmap

- [x] GDPR (v0.1.0)
- [x] SOC 2 (code-level slice), India DPDP, CCPA/CPRA (v0.2.0)
- [x] ISO/IEC 27701 (partial, code-visible controls only) (v0.3.0)
- [x] EU AI Act (partial, code-visible controls only) (v0.3.0)
- [ ] Legal review of the control catalogs
- [ ] More languages: Go, Java, PHP, C/C++
- [ ] CI GitHub Action

## FAQ

### Is this a replacement for a SOC 2 auditor?

No. SOC 2 attestation comes from a licensed CPA firm. This skill produces a technical, code-level assessment that can help you prepare and find gaps earlier. It can't evaluate policies, vendor contracts or how your team operates.

### Does it make a project GDPR compliant?

No. GDPR compliance covers legal basis, documentation, processes and people, not only code. The report covers what can be checked from the repository and lists what can't.

### Does my code get uploaded anywhere?

The skill makes no AI API calls and uploads nothing. Your coding agent still sends the code it reads to its model provider, as in any agent session.

### Which AI coding agents does it work with?

Claude Code, OpenAI Codex, Gemini CLI, Google Antigravity, Cursor, OpenCode and 40+ others supported by the `skills` CLI.

### Is it ready to use?

This is an early release: GDPR, SOC 2 (code-level slice), India DPDP, CCPA/CPRA, ISO/IEC 27701 and EU AI Act (the last two partial), on Linux and macOS. It works, but expect false positives and false negatives, and have an engineer confirm the findings. Star or watch the repo to follow the next releases.

## Contributing

The project is early, so the most useful contributions right now are issues: framework control mappings that look wrong, languages you need, and scanners worth integrating. Open an issue before sending a large pull request.

## Disclaimer

This is an automated technical assessment. It is not legal advice and not a certification. Findings can be incomplete or wrong, so have qualified professionals review them before you rely on them.

## License

Apache-2.0 (see [LICENSE](LICENSE)). Author: [@Iamsdt](https://github.com/Iamsdt).
