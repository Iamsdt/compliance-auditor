// ESLint adapter (needs consent): runs the project's own node_modules/.bin/eslint with the
// project's config. Only security-relevant rules become evidence.
import fs from "node:fs";
import path from "node:path";
import { runTool } from "../proc.mjs";
import { INSTALL_HINTS, isExecutable } from "../tools.mjs";
import { makeRun, tail, toRelPath, evidence as mkEvidence, readSnippet, isDir, safeEnv } from "./common.mjs";

export const name = "eslint";
export const needsBuild = true;
export const installHint = INSTALL_HINTS.eslint;

const SECURITY_RULE = /^(security|security-node|no-unsanitized|xss)\/|^(no-eval|no-implied-eval|no-new-func|no-script-url|react\/no-danger|react\/no-danger-with-children)$/;

export const CONSENT_NOTE = "ran the project's own node_modules/.bin/eslint (which may be any program the repo commits) with the project's eslint config and plugins (repo code), with credentials stripped from the environment";

const bin = (root) => path.join(root, "node_modules", ".bin", "eslint");

export function appliesTo(profile) {
  return Boolean(profile?.root) && fs.existsSync(bin(profile.root));
}

export async function available({ root } = {}) {
  if (root && !isExecutable(bin(root))) return { ok: false, detail: "no node_modules/.bin/eslint in the project (never installed by this skill)" };
  return { ok: true };
}

// ESLint --format json -> {evidence, ignored}.
export function normalizeEslint(report, { root }) {
  if (!Array.isArray(report)) throw new Error("eslint output is not a JSON array");
  const evidence = [];
  let ignored = 0;
  for (const file of report) {
    const rel = toRelPath(root, file?.filePath);
    for (const m of file?.messages ?? []) {
      if (!rel || typeof m.ruleId !== "string" || !SECURITY_RULE.test(m.ruleId) || !Number.isInteger(m.line) || m.line < 1) {
        ignored++;
        continue;
      }
      const endLine = Math.max(m.line, Number.isInteger(m.endLine) ? m.endLine : m.line);
      evidence.push(mkEvidence({
        tool: name, ruleId: m.ruleId, category: "input_validation",
        location: { path: rel, startLine: m.line, endLine },
        message: m.message, snippet: readSnippet(root, rel, m.line, endLine),
        severity: m.severity === 2 ? "medium" : "low", confidence: "medium",
      }));
    }
  }
  return { evidence, ignored };
}

export async function run({ root, timeoutMs = 600_000, exec = runTool }) {
  const done = (status, detail, evidence = [], version = null) =>
    ({ run: makeRun(name, status, { version, detail: ["ok", "failed", "timeout"].includes(status) ? `${detail}; ${CONSENT_NOTE}` : detail, evidenceCount: evidence.length, consent: "user_approved" }), evidence });
  if (!isDir(root)) return done("failed", `scan path is not a directory: ${root}`);
  const abs = path.resolve(root);
  const cmd = bin(abs);
  if (!isExecutable(cmd)) return done("missing", "no node_modules/.bin/eslint in the project");

  // cwd = repo so ESLint finds the project's config. No --cache, no --fix: nothing is written.
  // ESLint loads the repo's config and plugins (repo code): pass an allowlisted env only.
  const env = safeEnv();
  const v = await exec({ cmd, args: ["--version"], cwd: abs, env, inheritEnv: false, timeoutMs: 60_000 });
  const version = v.code === 0 ? v.stdout.trim().replace(/^v/, "") || null : null;
  const r = await exec({ cmd, args: ["--format", "json", "--no-fix", "."], cwd: abs, env, inheritEnv: false, timeoutMs });
  if (r.notFound) return done("missing", "node_modules/.bin/eslint could not be executed");
  if (r.timedOut) return done("timeout", `eslint did not finish within ${Math.round(timeoutMs / 1000)} s`, [], version);
  if (r.code !== 0 && r.code !== 1) return done("failed", `eslint exited with ${r.code}: ${tail(r.stderr || r.stdout)}`, [], version);
  let parsed;
  try {
    parsed = normalizeEslint(JSON.parse(r.stdout), { root: abs });
  } catch (err) {
    return done("failed", `eslint output unreadable: ${err.message}`, [], version);
  }
  return done("ok", `${parsed.evidence.length} security findings; ${parsed.ignored} other lint messages not kept`, parsed.evidence, version);
}
