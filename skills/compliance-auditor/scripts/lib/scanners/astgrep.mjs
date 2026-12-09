// ast-grep adapter: the default rule scanner, run through npx with the pinned version.
import fs from "node:fs";
import path from "node:path";
import { runTool } from "../proc.mjs";
import { SKILL_DIR } from "../paths.mjs";
import { DENY_DIRS } from "../files.mjs";
import { EVIDENCE_CATEGORY, CONFIDENCE, evidenceId } from "../schema.mjs";
import { AST_GREP_PACKAGE, AST_GREP_PLATFORMS, AST_GREP_VERSION, INSTALL_HINTS, which } from "../tools.mjs";
import { makeRun, tail, toRelPath, clip, isDir, withTempDir } from "./common.mjs";

export const name = "ast-grep";
export const needsBuild = false;
export const installHint = INSTALL_HINTS["ast-grep"];
export const CONFIG = path.join(SKILL_DIR, "assets", "ast-grep", "sgconfig.yml");

const LANGS = ["python", "typescript", "javascript", "rust"];
const SEVERITY = { error: "high", warning: "medium", info: "info", hint: "info" };

export function appliesTo(profile) {
  return LANGS.some((l) => (profile?.linesByLanguage?.[l] ?? 0) > 0);
}

export async function available() {
  const platform = `${process.platform}-${process.arch}`;
  if (!AST_GREP_PLATFORMS.includes(platform)) {
    return { ok: false, detail: `no prebuilt ast-grep binary for ${platform}` };
  }
  const npx = which("npx");
  if (!npx) return { ok: false, detail: `npx not found on PATH; ${installHint}` };
  return { ok: true, runner: { cmd: npx } };
}

export function scanArgs(root, { offline = false } = {}) {
  const globs = [...DENY_DIRS.map((d) => `!**/${d}/**`), "!**/*.min.js"].flatMap((g) => ["--globs", g]);
  return [
    "--workspaces=false", "--yes", ...(offline ? ["--offline"] : []), "-p", AST_GREP_PACKAGE, "ast-grep",
    "scan", "-c", CONFIG, "--json=stream", "--include-metadata",
    // The repo's .ignore / .gitignore files must not hide code from the audit; vendored and
    // generated dirs are excluded by the globs below and by isExcluded() afterwards.
    "--no-ignore", "dot", "--no-ignore", "vcs",
    ...globs, root,
  ];
}

// Parse `--json=stream` output into Evidence. Throws on output that is not JSONL.
export function normalizeAstGrep(text, { root }) {
  const out = [];
  const lines = String(text).split("\n").filter((l) => l.trim() !== "");
  for (const [i, line] of lines.entries()) {
    let m;
    try { m = JSON.parse(line); } catch { throw new Error(`ast-grep output line ${i + 1} is not JSON: ${clip(line, 120)}`); }
    if (!m || typeof m !== "object" || !m.range?.start || typeof m.file !== "string") {
      throw new Error(`ast-grep output line ${i + 1} is not a match object`);
    }
    const md = m.metadata ?? {};
    const check = typeof md.check === "string" ? md.check : null;
    if (!check || !EVIDENCE_CATEGORY.includes(md.category)) continue; // not one of our rules
    const rel = toRelPath(root, m.file);
    if (!rel) continue;
    const startLine = m.range.start.line + 1;
    const endLine = Math.max(startLine, (m.range.end?.line ?? m.range.start.line) + 1);
    const location = { path: rel, startLine, endLine };
    out.push({
      id: evidenceId({ tool: name, ruleId: check, path: rel, startLine }),
      tool: name,
      ruleId: check,
      category: md.category,
      location,
      message: String(m.message ?? m.ruleId ?? check),
      snippet: clip(m.lines ?? m.text ?? null),
      severity: SEVERITY[m.severity] ?? "info",
      confidence: CONFIDENCE.includes(md.confidence) ? md.confidence : "medium",
      provenance: "scanner",
    });
  }
  return out;
}

const MAX_LISTED_ROUTES = 40;

// Absence findings inferred from what the rules saw (no rule can match a missing thing).
export function deriveAbsence(evidence) {
  return [...deriveNoErasure(evidence), ...deriveNoGpc(evidence), ...deriveNoAiDisclosure(evidence)];
}

// Infer "no erasure endpoint". Only when routes were found (so the routing style is
// understood), PII fields exist, and no DELETE route matched.
function deriveNoErasure(evidence) {
  const of = (id) => evidence.filter((e) => e.ruleId === id);
  const routes = of("route-inventory");
  if (of("delete-route").length > 0 || routes.length === 0 || of("pii-field").length === 0) return [];
  const listed = routes.slice(0, MAX_LISTED_ROUTES).map((e) => {
    const where = e.location ? `${e.location.path}:${e.location.startLine}` : "?";
    return `${where} ${String(e.message).replace(/^HTTP route\s*/, "")}`.trim();
  });
  const more = routes.length > MAX_LISTED_ROUTES ? `; and ${routes.length - MAX_LISTED_ROUTES} more` : "";
  const ruleId = "no-erasure-endpoint";
  return [{
    id: evidenceId({ tool: name, ruleId, path: "", startLine: 0 }),
    tool: name,
    ruleId,
    category: "data_subject_rights",
    location: null,
    message: `Heuristic inference: no DELETE route for a user/account resource among ${routes.length} HTTP routes found by pattern rules, while PII fields exist. Routes may be mounted under a prefix, registered dynamically or handled by another service, so confirm by review. Routes: ${listed.join("; ")}${more}`,
    snippet: null,
    severity: "medium",
    confidence: "medium",
    provenance: "scanner",
  }];
}

// Trackers found but nothing reads Sec-GPC / navigator.globalPrivacyControl.
function deriveNoGpc(evidence) {
  const trackers = evidence.filter((e) => e.ruleId === "tracker-sdk");
  if (trackers.length === 0 || evidence.some((e) => e.ruleId === "gpc-signal")) return [];
  const listed = trackers.slice(0, MAX_LISTED_ROUTES).map((e) => (e.location ? `${e.location.path}:${e.location.startLine}` : "?"));
  const more = trackers.length > MAX_LISTED_ROUTES ? `; and ${trackers.length - MAX_LISTED_ROUTES} more` : "";
  const ruleId = "tracker-without-gpc";
  return [{
    id: evidenceId({ tool: name, ruleId, path: "", startLine: 0 }),
    tool: name,
    ruleId,
    category: "consent",
    location: null,
    message: `Heuristic inference: ${trackers.length} advertising/analytics SDK or tag reference(s) found, but no code reads the Sec-GPC header or navigator.globalPrivacyControl. A consent-management platform configured outside the repository may honor the signal, so confirm by review. Trackers: ${listed.join("; ")}${more}`,
    snippet: null,
    severity: "medium",
    confidence: "low",
    provenance: "scanner",
  }];
}

// AI SDK calls found but no text tells users they deal with AI or marks content as AI-generated.
function deriveNoAiDisclosure(evidence) {
  const calls = evidence.filter((e) => e.ruleId === "ai-sdk");
  if (calls.length === 0 || evidence.some((e) => e.ruleId === "ai-disclosure")) return [];
  const listed = calls.slice(0, MAX_LISTED_ROUTES).map((e) => (e.location ? `${e.location.path}:${e.location.startLine}` : "?"));
  const more = calls.length > MAX_LISTED_ROUTES ? `; and ${calls.length - MAX_LISTED_ROUTES} more` : "";
  const ruleId = "ai-without-disclosure";
  return [{
    id: evidenceId({ tool: name, ruleId, path: "", startLine: 0 }),
    tool: name,
    ruleId,
    category: "ai_systems",
    location: null,
    message: `Heuristic inference: ${calls.length} AI model SDK or inference API reference(s) found, but no code text tells users they are dealing with AI or marks content as AI-generated. The disclosure may live in HTML templates, translation files or a CMS that are not scanned, and AI used only internally may need none, so confirm by review. AI SDKs: ${listed.join("; ")}${more}`,
    snippet: null,
    severity: "medium",
    confidence: "low",
    provenance: "scanner",
  }];
}

export async function run({ root, work, timeoutMs = 600_000, offline = false, exec = runTool, runner }) {
  const done = (status, detail, evidence = []) =>
    ({ run: makeRun(name, status, { version: AST_GREP_VERSION, detail, evidenceCount: evidence.length }), evidence });

  // ast-grep exits 0 on a nonexistent path, so check first.
  if (!isDir(root)) return done("failed", `scan path does not exist or is not a directory: ${root}`);

  // npx must not run from inside the audited repo or --out (which may sit in the repo): npm
  // walks up from its cwd and would prefer a package, workspace or .npmrc found there over the
  // pinned one. Run it from a fresh temp dir outside the repo with its own package.json.
  const cmd = runner?.cmd ?? which("npx") ?? "npx";
  let r;
  try {
    r = await withTempDir(root, (cwd) => {
      fs.writeFileSync(path.join(cwd, "package.json"), '{"name":"compliance-auditor-npx","private":true}\n');
      return exec({
        cmd, args: scanArgs(path.resolve(root), { offline }), cwd, timeoutMs,
        env: { npm_config_update_notifier: "false", npm_config_fund: "false", npm_config_audit: "false" },
      });
    });
  } catch (err) {
    return done("failed", err.message);
  }
  if (r.notFound) return done("missing", `npx not found; ${installHint}`);
  if (r.timedOut) return done("timeout", `ast-grep did not finish within ${Math.round(timeoutMs / 1000)} s`);
  if (/\bENOTCACHED\b/.test(r.stderr)) {
    return done("missing", `@ast-grep/cli ${AST_GREP_VERSION} is not in the npx cache and --offline is set`);
  }
  // Exit 1 means an error-severity match, unless npm itself failed (no output at all).
  const matchedErrors = /error\(s\) found in code/.test(r.stderr) || r.stdout.trim() !== "";
  if (!(r.code === 0 || (r.code === 1 && matchedErrors))) {
    return done("failed", `ast-grep exited with ${r.code}: ${tail(r.stderr)}`);
  }
  let evidence;
  try {
    evidence = normalizeAstGrep(r.stdout, { root: path.resolve(root) });
  } catch (err) {
    return done("failed", err.message);
  }
  evidence = [...evidence, ...deriveAbsence(evidence)];
  return done("ok", `${evidence.length} matches from ${AST_GREP_PACKAGE}`, evidence);
}
