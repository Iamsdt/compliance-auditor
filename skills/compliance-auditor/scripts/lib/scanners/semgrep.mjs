// Semgrep adapter (optional, experimental): taint rules that upgrade the pii-log check.
// Runner order: `semgrep` on PATH, else `uvx` with the pinned version, else docker.
// Semgrep runs git inside a git repo (git ls-files), and git would obey the audited repo's
// .git/config (core.fsmonitor, filters: programs the repo names). So git is cut off:
// --no-git-ignore makes Semgrep walk the tree itself, and gitIsolationEnv() points GIT_DIR at
// a directory that does not exist, so any git call Semgrep still makes finds no repository.
import path from "node:path";
import { runTool } from "../proc.mjs";
import { SKILL_DIR } from "../paths.mjs";
import { EVIDENCE_CATEGORY, CONFIDENCE } from "../schema.mjs";
import { INSTALL_HINTS, SEMGREP_IMAGE, SEMGREP_VERSION, which } from "../tools.mjs";
import { gitIsolationEnv } from "../git.mjs";
import { makeRun, tail, toRelPath, readSnippet, evidence as mkEvidence, isDir, withTempDir } from "./common.mjs";

export const name = "semgrep";
export const needsBuild = false;
export const installHint = INSTALL_HINTS.semgrep;
export const RULES = path.join(SKILL_DIR, "assets", "semgrep-rules");

const LANGS = ["python", "typescript", "javascript"];
const SEVERITY = { ERROR: "high", WARNING: "medium", INFO: "info" };
const COMMON = ["--json", "--metrics=off", "--disable-version-check", "--disable-nosem", "--no-git-ignore"];
// GIT_DIR inside the container: a path that does not exist there.
const DOCKER_GIT_ENV = ["-e", "GIT_DIR=/nonexistent-git-dir", "-e", "GIT_CONFIG_NOSYSTEM=1", "-e", "GIT_CONFIG_GLOBAL=/dev/null"];

export function appliesTo(profile) {
  return LANGS.some((l) => (profile?.linesByLanguage?.[l] ?? 0) > 0);
}

export async function available() {
  const local = which("semgrep");
  if (local) return { ok: true, runner: { kind: "local", cmd: local } };
  const uvx = which("uvx");
  if (uvx) return { ok: true, runner: { kind: "uvx", cmd: uvx } };
  const docker = which("docker");
  if (docker) return { ok: true, runner: { kind: "docker", cmd: docker } };
  return { ok: false, detail: `no semgrep, uvx or docker on PATH; ${installHint}` };
}

export function command(runner, root, { offline = false } = {}) {
  switch (runner.kind) {
    case "local":
      return { cmd: runner.cmd, args: ["scan", "--config", RULES, ...COMMON, root], prefix: null };
    case "uvx":
      return {
        cmd: runner.cmd,
        args: [...(offline ? ["--offline"] : []), "--from", `semgrep==${SEMGREP_VERSION}`, "semgrep", "scan", "--config", RULES, ...COMMON, root],
        prefix: null,
      };
    case "docker":
      return {
        cmd: runner.cmd,
        args: [
          "run", "--rm", "--network", "none", ...(offline ? ["--pull", "never"] : []), ...DOCKER_GIT_ENV,
          "-v", `${root}:/src:ro`, "-v", `${RULES}:/rules:ro`,
          SEMGREP_IMAGE, "semgrep", "scan", "--config", "/rules", ...COMMON, "/src",
        ],
        prefix: "/src",
      };
    default:
      throw new Error(`unknown semgrep runner ${runner.kind}`);
  }
}

// Semgrep --json report -> {evidence, dropped, errors}. Throws on a malformed report.
export function normalizeSemgrep(report, { root, pathPrefix = null }) {
  if (!report || typeof report !== "object" || !Array.isArray(report.results)) {
    throw new Error("semgrep output has no results array");
  }
  const evidence = [];
  let dropped = 0;
  for (const r of report.results) {
    const md = r?.extra?.metadata ?? {};
    const rel = toRelPath(root, r?.path, { prefix: pathPrefix });
    if (typeof md.check !== "string" || !EVIDENCE_CATEGORY.includes(md.category) || !rel || !r.start?.line) {
      dropped++;
      continue;
    }
    const startLine = r.start.line;
    const endLine = Math.max(startLine, r.end?.line ?? startLine);
    const lines = r.extra.lines;
    const snippet = typeof lines === "string" && lines !== "requires login" ? lines : readSnippet(root, rel, startLine, endLine);
    evidence.push(mkEvidence({
      tool: name, ruleId: md.check, category: md.category,
      location: { path: rel, startLine, endLine },
      message: r.extra.message ?? r.check_id, snippet,
      severity: SEVERITY[r.extra.severity] ?? "info",
      confidence: CONFIDENCE.includes(md.confidence) ? md.confidence : "medium",
    }));
  }
  return { evidence, dropped, errors: Array.isArray(report.errors) ? report.errors.length : 0, version: report.version ?? null };
}

// {env, unsetEnv} for runTool: git isolation (GIT_DIR names cwd/no-git, which never exists),
// and every other inherited GIT_* variable (a caller's GIT_CONFIG_PARAMETERS, say) dropped.
export function semgrepEnv(cwd) {
  const env = { SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0", ...gitIsolationEnv(path.join(cwd, "no-git")) };
  const unsetEnv = Object.keys(process.env).filter((k) => /^GIT_/i.test(k) && !Object.hasOwn(env, k));
  return { env, unsetEnv };
}

// First error message from a JSON report on stdout, else the end of stderr.
function failureText(r) {
  try {
    const msg = JSON.parse(r.stdout)?.errors?.[0]?.message;
    if (typeof msg === "string" && msg.trim()) return tail(msg.trim().split("\n")[0], 300);
  } catch { /* not JSON */ }
  return tail(r.stderr || r.stdout);
}

export async function run({ root, timeoutMs = 600_000, offline = false, exec = runTool, runner }) {
  const done = (status, detail, evidence = [], version = null) =>
    ({ run: makeRun(name, status, { version, detail, evidenceCount: evidence.length }), evidence });
  if (!isDir(root)) return done("failed", `scan path is not a directory: ${root}`);
  runner ??= (await available()).runner;
  if (!runner) return done("missing", installHint);

  const abs = path.resolve(root);
  const { cmd, args, prefix } = command(runner, abs, { offline });
  let r;
  try {
    r = await withTempDir(abs, (cwd) =>
      exec({ cmd, args, cwd, timeoutMs, ...semgrepEnv(cwd) }));
  } catch (err) {
    return done("failed", err.message);
  }
  if (r.notFound) return done("missing", installHint);
  if (r.timedOut) return done("timeout", `semgrep (${runner.kind}) did not finish within ${Math.round(timeoutMs / 1000)} s`);
  if (r.code !== 0 && r.code !== 1) return done("failed", `semgrep (${runner.kind}) exited with ${r.code}: ${failureText(r)}`);
  let parsed;
  try {
    parsed = normalizeSemgrep(JSON.parse(r.stdout), { root: abs, pathPrefix: prefix });
  } catch (err) {
    return done("failed", `semgrep output unreadable: ${err.message}`);
  }
  const notes = [
    `${parsed.evidence.length} findings via ${runner.kind}`,
    "experimental; git is disabled for Semgrep (it walks the tree and honours the repo's .semgrepignore); nosemgrep comments are disabled",
  ];
  if (parsed.errors) notes.push(`${parsed.errors} semgrep errors (some files may be unscanned)`);
  return done("ok", notes.join("; "), parsed.evidence, parsed.version);
}
