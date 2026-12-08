// JS lockfile audit: `npm audit --package-lock-only` on a copy of each package-lock.json.
// Never installs. The copy keeps the repo's .npmrc (registry, cache, scripts) out of play
// and guarantees npm writes nothing into the audited repo.
import fs from "node:fs";
import path from "node:path";
import { runTool } from "../proc.mjs";
import { DENY_DIRS } from "../files.mjs";
import { INSTALL_HINTS, which } from "../tools.mjs";
import { makeRun, tail, evidence as mkEvidence, isDir, clip, withTempDir } from "./common.mjs";

export const name = "npm-audit";
export const needsBuild = false;
export const installHint = INSTALL_HINTS["npm-audit"];

const JS_MANAGERS = ["npm", "pnpm", "yarn"];
const SEVERITY = { critical: "critical", high: "high", moderate: "medium", low: "low", info: "info" };
const LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];
const MAX_DEPTH = 6;

export function appliesTo(profile) {
  return JS_MANAGERS.some((m) => profile?.packageManagers?.includes(m));
}

export async function available() {
  const cmd = which("npm");
  return cmd ? { ok: true, runner: { cmd } } : { ok: false, detail: `npm not found on PATH; ${installHint}` };
}

// Repo-relative paths of JS lockfiles, skipping vendored dirs and symlinks.
export function findLockfiles(root) {
  const found = [];
  const walk = (rel, depth) => {
    let entries;
    try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (depth < MAX_DEPTH && !DENY_DIRS.includes(e.name) && !e.name.startsWith(".")) walk(r, depth + 1);
      } else if (e.isFile() && LOCKS.includes(e.name)) {
        found.push(r);
      }
    }
  };
  walk("", 0);
  return found.sort();
}

function lineOf(lockText, needle) {
  const i = lockText.split("\n").findIndex((l) => l.includes(needle));
  return i < 0 ? null : i + 1;
}

// npm audit --json (v7+ report) -> Evidence[]. Throws on an npm error report.
export function normalizeNpmAudit(report, { lockRel, lockText }) {
  if (report?.error) throw new Error(`npm audit error ${report.error.code ?? ""}: ${report.error.summary ?? ""}`.trim());
  if (!report || typeof report.vulnerabilities !== "object" || report.vulnerabilities === null) {
    throw new Error("npm audit output has no vulnerabilities object");
  }
  const out = [];
  for (const [pkg, v] of Object.entries(report.vulnerabilities)) {
    const advisories = (v.via ?? []).filter((x) => x && typeof x === "object");
    const through = (v.via ?? []).filter((x) => typeof x === "string");
    const ids = advisories.map((a) => String(a.url ?? "").match(/GHSA-[\w-]+/)?.[0] ?? a.source).filter(Boolean);
    const parts = advisories.map((a, i) => `${ids[i] ?? "advisory"} ${a.title ?? ""}`.trim());
    if (through.length) parts.push(`vulnerable through ${through.join(", ")}`);
    const node = (v.nodes ?? [])[0] ?? `node_modules/${pkg}`;
    const line = lineOf(lockText, `"${node}"`);
    out.push(mkEvidence({
      tool: name, ruleId: "vulnerable-dependency", category: "dependencies",
      location: line ? { path: lockRel, startLine: line, endLine: line } : null,
      message: clip(`${pkg} ${v.range ?? ""} (${v.severity}${v.isDirect ? ", direct" : ""}): ${parts.join("; ")}`, 1500),
      snippet: line ? lockText.split("\n")[line - 1].trim() : null,
      severity: SEVERITY[v.severity] ?? "info",
      confidence: "high",
    }));
  }
  return out;
}

export async function run({ root, timeoutMs = 600_000, offline = false, exec = runTool, runner }) {
  const done = (status, detail, evidence = [], version = null) =>
    ({ run: makeRun(name, status, { version, detail, evidenceCount: evidence.length }), evidence });
  if (offline) return done("skipped", "--offline: lockfile audit needs the npm advisory service");
  if (!isDir(root)) return done("failed", `scan path is not a directory: ${root}`);
  const locks = findLockfiles(root);
  const npmLocks = locks.filter((l) => /(^|\/)(package-lock|npm-shrinkwrap)\.json$/.test(l));
  if (npmLocks.length === 0) {
    return done("skipped", locks.length ? `M2: pnpm/yarn lockfiles are not audited yet (${locks.join(", ")})` : "no JS lockfile found");
  }
  const cmd = runner?.cmd ?? which("npm");
  if (!cmd) return done("missing", installHint);

  // npm runs only in fresh temp dirs outside the repo and --out: npm walks up from its cwd
  // for package.json/.npmrc/workspaces, and --out may sit inside the audited repo.
  const NPM_ENV = { npm_config_update_notifier: "false", npm_config_fund: "false" };
  let version = null;
  const evidence = [];
  const problems = [];
  try {
    const v = await withTempDir(root, (cwd) => exec({ cmd, args: ["--version"], cwd, env: NPM_ENV, timeoutMs: 30_000 }));
    if (v.notFound) return done("missing", installHint);
    version = v.code === 0 ? v.stdout.trim() || null : null;

    for (const lockRel of npmLocks) {
      const lockText = fs.readFileSync(path.join(root, lockRel), "utf8");
      const pkgJson = path.join(root, path.posix.dirname(lockRel), "package.json");
      const pkgIsFile = fs.lstatSync(pkgJson, { throwIfNoEntry: false })?.isFile() ?? false; // no symlinks
      const r = await withTempDir(root, (dir) => {
        fs.writeFileSync(path.join(dir, "package-lock.json"), lockText);
        fs.writeFileSync(path.join(dir, "package.json"), pkgIsFile ? fs.readFileSync(pkgJson) : "{}\n");
        return exec({
          cmd, args: ["audit", "--package-lock-only", "--json", "--workspaces=false"], cwd: dir, timeoutMs, env: NPM_ENV,
        });
      });
      if (r.notFound) return done("missing", installHint);
      if (r.timedOut) return done("timeout", `npm audit did not finish within ${Math.round(timeoutMs / 1000)} s`, [], version);
      try {
        evidence.push(...normalizeNpmAudit(JSON.parse(r.stdout), { lockRel, lockText }));
      } catch (err) {
        problems.push(`${lockRel}: ${err.message}${r.stderr ? ` (${tail(r.stderr, 200)})` : ""}`);
      }
    }
  } catch (err) {
    return done("failed", err.message, [], version);
  }
  if (problems.length === npmLocks.length) return done("failed", problems.join("; "), [], version);
  const detail = [`${evidence.length} vulnerable packages in ${npmLocks.join(", ")}`, ...problems.map((p) => `failed: ${p}`)];
  const others = locks.filter((l) => !npmLocks.includes(l));
  if (others.length) detail.push(`M2: not audited: ${others.join(", ")}`);
  return done(problems.length ? "failed" : "ok", detail.join("; "), evidence, version);
}
