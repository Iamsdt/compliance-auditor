// Runs the scanners against a repository and writes the evidence for later steps.
// Usage: node scan.mjs (PATH | --repo URL) --out DIR [--allow-build] [--offline] [--list]
// Writes DIR/.work/profile.json, DIR/.work/evidence.json and DIR/.work/runs.json, and removes
// any DIR/.work/findings.*.json left from an earlier scan (they describe the old evidence).
// Never writes into the audited repo; --allow-build tools run only with the user's consent.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { detectProject } from "./detect.mjs";
import { validateEvidence, validateProfile, validateScannerRun } from "./lib/schema.mjs";
import { runTool } from "./lib/proc.mjs";
import { which } from "./lib/tools.mjs";
import { SCANNERS } from "./lib/scanners/index.mjs";
import { makeRun, scrubSecrets } from "./lib/scanners/common.mjs";
import { OutDirError, prepareOutDir, ensureSubdir, writeFileSafe } from "./lib/outdir.mjs";
import { isMain, platformCheck } from "./lib/main.mjs";

const USAGE = "Usage: node scan.mjs (PATH | --repo URL) --out DIR [--allow-build] [--offline] [--list]";
const GRACE_MS = 5_000;

class UsageError extends Error {}

const FINDINGS_FILE = /^findings\.[a-z0-9]+\.json$/;

// A rescan into an OUT that already holds findings for several frameworks would leave those
// findings in place, and report.mjs would render them with the new profile and runs. Remove them
// so every framework must be assessed again. Judgments files stay: they are the agent's work,
// and assess.mjs validates them against the new evidence.
export function removeStaleFindings(workDir) {
  const removed = [];
  for (const e of fs.readdirSync(workDir, { withFileTypes: true })) {
    if (!e.isFile() || !FINDINGS_FILE.test(e.name)) continue;
    fs.unlinkSync(path.join(workDir, e.name));
    removed.push(e.name);
  }
  return removed.sort();
}

// Run every applicable scanner; never throws for a scanner problem. Each scanner's run detail
// is passed through the secret scrub (stderr tails can quote source lines).
export async function runScanners({
  root, profile, work, allowBuild = false, offline = false, timeoutMs = 600_000, scanners = SCANNERS,
}) {
  fs.mkdirSync(work, { recursive: true });
  const runs = [];
  const evidence = [];
  for (const s of scanners) {
    const consent = s.needsBuild ? (allowBuild ? "user_approved" : "declined") : "not_needed";
    let applies;
    try { applies = s.appliesTo(profile); } catch { applies = false; }
    if (!applies) {
      runs.push(makeRun(s.name, "skipped", { detail: "not applicable to this project", consent: "not_needed" }));
      continue;
    }
    if (s.needsBuild && !allowBuild) {
      runs.push(makeRun(s.name, "skipped", {
        detail: "runs the project's own code or config; needs the user's consent (--allow-build)", consent,
      }));
      continue;
    }
    let result;
    try {
      const avail = await withTimeout(Promise.resolve(s.available({ root, offline })), 60_000, "availability check");
      if (!avail?.ok) {
        runs.push(makeRun(s.name, "missing", { detail: avail?.detail ?? s.installHint ?? "not available", consent }));
        continue;
      }
      const work_ = ensureSubdir(work, "scanners", s.name);
      result = await withTimeout(
        s.run({ root, work: work_, timeoutMs, offline, runner: avail.runner }),
        timeoutMs + GRACE_MS, s.name,
      );
    } catch (err) {
      const timedOut = err instanceof TimeoutError;
      runs.push(makeRun(s.name, timedOut ? "timeout" : "failed", {
        detail: timedOut ? `no result within ${Math.round(timeoutMs / 1000)} s` : `scanner crashed: ${err?.message ?? err}`,
        consent,
      }));
      continue;
    }
    const kept = [];
    let invalid = 0;
    for (const e of result?.evidence ?? []) {
      if (validateEvidence(e).length === 0) kept.push(e); else invalid++;
    }
    const run = { ...makeRun(s.name, "failed", { consent }), ...(result?.run ?? {}), consent, evidenceCount: kept.length };
    if (invalid) run.detail = `${run.detail ? run.detail + "; " : ""}${invalid} malformed evidence items dropped`;
    const errors = validateScannerRun(run);
    if (errors.length) {
      runs.push(makeRun(s.name, "failed", { detail: `scanner returned an invalid run record: ${errors.join(", ")}`, consent }));
      continue;
    }
    run.detail = scrubSecrets(run.detail).text;
    runs.push(run);
    evidence.push(...kept);
  }
  return { runs, evidence: protectSecrets(dedupe(evidence), runs) };
}

class TimeoutError extends Error {}

function withTimeout(promise, ms, what) {
  let timer;
  const t = new Promise((_, reject) => { timer = setTimeout(() => reject(new TimeoutError(`${what} timed out`)), ms); });
  return Promise.race([promise, t]).finally(() => clearTimeout(timer));
}

function dedupe(evidence) {
  const seen = new Set();
  return evidence.filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
}

const REDACTED_SNIPPET = "[redacted: this range contains a possible secret]";

// Keep secrets out of evidence.json:
// 1. evidence from other tools that overlaps a gitleaks finding loses its snippet and message
//    (also where a location-less message such as no-erasure-endpoint quotes that message);
// 2. a built-in pattern scrub runs over every snippet and message. It is the only protection
//    when gitleaks did not run, which the gitleaks run's detail then says.
function protectSecrets(evidence, runs) {
  const leaks = evidence.filter((e) => e.tool === "gitleaks" && e.category === "credentials" && e.location);
  const overlaps = (e) => e.location && leaks.some((s) => s.location.path === e.location.path &&
    s.location.startLine <= e.location.endLine && e.location.startLine <= s.location.endLine);
  const hidden = [];
  let out = evidence.map((e) => {
    if (e.tool === "gitleaks" || !overlaps(e)) return e;
    hidden.push(e.message, e.message.replace(/^HTTP route\s*/, ""));
    return {
      ...e,
      snippet: e.snippet == null ? null : REDACTED_SNIPPET,
      message: `${e.ruleId} match on a line with a possible secret; text redacted`,
    };
  });
  const quoted = hidden.filter((h) => h.length >= 3);
  if (quoted.length) {
    out = out.map((e) => (e.location ? e : { ...e, message: quoted.reduce((m, h) => m.split(h).join("[redacted]"), e.message) }));
  }
  let count = 0;
  out = out.map((e) => {
    const m = scrubSecrets(e.message);
    const sn = scrubSecrets(e.snippet);
    count += m.count + sn.count;
    return m.count || sn.count ? { ...e, message: m.text, snippet: sn.text } : e;
  });
  const gl = runs.find((r) => r.name === "gitleaks");
  if (gl && gl.status !== "ok") {
    gl.detail = `${gl.detail ? gl.detail + "; " : ""}fallback secret-pattern scrub applied to evidence text instead (${count} replacements)`;
  }
  return out;
}

// Remove terminal control characters (keep newline and tab) from anything printed.
const clean = (s) => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "");
const say = (s) => console.log(clean(s));
const warn = (s) => console.error(clean(s));

function parseArgs(argv) {
  const opts = { path: null, repo: null, out: null, allowBuild: false, offline: false, list: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--allow-build") opts.allowBuild = true;
    else if (a === "--offline") opts.offline = true;
    else if (a === "--list") opts.list = true;
    else if (a === "--out" || a === "--repo") {
      const v = argv[++i];
      if (v === undefined || v === "") throw new UsageError(`${a} needs a value`);
      opts[a.slice(2)] = v;
    } else if (a.startsWith("-")) throw new UsageError(`unknown option ${a}; valid: --repo, --out, --allow-build, --offline, --list`);
    else if (opts.path) throw new UsageError(`more than one PATH given: ${opts.path}, ${a}`);
    else opts.path = a;
  }
  if (opts.list) return opts;
  if (opts.path && opts.repo) throw new UsageError("give either PATH or --repo URL, not both");
  if (!opts.path && !opts.repo) throw new UsageError("PATH or --repo URL is required");
  if (!opts.out) throw new UsageError("--out DIR is required");
  if (opts.repo && opts.offline) throw new UsageError("--repo needs the network; it cannot be combined with --offline");
  if (opts.repo && !/^(https:\/\/|ssh:\/\/|git@[\w.-]+:|file:\/\/)/.test(opts.repo)) {
    throw new UsageError(`unsupported repository URL: ${opts.repo}; use https://, ssh://, git@host: or file://`);
  }
  if (opts.path && !isDirectory(opts.path)) throw new UsageError(`not a directory: ${opts.path}`);
  return opts;
}

function isDirectory(p) {
  try { return fs.statSync(p).isDirectory(); } catch { return false; }
}

async function listScanners(root) {
  const lines = ["Scanners (state, install hint):"];
  for (const s of SCANNERS) {
    let state;
    if (s.needsBuild) state = "needs-consent";
    else {
      const a = await s.available({ root });
      state = a.ok ? "available" : "missing";
    }
    lines.push(`  ${s.name.padEnd(10)} ${state.padEnd(14)} ${s.installHint ?? ""}`);
  }
  lines.push("needs-consent tools run the project's own code; pass --allow-build only after the user agrees.");
  return lines.join("\n");
}

async function cloneRepo(url, dest) {
  const git = which("git");
  if (!git) throw new UsageError("git is not on PATH; --repo needs git");
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  // cwd is a fresh temp dir: git must not discover (and read the config of) an enclosing repo.
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "ca-"));
  const r = await runTool({
    cmd: git,
    args: ["-c", "protocol.ext.allow=never", "clone", "--depth", "1", "--no-recurse-submodules", "--", url, dest],
    cwd,
    env: {
      GIT_TERMINAL_PROMPT: "0", GIT_LFS_SKIP_SMUDGE: "1", GIT_ALLOW_PROTOCOL: "https:ssh:git:file",
    },
    timeoutMs: 600_000,
  }).finally(() => fs.rmSync(cwd, { recursive: true, force: true }));
  if (r.code !== 0) throw new Error(`git clone failed (${r.timedOut ? "timeout" : `exit ${r.code}`}): ${r.stderr.trim().slice(-500)}`);
}

function summary({ profile, runs, evidence, workDir }) {
  const lines = [];
  const langs = Object.entries(profile.linesByLanguage).map(([l, n]) => `${l} (${n} lines)`).join(", ") || "none detected";
  lines.push(`Scanned ${profile.root}`);
  lines.push(`Lines by language: ${langs}`);
  if (profile.frameworks.length) lines.push(`Frameworks: ${profile.frameworks.join(", ")}`);
  lines.push("", "Scanner     Status    Evidence  Detail");
  for (const r of runs) {
    const flat = r.detail.replace(/\s+/g, " ").trim();
    const detail = flat.length > 70 ? flat.slice(0, 69) + "…" : flat;
    lines.push(`${r.name.padEnd(11)} ${r.status.padEnd(9)} ${String(r.evidenceCount).padStart(8)}  ${detail}`);
  }
  const byRule = {};
  for (const e of evidence) byRule[e.ruleId] = (byRule[e.ruleId] ?? 0) + 1;
  lines.push("", `Evidence: ${evidence.length} items` + (evidence.length ? ` (${Object.entries(byRule).map(([k, n]) => `${k} ${n}`).join(", ")})` : ""));
  const limited = runs.filter((r) => !["ok", "skipped"].includes(r.status) || r.consent === "declined");
  if (limited.length) lines.push(`Limitations: ${limited.map((r) => `${r.name} ${r.status}`).join(", ")}`);
  lines.push(`Wrote ${path.join(workDir, "profile.json")}, evidence.json, runs.json`);
  return lines.join("\n");
}

export async function main(argv) {
  const unsupported = platformCheck();
  if (unsupported !== null) return unsupported;
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      warn(`${err.message}\n${USAGE}`);
      return 2;
    }
    throw err;
  }
  if (opts.list) {
    say(await listScanners(opts.path ? path.resolve(opts.path) : undefined));
    return 0;
  }

  const out = path.resolve(opts.out);
  let root;
  let workDir;
  let profile;
  try {
    if (opts.repo) {
      ({ work: workDir } = prepareOutDir(out, { checkWorkEntries: true }));
      root = path.join(workDir, "repo");
      try {
        await cloneRepo(opts.repo, root);
      } catch (err) {
        warn(err.message);
        return err instanceof UsageError ? 2 : 3;
      }
      profile = detectProject(root);
    } else {
      root = path.resolve(opts.path);
      // Detect first and leave --out out of the dirty check, so the tool's own files never
      // make the tree look dirty.
      profile = detectProject(root, { exclude: [out] });
      ({ work: workDir } = prepareOutDir(out, { root, checkWorkEntries: true }));
      const realOut = fs.realpathSync(out);
      const realRoot = fs.realpathSync(root);
      if (realOut === realRoot || realOut.startsWith(realRoot + path.sep)) {
        warn(`warning: --out ${out} is inside the audited repository; reports and work files will be written there`);
      }
    }
  } catch (err) {
    if (err instanceof OutDirError) {
      warn(err.message);
      return 2;
    }
    throw err;
  }

  const perrors = validateProfile(profile);
  if (perrors.length) {
    warn(`internal error: invalid profile\n${perrors.join("\n")}`);
    return 3;
  }
  const { runs, evidence } = await runScanners({
    root, profile, work: ensureSubdir(workDir, "scan"), allowBuild: opts.allowBuild, offline: opts.offline,
  });
  const write = (name, data) => writeFileSafe(workDir, name, JSON.stringify(data, null, 2) + "\n");
  const stale = removeStaleFindings(workDir);
  write("profile.json", profile);
  write("evidence.json", evidence);
  write("runs.json", runs);
  say(summary({ profile, runs, evidence, workDir }));
  if (stale.length) say(`Removed findings from the earlier scan: ${stale.join(", ")} (rerun assess.mjs for each framework)`);
  return 0;
}

if (isMain(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (err) => { warn(`internal error: ${err?.stack ?? err}`); process.exitCode = 3; },
  );
}
