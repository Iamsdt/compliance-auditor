// gitleaks adapter: hard-coded secrets in the working tree. Secrets are never copied.
import fs from "node:fs";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { runTool } from "../proc.mjs";
import { INSTALL_HINTS, which } from "../tools.mjs";
import { SKILL_DIR } from "../paths.mjs";
import { listSourceFiles } from "../files.mjs";
import { gitIsolationEnv } from "../git.mjs";
import { makeRun, tail, toRelPath, evidence as mkEvidence, isDir, withTempDir } from "./common.mjs";

export const name = "gitleaks";
export const needsBuild = false;
export const installHint = INSTALL_HINTS.gitleaks;
export const CONFIG = path.join(SKILL_DIR, "assets", "gitleaks.toml");

export function appliesTo() {
  return true;
}

export async function available() {
  const cmd = which("gitleaks");
  return cmd ? { ok: true, runner: { cmd } } : { ok: false, detail: `gitleaks not found on PATH; ${installHint}` };
}

function scrub(text, secret) {
  let s = String(text ?? "");
  if (typeof secret === "string" && secret.length >= 4 && secret !== "REDACTED") s = s.split(secret).join("REDACTED");
  return s;
}

// gitleaks JSON report (array) -> Evidence[]. Never includes Secret or Match.
export function normalizeGitleaks(report, { root }) {
  if (!Array.isArray(report)) throw new Error("gitleaks report is not an array");
  const out = [];
  for (const f of report) {
    const rel = toRelPath(root, f?.File);
    if (!rel || !Number.isInteger(f.StartLine) || f.StartLine < 1) continue;
    const startLine = f.StartLine;
    const endLine = Math.max(startLine, Number.isInteger(f.EndLine) ? f.EndLine : startLine);
    const ruleId = /^[\w.-]+$/.test(f.RuleID ?? "") ? f.RuleID : "secret";
    out.push(mkEvidence({
      tool: name, ruleId, category: "credentials",
      location: { path: rel, startLine, endLine },
      message: scrub(`Possible hard-coded secret (${ruleId}): ${f.Description ?? ""}`.trim(), f.Secret) + " Value redacted.",
      snippet: null,
      severity: "high",
      confidence: "medium",
    }));
  }
  return out;
}

// File part of a .gitleaksignore fingerprint: "file:rule:line" or "commit:file:rule:line".
function fingerprintFile(entry) {
  const parts = entry.split(":");
  if (parts.length < 3) return entry;
  let file = parts.slice(0, -2).join(":");
  if (/^[0-9a-f]{7,40}:/.test(file)) file = file.slice(file.indexOf(":") + 1);
  return file;
}

// gitleaks always loads {source}/.gitleaksignore (it cannot be disabled). The scan runs through
// a random source path, so fingerprints keyed to the repo's real path should not match, but the
// file is still reported so a human can review what it tries to hide.
export function gitleaksIgnoreNotes(root) {
  const file = path.join(root, ".gitleaksignore");
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!st) return [];
  if (!st.isFile() || st.size > 1024 * 1024) return ["repo has a .gitleaksignore that is not a regular file; review it by hand"];
  const realRoot = fs.realpathSync(root);
  const entries = fs.readFileSync(file, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const suspicious = entries.filter((e) => {
    const f = fingerprintFile(e);
    if (path.isAbsolute(f) || /^[A-Za-z]:[\\/]/.test(f)) return true;
    try { return fs.existsSync(path.join(realRoot, f)); } catch { return false; }
  });
  const shown = suspicious.slice(0, 10).join(", ") + (suspicious.length > 10 ? ` and ${suspicious.length - 10} more` : "");
  return [
    `repo .gitleaksignore has ${entries.length} entries; gitleaks honours this file and it cannot be fully disabled` +
    (suspicious.length ? `; possible suppressions, review by hand: ${shown}` : ""),
  ];
}

// Inline `gitleaks:allow` comments cannot be disabled; report where they occur.
function suppressionNotes(root) {
  const notes = [...gitleaksIgnoreNotes(root)];
  if (fs.existsSync(path.join(root, ".gitleaks.toml"))) notes.push("repo .gitleaks.toml not used (skill config passed with --config)");
  const allow = [];
  for (const rel of listSourceFiles(root)) {
    try {
      if (fs.readFileSync(path.join(root, rel), "utf8").includes("gitleaks:allow")) allow.push(rel);
    } catch { /* unreadable */ }
  }
  if (allow.length) {
    notes.push(`gitleaks:allow comments suppress findings in ${allow.slice(0, 10).join(", ")}${allow.length > 10 ? ` and ${allow.length - 10} more` : ""}; review those lines by hand`);
  }
  return notes;
}

export async function run({ root, timeoutMs = 600_000, exec = runTool, runner }) {
  const done = (status, detail, evidence = [], version = null) =>
    ({ run: makeRun(name, status, { version, detail, evidenceCount: evidence.length }), evidence });
  if (!isDir(root)) return done("failed", `scan path is not a directory: ${root}`);
  const cmd = runner?.cmd ?? which("gitleaks");
  if (!cmd) return done("missing", installHint);
  const abs = fs.realpathSync(root);
  const unsetEnv = ["GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"];
  // `detect --no-git` scans the directory without git; git is cut off anyway in case a
  // gitleaks version ever calls it (it would obey the audited repo's .git/config).

  try {
    return await withTempDir(abs, async (tmp) => {
      const env = gitIsolationEnv(path.join(tmp, "no-git"));
      const v = await exec({ cmd, args: ["version"], cwd: tmp, timeoutMs: 30_000, unsetEnv, env });
      if (v.notFound) return done("missing", installHint);
      const version = v.code === 0 ? v.stdout.trim().replace(/^v/, "") || null : null;

      // Scan through a random symlink so absolute-path fingerprints in the repo's
      // .gitleaksignore cannot be precomputed. The trailing slash is required: gitleaks 8.30
      // scans 0 bytes when --source is a symlink without it (verified).
      const link = path.join(tmp, randomBytes(12).toString("hex"));
      fs.symlinkSync(abs, link, "dir");
      const report = path.join(tmp, "gitleaks.json");
      const ignore = path.join(tmp, "gitleaksignore");
      fs.writeFileSync(ignore, "");
      const r = await exec({
        cmd,
        args: [
          "detect", "--no-git", "--source", link + path.sep, "--config", CONFIG, "--gitleaks-ignore-path", ignore,
          "--report-format", "json", "--report-path", report, "--redact", "--no-banner",
        ],
        cwd: tmp, timeoutMs, unsetEnv, env,
      });
      if (r.notFound) return done("missing", installHint);
      if (r.timedOut) return done("timeout", `gitleaks did not finish within ${Math.round(timeoutMs / 1000)} s`, [], version);
      if (r.code !== 0 && r.code !== 1) return done("failed", `gitleaks exited with ${r.code}: ${tail(r.stderr)}`, [], version);
      if (/scanned ~0 bytes/.test(r.stderr) && listSourceFiles(abs).length > 0) {
        return done("failed", "gitleaks scanned 0 bytes although the repo has source files", [], version);
      }
      let evidence;
      try {
        evidence = normalizeGitleaks(JSON.parse(fs.readFileSync(report, "utf8")), { root: link });
      } catch (err) {
        // gitleaks also exits 1 on a fatal error (it then writes no report): say why.
        const why = r.stderr?.trim() ? `; gitleaks stderr: ${tail(r.stderr)}` : "";
        return done("failed", `gitleaks report unreadable: ${err.message}${why}`, [], version);
      }
      const notes = [`${evidence.length} possible secrets (values redacted)`, ...suppressionNotes(abs)];
      return done("ok", notes.join("; "), evidence, version);
    });
  } catch (err) {
    return done("failed", err.message);
  }
}
