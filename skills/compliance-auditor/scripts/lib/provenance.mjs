// Facts that make a report reproducible: tool versions, rule set, time.
// Git state is NOT read here: it comes from the Profile (detect step), so the report
// step never runs git inside the untrusted audited repo.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { SKILL_DIR } from "./paths.mjs";

// Rule files whose contents decide scanner evidence; hashed into the rule set version.
const RULE_DIRS = ["assets/ast-grep", "assets/semgrep-rules"];

export function skillVersion(skillDir = SKILL_DIR) {
  try {
    const text = fs.readFileSync(path.join(skillDir, "SKILL.md"), "utf8");
    const front = /^---\r?\n([\s\S]*?)\r?\n---/.exec(text)?.[1] ?? "";
    const meta = /^metadata:\s*\r?\n((?:[ \t]+.*\r?\n?)*)/m.exec(front)?.[1] ?? "";
    return /^[ \t]+version:[ \t]*["']?([^"'\r\n]+?)["']?[ \t]*$/m.exec(meta)?.[1] ?? "unknown";
  } catch {
    return "unknown";
  }
}

function* files(dir) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) yield* files(full);
    else if (e.isFile()) yield full;
  }
}

// "rules-<10 hex>" over the relative names and contents of every rule file, or "none".
export function rulesetVersion(skillDir = SKILL_DIR) {
  const hash = createHash("sha256");
  let n = 0;
  for (const dir of RULE_DIRS) {
    for (const file of files(path.join(skillDir, dir))) {
      hash.update(path.relative(skillDir, file).split(path.sep).join("/") + "\0");
      hash.update(fs.readFileSync(file));
      hash.update("\0");
      n++;
    }
  }
  return n ? "rules-" + hash.digest("hex").slice(0, 10) : "none";
}

export const buildToolsRan = (runs) =>
  runs.some((r) => r.consent === "user_approved" && r.status !== "skipped" && r.status !== "missing");

export function collectProvenance({ runs = [], catalog = null } = {}) {
  return {
    skillVersion: skillVersion(),
    catalogVersion: catalog?.version ?? "unknown",
    rulesetVersion: rulesetVersion(),
    scanners: runs.map((r) => ({ name: r.name, version: r.version })),
    buildToolsRan: buildToolsRan(runs),
    assessedAt: new Date().toISOString(),
  };
}
