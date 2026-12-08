// Helpers shared by the scanner adapters.
import fs from "node:fs";
import path from "node:path";
import { evidenceId } from "../schema.mjs";
import { isExcluded } from "../files.mjs";

export const MAX_SNIPPET = 2000;

export function makeRun(name, status, { version = null, detail = "", evidenceCount = 0, consent = "not_needed" } = {}) {
  return { name, version, status, detail: String(detail), evidenceCount, consent };
}

// Last part of a tool's stderr, for ScannerRun.detail.
export function tail(text, max = 600) {
  const t = String(text ?? "").trim();
  return t.length > max ? "…" + t.slice(-max) : t;
}

// Repo-relative POSIX path for a file reported by a tool, or null when it is outside
// the root or in an excluded (vendored/generated) location.
export function toRelPath(root, file, { prefix = null } = {}) {
  if (typeof file !== "string" || file === "") return null;
  let abs;
  if (prefix && (file === prefix || file.startsWith(prefix + "/"))) abs = path.join(root, file.slice(prefix.length));
  else abs = path.isAbsolute(file) ? file : path.resolve(root, file);
  const rel = path.relative(path.resolve(root), abs);
  if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  const posix = rel.split(path.sep).join("/");
  if (isExcluded(posix)) return null;
  return posix;
}

export function clip(text, max = MAX_SNIPPET) {
  if (text == null) return null;
  const s = String(text);
  return s.length > max ? s.slice(0, max) + "…" : s;
}

// Lines startLine..endLine (1-based) of a repo file, or null. Never follows a path out of root.
export function readSnippet(root, rel, startLine, endLine, maxLines = 20) {
  try {
    const full = path.join(root, rel);
    const real = fs.realpathSync(full);
    const realRoot = fs.realpathSync(root);
    if (!real.startsWith(realRoot + path.sep)) return null;
    const st = fs.statSync(real);
    if (!st.isFile() || st.size > 1024 * 1024) return null;
    const lines = fs.readFileSync(real, "utf8").split("\n");
    const end = Math.min(endLine, startLine + maxLines - 1, lines.length);
    if (startLine < 1 || startLine > lines.length) return null;
    return clip(lines.slice(startLine - 1, end).join("\n"));
  } catch {
    return null;
  }
}

export function evidence({ tool, ruleId, category, location, message, snippet = null, severity, confidence, provenance = "scanner" }) {
  return {
    id: evidenceId({ tool, ruleId, path: location?.path ?? "", startLine: location?.startLine ?? 0 }),
    tool, ruleId, category, location, message: String(message ?? ""), snippet: snippet == null ? null : clip(snippet),
    severity, confidence, provenance,
  };
}

// Work subdirectory, created on demand.
export function workDir(work, ...parts) {
  const dir = path.join(work, ...parts);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function isDir(p) {
  try { return fs.statSync(p).isDirectory(); } catch { return false; }
}
