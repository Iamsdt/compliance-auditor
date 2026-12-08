// Source file listing shared by detection and scanning.
import fs from "node:fs";
import path from "node:path";
import { gitListFiles } from "./git.mjs";

export const DENY_DIRS = Object.freeze([
  "node_modules", "vendor", "target", ".venv", "venv", "dist", "build", ".git", "__pycache__",
]);
export const MAX_FILE_BYTES = 1024 * 1024;

// macOS file systems are case-insensitive by default: "Node_Modules" is node_modules there.
export const FOLD_CASE = process.platform === "darwin";

// True when a repo-relative path sits in a denied directory or is a minified bundle.
export function isExcluded(relPath, { foldCase = FOLD_CASE } = {}) {
  const parts = String(relPath).replaceAll("\\", "/").split("/");
  const dirs = parts.slice(0, -1).map((p) => (foldCase ? p.toLowerCase() : p));
  if (dirs.some((p) => DENY_DIRS.includes(p))) return true;
  return /\.min\.js$/i.test(parts.at(-1));
}

function looksBinary(file) {
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(4096);
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    return buf.subarray(0, n).includes(0);
  } finally {
    fs.closeSync(fd);
  }
}

// Unreadable directories are skipped (an archive may hold mode-000 entries).
function walk(root, rel = "", acc = []) {
  let entries;
  try { entries = fs.readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return acc; }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!DENY_DIRS.includes(entry.name)) walk(root, rel ? `${rel}/${entry.name}` : entry.name, acc);
    } else if (entry.isFile()) {
      acc.push(rel ? `${rel}/${entry.name}` : entry.name);
    }
  }
  return acc;
}

// Repo-relative POSIX paths of scannable text files. Uses git (tracked plus untracked,
// not ignored; run through lib/git.mjs, which never reads the repo's git config) when root is
// in a repo, else walks the tree. A repo whose files are all git-ignored is walked too.
// The deny list applies to both.
export function listSourceFiles(root) {
  const listed = gitListFiles(root);
  const candidates = listed?.length ? listed : walk(root);
  const out = [];
  for (const rel of new Set(candidates)) {
    if (isExcluded(rel)) continue;
    const full = path.join(root, rel);
    try {
      const st = fs.lstatSync(full);
      if (!st.isFile() || st.size > MAX_FILE_BYTES || looksBinary(full)) continue;
    } catch {
      continue; // deleted or unreadable
    }
    out.push(rel);
  }
  return out;
}
