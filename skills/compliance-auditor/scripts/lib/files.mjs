// Source file listing shared by detection and scanning.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

export const DENY_DIRS = Object.freeze([
  "node_modules", "vendor", "target", ".venv", "venv", "dist", "build", ".git", "__pycache__",
]);
export const MAX_FILE_BYTES = 1024 * 1024;

// True when a repo-relative path sits in a denied directory or is a minified bundle.
export function isExcluded(relPath) {
  const parts = String(relPath).replaceAll("\\", "/").split("/");
  if (parts.slice(0, -1).some((p) => DENY_DIRS.includes(p))) return true;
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

function gitList(root) {
  try {
    const out = execFileSync(
      "git", ["-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 256 * 1024 * 1024 },
    );
    return out.split("\0").filter(Boolean);
  } catch {
    return null;
  }
}

function walk(root, rel = "", acc = []) {
  for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!DENY_DIRS.includes(entry.name)) walk(root, rel ? `${rel}/${entry.name}` : entry.name, acc);
    } else if (entry.isFile()) {
      acc.push(rel ? `${rel}/${entry.name}` : entry.name);
    }
  }
  return acc;
}

// Repo-relative POSIX paths of scannable text files. Uses git (tracked plus untracked,
// not ignored) when root is in a repo, else walks the tree. The deny list applies to both.
export function listSourceFiles(root) {
  const candidates = gitList(root) ?? walk(root);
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
