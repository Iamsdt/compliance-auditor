import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The skill directory (parent of scripts/).
export const SKILL_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

// Resolve `rel` under `root`; throws if the real path (symlinks followed) leaves `root`.
export function resolveInRoot(root, rel) {
  const realRoot = fs.realpathSync(root);
  const target = path.resolve(realRoot, rel);
  // Resolve the longest existing prefix so a missing file still gets symlink-checked.
  let existing = target;
  const tail = [];
  while (!fs.existsSync(existing) && existing !== path.dirname(existing)) {
    tail.unshift(path.basename(existing));
    existing = path.dirname(existing);
  }
  const real = path.join(fs.realpathSync(existing), ...tail);
  if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
    throw new Error(`path is outside the repository root: ${rel}`);
  }
  return real;
}
