import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The skill directory (parent of scripts/).
export const SKILL_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

// Resolve `rel` under `root`; throws if the real path (symlinks followed) leaves `root`.
// realpathSync.native returns the on-disk case on macOS, so later path comparisons see it.
export function resolveInRoot(root, rel) {
  const realRoot = fs.realpathSync.native(root);
  let target = path.resolve(realRoot, rel);
  let real;
  for (let hops = 0; ; hops++) {
    if (hops > 40) throw new Error(`too many symlink levels: ${rel}`);
    // Find the longest prefix that exists as a real entry or as a (possibly dangling) symlink.
    let existing = target;
    const tail = [];
    while (!lstatOrNull(existing) && existing !== path.dirname(existing)) {
      tail.unshift(path.basename(existing));
      existing = path.dirname(existing);
    }
    try {
      real = path.join(fs.realpathSync.native(existing), ...tail);
      break;
    } catch {
      // Dangling symlink: follow its target by hand and check that instead.
      target = path.resolve(fs.realpathSync.native(path.dirname(existing)), fs.readlinkSync(existing), ...tail);
    }
  }
  if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
    throw new Error(`path is outside the repository root: ${rel}`);
  }
  return real;
}

function lstatOrNull(p) {
  try { return fs.lstatSync(p); } catch { return null; }
}
