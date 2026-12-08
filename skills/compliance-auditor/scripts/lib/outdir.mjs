// Safe writes under the output directory.
//
// The default OUT (./compliance-reports) often sits inside the audited repo, so a hostile repo
// can commit symlinks there: OUT/.work -> ../src, or OUT/gdpr-report.html -> ~/.ssh/authorized_keys.
// Every write therefore:
//  - refuses an OUT, OUT/.work or work subdirectory that is a symlink or not a directory, and
//    (when OUT is inside the audited root) any symlinked path component between root and OUT;
//  - writes a new temp file opened with O_CREAT|O_EXCL|O_NOFOLLOW, then renames it over the
//    target. rename() replaces a symlink at the target instead of following it.
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export class OutDirError extends Error {}

const NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;
const lstat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });

// Refuses p unless it is a real directory (not a symlink). Creates it (one level) if missing
// and create is true.
function realDir(p, { create, what }) {
  let st = lstat(p);
  if (!st && create) {
    try { fs.mkdirSync(p); } catch (err) { if (err.code !== "EEXIST") throw err; }
    st = lstat(p);
  }
  if (!st) throw new OutDirError(`${what} ${p} does not exist; run scan.mjs with the same --out first`);
  if (st.isSymbolicLink()) {
    throw new OutDirError(`refusing to use ${what} ${p}: it is a symlink (a repository may plant one to redirect writes); remove it or choose another --out`);
  }
  if (!st.isDirectory()) throw new OutDirError(`refusing to use ${what} ${p}: it is not a directory`);
  return p;
}

// Path components from `root` (exclusive) down to `dir` (inclusive), when dir is inside root.
function componentsBelow(root, dir) {
  const rel = path.relative(root, dir);
  if (!rel || rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) return [];
  const parts = rel.split(path.sep);
  return parts.map((_, i) => path.join(root, ...parts.slice(0, i + 1)));
}

// Validates (and with create: true creates) OUT and OUT/.work.
// root: the audited directory, when known. checkWorkEntries: also refuse when .work holds a
// symlink at its top level (the agent writes its judgments file there with its own tools).
// -> {out, work} absolute paths.
export function prepareOutDir(out, { root = null, create = true, checkWorkEntries = false } = {}) {
  const abs = path.resolve(out);
  if (root) {
    for (const c of componentsBelow(path.resolve(root), abs)) {
      if (lstat(c)?.isSymbolicLink()) {
        throw new OutDirError(`refusing to use --out ${abs}: ${c} inside the audited repository is a symlink`);
      }
    }
  }
  if (create && !lstat(abs)) fs.mkdirSync(path.dirname(abs), { recursive: true });
  realDir(abs, { create, what: "--out directory" });
  const work = realDir(path.join(abs, ".work"), { create, what: "working directory" });
  if (checkWorkEntries) {
    for (const e of fs.readdirSync(work, { withFileTypes: true })) {
      if (e.isSymbolicLink()) {
        throw new OutDirError(`refusing to use ${work}: ${e.name} is a symlink (a repository may plant one to redirect writes); remove it`);
      }
    }
  }
  return { out: abs, work };
}

// base/part1/part2/... created one level at a time; refuses symlinks on the way.
export function ensureSubdir(base, ...parts) {
  let dir = realDir(base, { create: false, what: "directory" });
  for (const p of parts) dir = realDir(path.join(dir, p), { create: true, what: "directory" });
  return dir;
}

// Writes data to dir/name without following a symlink at the target or in dir itself.
export function writeFileSafe(dir, name, data) {
  if (name.includes("/") || name.includes(path.sep) || name === "." || name === "..") {
    throw new Error(`invalid output file name ${name}`);
  }
  realDir(dir, { create: false, what: "output directory" });
  const target = path.join(dir, name);
  const st = lstat(target);
  if (st?.isDirectory()) throw new OutDirError(`refusing to write ${target}: it is a directory`);
  const realBefore = fs.realpathSync(dir);
  const tmp = path.join(dir, `.${name}.${randomBytes(6).toString("hex")}.tmp`);
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | NOFOLLOW, 0o644);
  try {
    try { fs.writeFileSync(fd, data); } finally { fs.closeSync(fd); }
    if (lstat(dir)?.isSymbolicLink() || fs.realpathSync(dir) !== realBefore) {
      throw new OutDirError(`output directory ${dir} changed while writing; refusing`);
    }
    fs.renameSync(tmp, target);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
  return target;
}
