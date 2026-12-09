// Read-only git access to an untrusted repository.
//
// Running git inside a hostile checkout is unsafe: its .git/config can name programs that git
// runs on ordinary commands (core.fsmonitor, filter.<x>.clean with .gitattributes, hooks,
// diff.external, core.pager, textconv). So git never reads the audited repo's config here:
//  - HEAD and refs are read as plain files (no git process at all);
//  - `ls-files` and `status` run against a private "shadow" git dir in the OS temp dir. It holds
//    our own minimal config, a detached HEAD, a copy of the index and an `alternates` link to
//    the repo's object store. The repo's config, info/attributes, info/exclude and hooks are
//    never read; filter drivers named by the repo's .gitattributes are undefined, so git
//    passes file content through unchanged;
//  - system and global config are off and every GIT_* variable from the caller is dropped.
// gitIsolationEnv() gives the environment for third-party tools (Semgrep) that may call git.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { which } from "./tools.mjs";

const HEX_SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const REF_NAME = /^refs\/[A-Za-z0-9._\/+@-]+$/;
const MAX_SMALL = 1024 * 1024;
const MAX_PACKED_REFS = 64 * 1024 * 1024;
const MAX_INDEX = 1024 * 1024 * 1024;

// Config forced on every git call, on top of the shadow config (belt and braces).
const SAFE_CONFIG = Object.freeze([
  ["core.fsmonitor", "false"],
  ["core.hooksPath", os.devNull],
  ["core.attributesFile", os.devNull],
  ["core.untrackedCache", "false"],
  ["core.pager", "cat"],
  ["diff.external", ""],
  ["protocol.allow", "never"],
]);

const lstat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });
const stat = (p) => { try { return fs.statSync(p); } catch { return undefined; } };

function readSmall(file, max = MAX_SMALL) {
  const st = stat(file);
  if (!st?.isFile() || st.size > max) return null;
  try { return fs.readFileSync(file, "utf8"); } catch { return null; }
}

// Environment with every inherited GIT_* variable removed, plus `extra`.
function cleanEnv(extra) {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^GIT_/i.test(k) && v !== undefined) env[k] = v;
  return { ...env, ...extra };
}

// The repository that contains `root` (found like git does: walk up to the first .git), or null.
// -> {workTree, gitDir, commonDir}
export function findRepo(root) {
  let dir;
  try { dir = fs.realpathSync.native(root); } catch { return null; }
  for (;;) {
    const dotgit = path.join(dir, ".git");
    const st = stat(dotgit);
    if (st?.isDirectory()) return repoAt(dir, dotgit);
    if (st?.isFile()) {
      const m = /^gitdir:[ \t]*(.+?)[ \t]*$/m.exec(readSmall(dotgit) ?? "");
      return m ? repoAt(dir, path.resolve(dir, m[1])) : null;
    }
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

function repoAt(workTree, gitDir) {
  if (!stat(gitDir)?.isDirectory() || readSmall(path.join(gitDir, "HEAD")) === null) return null;
  const common = readSmall(path.join(gitDir, "commondir"));
  const commonDir = common ? path.resolve(gitDir, common.trim()) : gitDir;
  return { workTree, gitDir, commonDir };
}

function resolveRef(repo, name, depth) {
  if (depth > 5 || !REF_NAME.test(name) || name.split("/").includes("..")) return null;
  for (const base of [repo.gitDir, repo.commonDir]) {
    const text = readSmall(path.join(base, ...name.split("/")));
    if (text !== null) return parseRef(repo, text, depth + 1);
  }
  const packed = readSmall(path.join(repo.commonDir, "packed-refs"), MAX_PACKED_REFS) ?? "";
  for (const line of packed.split("\n")) {
    const m = /^([0-9a-f]{40}|[0-9a-f]{64}) (.+)$/.exec(line.trim());
    if (m && m[2] === name) return m[1];
  }
  return null;
}

function parseRef(repo, text, depth) {
  const t = text.trim();
  if (HEX_SHA.test(t)) return t;
  const m = /^ref:[ \t]*(\S+)$/.exec(t);
  return m ? resolveRef(repo, m[1], depth) : null;
}

// Commit SHA that HEAD points to, read from files. null for an unborn branch or a ref
// format this reader does not handle (reftable).
export function headSha(repo) {
  const head = readSmall(path.join(repo.gitDir, "HEAD"));
  return head === null ? null : parseRef(repo, head, 0);
}

// Runs fn(git, {repo, sha}) with a shadow git dir for the repo containing root. git(args)
// runs `git <safe -c ...> -C <root> <args>` and returns stdout (throws on failure).
// Returns null when root is not in a repo, git is missing or the shadow cannot be built.
export function withShadowGit(root, fn) {
  const repo = findRepo(root);
  if (!repo) return null;
  const gitCmd = which("git");
  if (!gitCmd) return null;
  let realRoot, objects;
  try {
    realRoot = fs.realpathSync.native(root);
    objects = fs.realpathSync.native(path.join(repo.commonDir, "objects"));
  } catch { return null; }
  if (!stat(objects)?.isDirectory() || /[\r\n]/.test(objects)) return null;

  const sha = headSha(repo);
  const shadow = fs.mkdtempSync(path.join(os.tmpdir(), "ca-git-"));
  try {
    fs.mkdirSync(path.join(shadow, "objects", "info"), { recursive: true });
    fs.mkdirSync(path.join(shadow, "objects", "pack"));
    fs.mkdirSync(path.join(shadow, "refs", "heads"), { recursive: true });
    fs.writeFileSync(path.join(shadow, "objects", "info", "alternates"), objects + "\n");
    fs.writeFileSync(path.join(shadow, "HEAD"), sha ? `${sha}\n` : "ref: refs/heads/unborn\n");
    // Only the object format is taken from the repo's config, by pattern; nothing else.
    const sha256 = sha?.length === 64 ||
      /^\s*objectformat\s*=\s*sha256\s*$/im.test(readSmall(path.join(repo.commonDir, "config")) ?? "");
    fs.writeFileSync(path.join(shadow, "config"),
      `[core]\n\trepositoryformatversion = ${sha256 ? 1 : 0}\n\tbare = false\n` +
      (sha256 ? "[extensions]\n\tobjectformat = sha256\n" : ""));
    copyRegular(path.join(repo.gitDir, "index"), path.join(shadow, "index"));
    let names = [];
    try { names = fs.readdirSync(repo.gitDir); } catch { /* none */ }
    for (const n of names) if (/^sharedindex\.[0-9a-f]+$/.test(n)) copyRegular(path.join(repo.gitDir, n), path.join(shadow, n));

    const env = cleanEnv({
      GIT_DIR: shadow, GIT_WORK_TREE: repo.workTree,
      GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull, GIT_ATTR_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_NO_REPLACE_OBJECTS: "1",
      GIT_PAGER: "cat", PAGER: "cat",
    });
    const config = SAFE_CONFIG.flatMap(([k, v]) => ["-c", `${k}=${v}`]);
    const git = (args) => execFileSync(gitCmd, [...config, "--no-pager", "-C", realRoot, ...args], {
      encoding: "utf8", env, cwd: shadow, stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 256 * 1024 * 1024, timeout: 300_000,
    });
    return fn(git, { repo, sha });
  } finally {
    fs.rmSync(shadow, { recursive: true, force: true });
  }
}

// The copy keeps the source's mtime: git treats index entries whose file mtime is not older than
// the index itself as "racy" and compares their content. A fresh mtime on the copied index would
// turn that off, and a same-size edit made in the same second as the last `git add` would read as
// clean (seen on macOS, where git compares whole seconds).
function copyRegular(src, dest) {
  const st = lstat(src);
  if (!st?.isFile() || st.size > MAX_INDEX) return;
  fs.copyFileSync(src, dest);
  fs.utimesSync(dest, st.atime, st.mtime);
}

// Repo-relative paths under root (tracked plus untracked, not ignored), or null.
export function gitListFiles(root) {
  try {
    return withShadowGit(root, (git) =>
      git(["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."]).split("\0").filter(Boolean));
  } catch {
    return null;
  }
}

// {sha, dirty}: sha is null outside a repo (or with an unborn HEAD). dirty is null when the
// status could not be read. `exclude`: absolute paths left out of the status (the tool's own
// output directory when it sits inside the repo).
export function gitState(root, { exclude = [] } = {}) {
  const repo = findRepo(root);
  if (!repo) return { sha: null, dirty: false };
  const sha = headSha(repo);
  if (!sha) return { sha: null, dirty: false };
  let realRoot;
  try { realRoot = fs.realpathSync.native(root); } catch { return { sha, dirty: null }; }
  const specs = [];
  for (const p of exclude) {
    const rel = path.relative(realRoot, realOrResolved(p));
    if (rel && rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel)) {
      specs.push(`:(exclude,literal)${rel.split(path.sep).join("/")}`);
    }
  }
  try {
    const out = withShadowGit(root, (git) =>
      git(["status", "--porcelain", "--ignore-submodules=all", "--untracked-files=normal", "--", ".", ...specs]));
    return { sha, dirty: out === null ? null : out.trim() !== "" };
  } catch {
    return { sha, dirty: null };
  }
}

function realOrResolved(p) {
  try { return fs.realpathSync.native(p); } catch { return path.resolve(p); }
}

// Environment for a third-party tool (Semgrep) that may run git in the audited repo: git
// finds no repository (GIT_DIR names a directory that does not exist), reads no system or
// global config, and the -c style overrides disable fsmonitor and hooks if it ever does.
export function gitIsolationEnv(gitDir = path.join(os.tmpdir(), `ca-no-git-${randomBytes(8).toString("hex")}`)) {
  const env = {
    GIT_DIR: gitDir, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull, GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0", GIT_CONFIG_COUNT: String(SAFE_CONFIG.length),
  };
  SAFE_CONFIG.forEach(([k, v], i) => { env[`GIT_CONFIG_KEY_${i}`] = k; env[`GIT_CONFIG_VALUE_${i}`] = v; });
  return env;
}
