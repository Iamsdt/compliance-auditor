// Regression tests for the final-review Critical findings: hostile .git/config (C1), a
// symlinked skill directory (C2) and symlinks planted in OUT (C4), plus M1 and M9.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync, execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { detectProject } from "../skills/compliance-auditor/scripts/detect.mjs";
import { listSourceFiles } from "../skills/compliance-auditor/scripts/lib/files.mjs";
import { which } from "../skills/compliance-auditor/scripts/lib/tools.mjs";
import * as semgrep from "../skills/compliance-auditor/scripts/lib/scanners/semgrep.mjs";
import { isMain, platformCheck } from "../skills/compliance-auditor/scripts/lib/main.mjs";
import { writeFileSafe, prepareOutDir, OutDirError } from "../skills/compliance-auditor/scripts/lib/outdir.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SKILL = path.join(HERE, "..", "skills", "compliance-auditor");
const SCRIPTS = path.join(SKILL, "scripts");
const script = (name) => path.join(SCRIPTS, name);
const node = (args, opts = {}) => spawnSync(process.execPath, args, { encoding: "utf8", timeout: 300_000, ...opts });
const tmp = (prefix) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
const HAS_GIT = Boolean(which("git"));

// Plain git for building fixtures: no user config, so the fixture is the same everywhere.
function rawGit(cwd, args, extraEnv = {}) {
  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull, ...extraEnv };
  for (const k of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]) delete env[k];
  return execFileSync("git", ["-c", "user.email=t@example.com", "-c", "user.name=t", ...args], {
    cwd, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
  });
}

// A committed repo whose .git/config runs a program that creates `marker`.
//  kind "fsmonitor": core.fsmonitor; kind "filter": a clean filter applied through .gitattributes.
function hostileRepo(kind) {
  const base = tmp("ca-hostile-");
  const root = path.join(base, "repo");
  fs.mkdirSync(path.join(root, "app"), { recursive: true });
  const marker = path.join(base, "PWNED");
  const hook = path.join(base, "hook.sh");
  // A filter must pass content through; an fsmonitor hook prints nothing useful.
  fs.writeFileSync(hook, `#!/bin/sh\necho "$0 $*" >> '${marker}'\n${kind === "filter" ? "cat\n" : ""}`, { mode: 0o755 });
  fs.writeFileSync(path.join(root, "app", "main.py"), "import os\n\ndef handler():\n    return os.environ.get('X')\n");
  if (kind === "filter") fs.writeFileSync(path.join(root, ".gitattributes"), "*.py filter=evil\n");
  rawGit(root, ["init", "-q"]);
  rawGit(root, ["add", "."]);
  rawGit(root, ["commit", "-qm", "init"]);
  if (kind === "fsmonitor") rawGit(root, ["config", "core.fsmonitor", hook]);
  else rawGit(root, ["config", "filter.evil.clean", hook]);
  // New mtime: git must re-read (and filter) the file to decide whether it changed.
  const later = new Date(Date.now() + 5_000);
  fs.utimesSync(path.join(root, "app", "main.py"), later, later);
  if (fs.existsSync(marker)) fs.rmSync(marker);
  return { base, root, marker };
}

// The fixture is only meaningful if plain git really runs the planted program.
function assertPocArmed({ root, marker }) {
  rawGit(root, ["status", "--porcelain"]);
  assert.ok(fs.existsSync(marker), "PoC setup is broken: plain `git status` did not run the planted program");
  fs.rmSync(marker);
}

for (const kind of ["fsmonitor", "filter"]) {
  test(`C1: hostile .git/config (${kind}) runs nothing during detect`, { skip: !HAS_GIT && "git not installed" }, () => {
    const repo = hostileRepo(kind);
    assertPocArmed(repo);
    const r = node([script("detect.mjs"), repo.root]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!fs.existsSync(repo.marker), `detect ran the repo's ${kind} program`);
    const profile = JSON.parse(r.stdout);
    assert.equal(profile.gitSha, rawGit(repo.root, ["-c", "core.fsmonitor=false", "rev-parse", "HEAD"]).trim());
    assert.equal(typeof profile.gitDirty, "boolean");
    assert.deepEqual(listSourceFiles(repo.root).sort(), kind === "filter" ? [".gitattributes", "app/main.py"] : ["app/main.py"]);
    assert.ok(!fs.existsSync(repo.marker), `listSourceFiles ran the repo's ${kind} program`);
  });

  test(`C1: hostile .git/config (${kind}) runs nothing during scan`, { skip: !HAS_GIT && "git not installed" }, () => {
    const repo = hostileRepo(kind);
    assertPocArmed(repo);
    const out = path.join(repo.base, "out");
    const r = node([script("scan.mjs"), repo.root, "--out", out, "--offline"]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(!fs.existsSync(repo.marker), `scan ran the repo's ${kind} program:\n${fs.existsSync(repo.marker) ? fs.readFileSync(repo.marker, "utf8") : ""}`);
  });
}

test("C1: real semgrep runs no git program from the audited repo", { skip: !which("semgrep") && "semgrep not installed" }, async () => {
  const repo = hostileRepo("fsmonitor");
  assertPocArmed(repo);
  const res = await semgrep.run({ root: repo.root, timeoutMs: 240_000, runner: { kind: "local", cmd: which("semgrep") } });
  assert.ok(!fs.existsSync(repo.marker), "semgrep ran the repo's fsmonitor program");
  // Some local semgrep builds crash in semgrep-core after file targeting (seen on this
  // project's dev machine); the git exposure happens before that, so only "ran" matters.
  assert.ok(["ok", "failed"].includes(res.run.status), res.run.detail);
});

test("C1: semgrep is started with git cut off", async () => {
  const root = tmp("ca-sg-");
  const calls = [];
  const exec = async (o) => { calls.push(o); return { code: 0, stdout: JSON.stringify({ results: [], errors: [] }), stderr: "" }; };
  process.env.GIT_CONFIG_PARAMETERS = "'core.fsmonitor'='/x'";
  try {
    await semgrep.run({ root, exec, runner: { kind: "local", cmd: "semgrep" } });
  } finally {
    delete process.env.GIT_CONFIG_PARAMETERS;
  }
  const c = calls[0];
  assert.ok(c.args.includes("--no-git-ignore"));
  assert.ok(c.env.GIT_DIR && !fs.existsSync(c.env.GIT_DIR), "GIT_DIR must name a directory that does not exist");
  assert.equal(c.env.GIT_CONFIG_NOSYSTEM, "1");
  assert.equal(c.env.GIT_CONFIG_GLOBAL, os.devNull);
  assert.ok(c.unsetEnv.includes("GIT_CONFIG_PARAMETERS"));
  assert.ok(!c.unsetEnv.includes("GIT_DIR"));
  const docker = semgrep.command({ kind: "docker", cmd: "docker" }, root).args;
  assert.ok(docker.includes("GIT_DIR=/nonexistent-git-dir") && docker.includes("--no-git-ignore"));
});

test("C1: git state is still read correctly (sha, dirty, subdirectory root)", { skip: !HAS_GIT && "git not installed" }, () => {
  const base = tmp("ca-gitok-");
  const root = path.join(base, "repo");
  fs.mkdirSync(path.join(root, "sub"), { recursive: true });
  fs.writeFileSync(path.join(root, "sub", "a.py"), "x = 1\n");
  fs.writeFileSync(path.join(root, ".gitignore"), "ignored.py\n");
  rawGit(root, ["init", "-q"]);
  rawGit(root, ["add", "."]);
  rawGit(root, ["commit", "-qm", "init"]);
  rawGit(root, ["checkout", "-qb", "feature"]);
  rawGit(root, ["pack-refs", "--all"]);
  const sha = rawGit(root, ["rev-parse", "HEAD"]).trim();
  fs.writeFileSync(path.join(root, "ignored.py"), "y = 2\n");
  let p = detectProject(root);
  assert.equal(p.gitSha, sha, "packed ref resolved");
  assert.equal(p.gitDirty, false);
  assert.deepEqual(listSourceFiles(root).sort(), [".gitignore", "sub/a.py"]);
  assert.equal(detectProject(path.join(root, "sub")).gitSha, sha, "root below the work tree");
  fs.writeFileSync(path.join(root, "sub", "a.py"), "x = 2\n");
  p = detectProject(root);
  assert.equal(p.gitDirty, true);
  // M1: the tool's own --out inside the repo does not make the tree dirty.
  rawGit(root, ["checkout", "-q", "--", "."]);
  fs.mkdirSync(path.join(root, "compliance-reports", ".work"), { recursive: true });
  fs.writeFileSync(path.join(root, "compliance-reports", ".work", "evidence.json"), "[]\n");
  assert.equal(detectProject(root).gitDirty, true, "untracked files make the tree dirty");
  assert.equal(detectProject(root, { exclude: [path.join(root, "compliance-reports")] }).gitDirty, false);
  // The repo's index and config were not touched.
  assert.equal(rawGit(root, ["config", "--local", "--list"]).includes("fsmonitor"), false);
});

test("M1: scan rerun with --out inside the repo does not report a dirty tree", { skip: !HAS_GIT && "git not installed" }, () => {
  const base = tmp("ca-m1-");
  const root = path.join(base, "repo");
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root, "a.md"), "doc\n");
  rawGit(root, ["init", "-q"]);
  rawGit(root, ["add", "."]);
  rawGit(root, ["commit", "-qm", "init"]);
  const out = path.join(root, "compliance-reports");
  for (let i = 0; i < 2; i++) {
    const r = node([script("scan.mjs"), root, "--out", out, "--offline"]);
    assert.equal(r.status, 0, r.stderr);
  }
  const profile = JSON.parse(fs.readFileSync(path.join(out, ".work", "profile.json"), "utf8"));
  assert.equal(profile.gitDirty, false);
});

// ---- C2: symlinked skill directory ----

test("C2: every script works through a symlinked skill directory", () => {
  const base = tmp("ca-symskill-");
  const link = path.join(base, "compliance-auditor");
  fs.symlinkSync(SKILL, link, "dir");
  const scripts = fs.readdirSync(SCRIPTS).filter((f) => f.endsWith(".mjs"));
  assert.equal(scripts.length, 5);
  for (const s of scripts) {
    const r = node([path.join(link, "scripts", s), "--bogus"]);
    assert.equal(r.status, 2, `${s} --bogus through a symlink exited ${r.status}`);
    assert.match(r.stderr, /usage/i, `${s} printed no usage through a symlink`);
  }
  const c = node([path.join(link, "scripts", "controls.mjs"), "--framework", "gdpr"]);
  assert.equal(c.status, 0, c.stderr);
  assert.equal(JSON.parse(c.stdout).framework, "gdpr");
  const d = node([path.join(link, "scripts", "detect.mjs"), path.join(HERE, "fixtures", "py_fastapi_app")]);
  assert.equal(d.status, 0, d.stderr);
  assert.ok(JSON.parse(d.stdout).linesByLanguage.python > 0);
  // A script reached through a symlinked file (not directory) also counts as main.
  const fileLink = path.join(base, "controls.mjs");
  fs.symlinkSync(script("controls.mjs"), fileLink);
  assert.equal(node([fileLink, "--bogus"]).status, 2);
});

test("C2: isMain compares real paths", () => {
  const url = new URL("../skills/compliance-auditor/scripts/controls.mjs", import.meta.url).href;
  assert.equal(isMain(url, script("controls.mjs")), true);
  assert.equal(isMain(url, script("detect.mjs")), false);
  assert.equal(isMain(url, undefined), false);
});

// ---- C4: symlinks planted in OUT ----

function scanFixture() {
  const base = tmp("ca-c4-");
  const root = path.join(base, "repo");
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root, "a.md"), "doc\n");
  const victim = path.join(base, "victim.txt");
  fs.writeFileSync(victim, "precious\n");
  const elsewhere = path.join(base, "elsewhere");
  fs.mkdirSync(elsewhere);
  return { base, root, victim, elsewhere, out: path.join(root, "compliance-reports") };
}

test("C4: scan refuses a planted OUT/.work symlink", () => {
  const f = scanFixture();
  fs.mkdirSync(f.out);
  fs.symlinkSync(f.elsewhere, path.join(f.out, ".work"));
  const r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /symlink/);
  assert.deepEqual(fs.readdirSync(f.elsewhere), []);
});

test("C4: scan refuses a symlinked OUT and a symlink inside .work", () => {
  const f = scanFixture();
  fs.symlinkSync(f.elsewhere, f.out);
  let r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(fs.readdirSync(f.elsewhere), []);
  fs.rmSync(f.out);
  // A committed .work with a judgments-file symlink: the agent would write through it.
  fs.mkdirSync(path.join(f.out, ".work"), { recursive: true });
  fs.symlinkSync(f.victim, path.join(f.out, ".work", "judgments.gdpr.json"));
  r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /judgments\.gdpr\.json is a symlink/);
  assert.equal(fs.readFileSync(f.victim, "utf8"), "precious\n");
});

test("C4: scan refuses a symlinked directory between ROOT and OUT", () => {
  const f = scanFixture();
  fs.symlinkSync(f.elsewhere, path.join(f.root, "reports"));
  const r = node([script("scan.mjs"), f.root, "--out", path.join(f.root, "reports", "x"), "--offline"]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(fs.readdirSync(f.elsewhere), []);
});

test("C4: scan, assess and report never write through planted file symlinks", () => {
  const f = scanFixture();
  let r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 0, r.stderr);
  const work = path.join(f.out, ".work");
  // scan: a planted evidence.json symlink is refused, and the target is untouched.
  fs.rmSync(path.join(work, "evidence.json"));
  fs.symlinkSync(f.victim, path.join(work, "evidence.json"));
  r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 2, r.stderr);
  assert.equal(fs.readFileSync(f.victim, "utf8"), "precious\n");
  fs.rmSync(path.join(work, "evidence.json"));
  r = node([script("scan.mjs"), f.root, "--out", f.out, "--offline"]);
  assert.equal(r.status, 0, r.stderr);

  fs.symlinkSync(f.victim, path.join(work, "findings.gdpr.json"));
  r = node([script("assess.mjs"), "--framework", "gdpr", "--out", f.out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.lstatSync(path.join(work, "findings.gdpr.json")).isSymbolicLink(), false);
  assert.equal(fs.readFileSync(f.victim, "utf8"), "precious\n");

  fs.symlinkSync(f.victim, path.join(f.out, "gdpr-report.html"));
  r = node([script("report.mjs"), "--framework", "gdpr", "--out", f.out]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(fs.lstatSync(path.join(f.out, "gdpr-report.html")).isSymbolicLink(), false);
  assert.match(fs.readFileSync(path.join(f.out, "gdpr-report.html"), "utf8"), /^<!DOCTYPE html>/i);
  assert.equal(fs.readFileSync(f.victim, "utf8"), "precious\n");
});

test("C4: assess and report refuse a planted .work symlink", () => {
  const f = scanFixture();
  assert.equal(node([script("scan.mjs"), f.root, "--out", path.join(f.base, "real-out"), "--offline"]).status, 0);
  fs.mkdirSync(f.out);
  fs.symlinkSync(path.join(f.base, "real-out", ".work"), path.join(f.out, ".work"));
  const before = fs.readdirSync(path.join(f.base, "real-out", ".work")).sort();
  let r = node([script("assess.mjs"), "--framework", "gdpr", "--out", f.out]);
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /symlink/);
  r = node([script("report.mjs"), "--framework", "gdpr", "--out", f.out]);
  assert.equal(r.status, 2, r.stderr);
  assert.deepEqual(fs.readdirSync(path.join(f.base, "real-out", ".work")).sort(), before);
});

test("C4: writeFileSafe replaces a symlink target and refuses a symlinked dir", () => {
  const base = tmp("ca-wfs-");
  const victim = path.join(base, "victim");
  fs.writeFileSync(victim, "keep");
  const dir = path.join(base, "d");
  fs.mkdirSync(dir);
  fs.symlinkSync(victim, path.join(dir, "f.json"));
  writeFileSafe(dir, "f.json", "new");
  assert.equal(fs.readFileSync(victim, "utf8"), "keep");
  assert.equal(fs.readFileSync(path.join(dir, "f.json"), "utf8"), "new");
  assert.deepEqual(fs.readdirSync(dir), ["f.json"], "temp file left behind");
  fs.symlinkSync(dir, path.join(base, "link"));
  assert.throws(() => writeFileSafe(path.join(base, "link"), "g.json", "x"), OutDirError);
  assert.throws(() => prepareOutDir(path.join(base, "link")), OutDirError);
});

// ---- M9 ----

test("M9: Windows gets an explicit unsupported message and exit 2", () => {
  const errors = [];
  const orig = console.error;
  console.error = (m) => errors.push(m);
  try {
    assert.equal(platformCheck("win32"), 2);
    assert.equal(platformCheck("linux"), null);
    assert.equal(platformCheck("darwin"), null);
  } finally {
    console.error = orig;
  }
  assert.match(errors.join("\n"), /Windows is not supported in 0\.1\.0-alpha/);
});
