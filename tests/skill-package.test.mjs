// Packaging checks for the published skill: SKILL.md frontmatter and size, reference links,
// tables of contents, script entry points, documented flags and the plugin manifests.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = path.resolve(import.meta.dirname, "..");
const SKILL_DIR = path.join(ROOT, "skills", "compliance-auditor");
const SKILL_MD = path.join(SKILL_DIR, "SKILL.md");
const REFERENCES = ["workflow.md", "judgments-format.md", "frameworks.md", "troubleshooting.md"];

function readSkill() {
  const text = fs.readFileSync(SKILL_MD, "utf8");
  const m = text.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  assert.ok(m, "SKILL.md must start with a --- frontmatter block");
  return { frontmatter: m[1], body: m[2] };
}

// Top-level `key: value` pairs of the frontmatter (enough for name/description/license).
function topLevelKeys(frontmatter) {
  const out = {};
  for (const line of frontmatter.split("\n")) {
    const m = line.match(/^([a-z][a-z0-9_-]*):\s?(.*)$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

const relativeLinks = (md) => [...md.matchAll(/\]\(([^)\s]+)\)/g)]
  .map((m) => m[1])
  .filter((href) => !/^[a-z][a-z0-9+.-]*:/i.test(href) && !href.startsWith("#"))
  .map((href) => href.split("#")[0]);

test("skill frontmatter valid", () => {
  const { frontmatter } = readSkill();
  const keys = topLevelKeys(frontmatter);
  assert.equal(keys.name, path.basename(SKILL_DIR));
  assert.match(keys.name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
  assert.ok(keys.name.length <= 64);
  assert.ok(keys.description, "description is required");
  assert.ok(keys.description.length <= 1024, `description is ${keys.description.length} chars`);
  assert.match(keys.description, /Use when/);
  assert.equal(keys.license, "Apache-2.0");
  assert.match(frontmatter, /^metadata:\n {2}version: "0\.3\.0"$/m);
});

test("I1: the v0.2.0 docs claim the four shipped frameworks and no unshipped scanners", () => {
  const { frontmatter, body } = readSkill();
  const { description } = topLevelKeys(frontmatter);
  // All four catalogs ship: the description names them and does not overclaim.
  assert.match(description, /^Audits a codebase against GDPR, SOC 2, India DPDP, California CCPA\/CPRA, ISO\/IEC 27701 or EU AI Act\b/);
  assert.doesNotMatch(description, /planned|not yet available/);
  assert.match(description, /not a legal opinion/);
  assert.match(description, /not a SOC 2 report/);
  assert.doesNotMatch(description, /\b(certif|guarantee|ensures? compliance|makes? .* compliant)/i);
  // The framework question offers all four and does not say only GDPR is available.
  assert.match(body, /Which frameworks should I audit against: GDPR, SOC 2, India DPDP, CCPA\/CPRA, ISO\/IEC 27701 or EU AI Act\?/);
  assert.doesNotMatch(body, /only GDPR is\s+available|only `gdpr` ships/i);
  for (const fw of ["gdpr", "soc2", "dpdp", "ccpa", "iso27701", "euaiact"]) {
    assert.ok(fs.existsSync(path.join(SKILL_DIR, "assets", "catalogs", `${fw}.json`)), `${fw} catalog ships`);
  }
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /Under active development/, "keep the under-development banner");
  assert.doesNotMatch(readme, /not usable yet|Not installable yet/i);
  // Prerequisites list only integrated scanners.
  const prereq = readme.split("\n").find((l) => l.startsWith("**Prerequisites:**"));
  assert.ok(prereq, "README has a Prerequisites line");
  assert.doesNotMatch(prereq, /osv-scanner|cargo-audit|Bandit|pip-audit/);
  // Every row of the frameworks table is marked available.
  for (const name of ["GDPR", "SOC 2", "India DPDP", "CCPA/CPRA", "ISO/IEC 27701", "EU AI Act"]) {
    const row = readme.split("\n").find((l) => l.startsWith(`| ${name} |`));
    assert.ok(row && /available/i.test(row) && !/planned/i.test(row), `${name} row is marked available`);
  }
  assert.doesNotMatch(readme, /\balpha\b/i);
  const frameworksMd = fs.readFileSync(path.join(SKILL_DIR, "references", "frameworks.md"), "utf8");
  for (const fw of ["gdpr", "soc2", "dpdp", "ccpa", "iso27701", "euaiact"]) {
    const row = frameworksMd.split("\n").find((l) => l.startsWith(`| \`${fw}\` |`));
    assert.ok(row && /\*\*Available\*\*/.test(row), `frameworks.md row ${fw} is available`);
  }
  assert.doesNotMatch(frameworksMd, /Coming in a later release/);
  const workflow = fs.readFileSync(path.join(SKILL_DIR, "references", "workflow.md"), "utf8");
  assert.doesNotMatch(workflow, /only GDPR ships|Only GDPR is\s+(>\s+)?available|not released yet/);
  assert.doesNotMatch(workflow, /only checked by\s+a built-in pattern scrub/);
  assert.doesNotMatch(workflow, /Tested on a Rust project/, "M7");
  // M10: Semgrep is checked end to end only on small CI samples, so it stays labelled experimental.
  assert.match(frontmatter, /^compatibility:.*semgrep \(experimental\)/m);
  assert.match(prereq, /semgrep`? \(experimental\)/);
});

test("skill body under 500 lines", () => {
  const { body } = readSkill();
  const lines = body.split("\n").length;
  assert.ok(lines < 500, `SKILL.md body has ${lines} lines`);
  assert.ok(lines > 50, `SKILL.md body has only ${lines} lines; the workflow is missing`);
});

test("reference links resolve", () => {
  const { body } = readSkill();
  const links = relativeLinks(body);
  for (const ref of REFERENCES) {
    assert.ok(links.includes(`references/${ref}`), `SKILL.md does not link references/${ref}`);
  }
  for (const href of links) {
    assert.ok(!href.startsWith("/") && !href.split("/").includes(".."), `${href} must stay inside the skill`);
    assert.ok(href.split("/").length <= 2, `${href} is more than one level deep`);
    assert.ok(fs.existsSync(path.join(SKILL_DIR, href)), `${href} does not exist`);
  }
});

test("long references have toc", () => {
  for (const ref of REFERENCES) assert.ok(fs.existsSync(path.join(SKILL_DIR, "references", ref)), `references/${ref} is missing`);
  const files = fs.readdirSync(path.join(SKILL_DIR, "references")).filter((f) => f.endsWith(".md"));
  for (const f of files) {
    const lines = fs.readFileSync(path.join(SKILL_DIR, "references", f), "utf8").split("\n");
    if (lines.length <= 100) continue;
    const head = lines.slice(0, 25);
    assert.ok(head.some((l) => /^#+\s+Contents\b/.test(l)), `${f} (${lines.length} lines) needs a Contents heading near the top`);
    assert.ok(head.filter((l) => /^\s*[-*]\s+\[[^\]]+\]\(#[^)]+\)/.test(l)).length >= 3, `${f} needs a list of anchor links near the top`);
  }
});

test("every script is an mjs entry point", () => {
  const scripts = fs.readdirSync(path.join(SKILL_DIR, "scripts")).filter((f) => f.endsWith(".mjs"));
  assert.deepEqual(scripts.sort(), ["assess.mjs", "controls.mjs", "detect.mjs", "report.mjs", "scan.mjs"]);
  for (const s of scripts) {
    const r = spawnSync(process.execPath, [path.join(SKILL_DIR, "scripts", s), "--bogus"], { encoding: "utf8", timeout: 30_000 });
    assert.equal(r.status, 2, `${s} --bogus exited ${r.status}`);
    assert.match(r.stderr, /usage/i, `${s} --bogus printed no usage`);
  }
});

test("documented commands use real flags", () => {
  const docs = [SKILL_MD, ...REFERENCES.map((r) => path.join(SKILL_DIR, "references", r))];
  let commands = 0;
  for (const doc of docs) {
    for (const line of fs.readFileSync(doc, "utf8").split("\n")) {
      for (const m of line.matchAll(/scripts\/(\w+)\.mjs([^`|]*)/g)) {
        const file = path.join(SKILL_DIR, "scripts", `${m[1]}.mjs`);
        assert.ok(fs.existsSync(file), `${path.basename(doc)}: unknown script ${m[1]}.mjs`);
        const src = fs.readFileSync(file, "utf8");
        for (const flag of m[2].match(/--[a-z][a-z-]*/g) ?? []) {
          if (flag === "--bogus") continue;
          assert.ok(src.includes(`"${flag}"`) || src.includes(`${flag.slice(2)}: {`),
            `${path.basename(doc)}: ${m[1]}.mjs has no ${flag} option (line: ${line.trim()})`);
        }
        commands++;
      }
    }
  }
  assert.ok(commands >= 10, `only ${commands} documented script commands found`);
});

function readMarketplace() {
  return JSON.parse(fs.readFileSync(path.join(ROOT, ".claude-plugin", "marketplace.json"), "utf8"));
}

// The plugin is the skill directory itself: the marketplace entry points its relative-path
// source at skills/compliance-auditor, and the entry carries the manifest fields. A SKILL.md at
// the plugin root with no skills/ directory and no `skills` key loads as one skill.
test("marketplace names match", () => {
  const market = readMarketplace();
  assert.equal(market.name, "compliance-auditor");
  assert.equal(market.owner?.name, "Iamsdt");
  assert.equal(market.plugins.length, 1);
  const entry = market.plugins[0];
  assert.equal(entry.name, "compliance-auditor");
  assert.equal(entry.version, "0.3.0");
  // M5: one version string for the skill, the plugin and the release tag (v0.3.0).
  const skillMd = fs.readFileSync(SKILL_MD, "utf8");
  assert.match(skillMd, /^  version: "0.3.0"$/m, "SKILL.md metadata.version matches the marketplace entry");
  assert.match(skillMd, /^name: compliance-auditor$/m, "a root SKILL.md needs an explicit name");
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  assert.match(readme, /`@v0\.3\.0` to pin a version/, "README pin example matches the release");
  assert.doesNotMatch(JSON.stringify(market) + skillMd, /alpha/i);
  assert.equal(entry.author?.name, "Iamsdt");
  assert.equal(entry.license, "Apache-2.0");
  assert.equal(entry.repository, "https://github.com/Iamsdt/compliance-auditor");
  // The source is the one copy of the skill, the same directory `npx skills add` installs.
  assert.equal(entry.source, "./skills/compliance-auditor");
  assert.equal(fs.realpathSync(path.resolve(ROOT, entry.source)), fs.realpathSync(SKILL_DIR));
  // No second manifest: the entry is the manifest. A .claude-plugin/plugin.json inside the skill
  // would also make an `npx skills add` copy under ~/.claude/skills load as a plugin.
  assert.ok(!fs.existsSync(path.join(ROOT, ".claude-plugin", "plugin.json")), "root plugin.json is stale");
  assert.ok(!fs.existsSync(path.join(SKILL_DIR, ".claude-plugin")), "skill dir must not hold a plugin manifest");
  assert.ok(!fs.existsSync(path.join(SKILL_DIR, "skills")), "a skills/ dir would stop the root SKILL.md loading");
});

// A plugin install copies the whole source directory into every user's plugin cache, so it must
// hold only what the skill runs: no tests, evals, docs or fixtures (fixtures carry injection text,
// a fake key and an executable stub). Symlinks are resolved and must stay inside the source.
test("plugin source ships only the skill", () => {
  const entry = readMarketplace().plugins[0];
  assert.equal(typeof entry.source, "string");
  const root = fs.realpathSync(path.resolve(ROOT, entry.source));
  assert.ok(root.startsWith(fs.realpathSync(ROOT) + path.sep), "plugin source must be inside the repo");
  assert.notEqual(root, fs.realpathSync(ROOT), "plugin source must not be the repo root");
  const banned = new Set(["tests", "test", "evals", "docs", "fixtures", "node_modules", ".git", ".github"]);
  const seen = new Set();
  let files = 0;
  const walk = (dir) => {
    const real = fs.realpathSync(dir);
    if (seen.has(real)) return;
    seen.add(real);
    for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, d.name);
      const rel = path.relative(root, p);
      assert.ok(!banned.has(d.name.toLowerCase()), `plugin source contains ${rel}`);
      assert.doesNotMatch(d.name, /fixture/i, `plugin source contains ${rel}`);
      const target = fs.realpathSync(p);
      assert.ok(target === root || target.startsWith(root + path.sep), `${rel} resolves outside the plugin source: ${target}`);
      const st = fs.statSync(p);
      if (st.isDirectory()) walk(p);
      else files++;
    }
  };
  walk(root);
  assert.ok(fs.existsSync(path.join(root, "SKILL.md")));
  assert.ok(files > 10, `only ${files} files in the plugin source`);
});

test("I4: CI covers macOS, gitleaks and a symlinked skill directory", () => {
  const ci = fs.readFileSync(path.join(ROOT, ".github", "workflows", "ci.yml"), "utf8");
  assert.match(ci, /os: \[ubuntu-latest, macos-latest\]/);
  assert.match(ci, /GITLEAKS_VERSION: \d+\.\d+\.\d+/);
  assert.match(ci, /GITLEAKS_SHA256: [0-9a-f]{64}/);
  assert.match(ci, /sha256sum -c/);
  assert.match(ci, /# SKIP\.\*gitleaks/, "the gitleaks job fails when the gitleaks tests skip");
  assert.match(ci, /ln -s "\$PWD\/skills\/compliance-auditor"/);
});

test("docs follow the catalogs after the legal review", () => {
  const fw = fs.readFileSync(path.join(SKILL_DIR, "references", "frameworks.md"), "utf8");
  const readme = fs.readFileSync(path.join(ROOT, "README.md"), "utf8");
  const skill = fs.readFileSync(SKILL_MD, "utf8");
  for (const id of ["gdpr", "soc2", "dpdp", "ccpa", "iso27701", "euaiact"]) {
    const { version, controls } = JSON.parse(fs.readFileSync(path.join(SKILL_DIR, "assets", "catalogs", `${id}.json`), "utf8"));
    assert.ok(fw.includes(`(catalog \`${version}\`, v0)`), `frameworks.md names ${version}`);
    // Every catalog control has a row in frameworks.md, and every row names a real control.
    const prefix = { soc2: "SOC2", euaiact: "EUAIA" }[id] ?? id.toUpperCase();
    const rows = [...fw.matchAll(new RegExp(`^\\| (${prefix}-[^ |]+) \\|`, "gm"))].map((m) => m[1]);
    assert.deepEqual(rows.sort(), controls.map((c) => c.id).sort(), id);
  }
  assert.doesNotMatch(fw, /`no-erasure-endpoint` fail/);
  assert.equal(fw.match(/`no-erasure-endpoint` partial \(overridable\)/g).length, 4);
  assert.match(fw, /CCPA-1798\.100e .*`weak-hash`, `sql-concat` fail; `pii-log` partial/);
  assert.match(fw, /GDPR-32 .*`pii-log` partial; credentials/);
  assert.doesNotMatch(fw, /not `fail` as in GDPR-32/);
  assert.match(fw, /proposed OOPS regulations \(comment period to 20 January 2027\)/);
  assert.match(skill, /documented\s+manual or admin erasure process can satisfy the right/);
  for (const text of [fw, readme]) {
    assert.match(text, /does not mean the criterion is met|not that the criterion is met/);
    assert.match(text, /Type 2 report, how they operated over a period/);
    assert.match(text, /CC6\.4, CC6\.5, CC9\.1/);
  }
});
