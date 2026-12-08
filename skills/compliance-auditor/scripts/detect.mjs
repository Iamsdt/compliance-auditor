// Project detection. Usage: node detect.mjs PATH  (prints the profile JSON)
import fs from "node:fs";
import path from "node:path";
import { listSourceFiles, isExcluded } from "./lib/files.mjs";
import { gitState } from "./lib/git.mjs";
import { isMain, platformCheck } from "./lib/main.mjs";
import { validateProfile } from "./lib/schema.mjs";

export { listSourceFiles, isExcluded };

const LANG_BY_EXT = {
  ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
  ".ts": "typescript", ".tsx": "typescript", ".rs": "rust", ".go": "go", ".java": "java",
  ".kt": "kotlin", ".rb": "ruby", ".php": "php", ".cs": "csharp",
};

// dependency name -> framework label
const FRAMEWORKS = {
  fastapi: "fastapi", django: "django", flask: "flask", starlette: "starlette",
  express: "express", fastify: "fastify", "@nestjs/core": "nestjs", next: "nextjs",
  react: "react", vue: "vue", "@angular/core": "angular", svelte: "svelte",
  axum: "axum", "actix-web": "actix-web", rocket: "rocket", sqlx: "sqlx", diesel: "diesel",
};

// dependency name -> datastore label
const DATASTORE_DEPS = {
  psycopg2: "postgresql", "psycopg2-binary": "postgresql", psycopg: "postgresql", asyncpg: "postgresql",
  pg: "postgresql", "tokio-postgres": "postgresql",
  pymysql: "mysql", mysqlclient: "mysql", mysql2: "mysql", "mysql-connector-python": "mysql",
  pymongo: "mongodb", motor: "mongodb", mongodb: "mongodb", mongoose: "mongodb",
  redis: "redis", ioredis: "redis",
  sqlite3: "sqlite", "better-sqlite3": "sqlite", rusqlite: "sqlite",
};

const CONNECTION_STRINGS = [
  [/\bpostgres(?:ql)?(?:\+\w+)?:\/\//i, "postgresql"],
  [/\bmysql(?:\+\w+)?:\/\//i, "mysql"],
  [/\bmongodb(?:\+srv)?:\/\//i, "mongodb"],
  [/\brediss?:\/\//i, "redis"],
  [/\bsqlite(?:\+\w+)?:\/\/\//i, "sqlite"],
];

const LOCKFILES = {
  "package-lock.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm", "bun.lockb": "bun",
  "Cargo.lock": "cargo", "poetry.lock": "poetry", "Pipfile.lock": "pipenv", "uv.lock": "uv",
};

// File text, or "" when the file cannot be read (an archive may hold mode-000 files).
const read = (root, rel) => {
  try { return fs.readFileSync(path.join(root, rel), "utf8"); } catch { return ""; }
};

// Dependency names declared in one manifest.
function manifestDeps(root, rel) {
  const base = path.posix.basename(rel);
  let text;
  try { text = read(root, rel); } catch { return { names: [], lines: [] }; }
  if (base === "package.json") {
    try {
      const pkg = JSON.parse(text.replace(/^\uFEFF/, ""));
      const names = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]
        .flatMap((k) => Object.keys(pkg[k] ?? {}));
      return { names, lines: [] };
    } catch { return { names: [], lines: [] }; }
  }
  const lines = text.split("\n");
  const names = [];
  for (const line of lines) {
    if (/^\s*(#|\/\/)/.test(line)) continue;
    if (base.endsWith(".txt")) {
      const m = line.match(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/);
      if (m) names.push(m[1].toLowerCase().replaceAll("_", "-"));
    } else {
      // TOML: `name = ...` keys and quoted PEP 508 requirements ("fastapi>=0.1")
      const key = line.match(/^\s*["']?([A-Za-z0-9@][A-Za-z0-9._/-]*)["']?\s*=/);
      if (key) names.push(key[1].toLowerCase());
      for (const q of line.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:[<>=!~;]|["'])/g)) {
        names.push(q[1].toLowerCase().replaceAll("_", "-"));
      }
    }
  }
  return { names, lines };
}

// opts.exclude: absolute paths left out of the git dirty check (the tool's own --out dir).
// Git is read through lib/git.mjs, which never runs a program named by the repo's git config.
export function detectProject(root, { exclude = [] } = {}) {
  const absRoot = path.resolve(root);
  const files = listSourceFiles(absRoot);

  const languages = {};
  const frameworks = new Set();
  const managers = new Set();
  const datastores = new Set();

  for (const rel of files) {
    const base = path.posix.basename(rel);
    const ext = path.posix.extname(rel).toLowerCase();
    const lang = Object.hasOwn(LANG_BY_EXT, ext) ? LANG_BY_EXT[ext] : undefined;
    let text = null;
    if (lang) {
      text = read(absRoot, rel);
      const n = text.split("\n").length - (text.endsWith("\n") ? 1 : 0);
      languages[lang] = (languages[lang] ?? 0) + n;
    }
    if (Object.hasOwn(LOCKFILES, base)) managers.add(LOCKFILES[base]);
    if (/^requirements.*\.txt$/.test(base)) managers.add("pip");

    if (/^(package\.json|requirements.*\.txt|pyproject\.toml|Cargo\.toml)$/.test(base)) {
      const { names } = manifestDeps(absRoot, rel);
      for (const n of names) {
        if (Object.hasOwn(FRAMEWORKS, n)) frameworks.add(FRAMEWORKS[n]);
        if (Object.hasOwn(DATASTORE_DEPS, n)) datastores.add(DATASTORE_DEPS[n]);
      }
      if (base === "Cargo.toml") {
        for (const line of read(absRoot, rel).split("\n")) {
          if (/^\s*sqlx\b/.test(line)) {
            if (/"postgres"/.test(line)) datastores.add("postgresql");
            if (/"mysql"/.test(line)) datastores.add("mysql");
            if (/"sqlite"/.test(line)) datastores.add("sqlite");
          }
        }
      }
      if (base === "pyproject.toml" && /\[tool\.poetry\]/.test(read(absRoot, rel))) managers.add("poetry");
    }

    // Connection strings in code and config (not docs).
    if (lang || /\.(env\.example|ya?ml|toml|json|ini|cfg|conf)$/.test(base)) {
      text ??= read(absRoot, rel);
      for (const [re, label] of CONNECTION_STRINGS) if (re.test(text)) datastores.add(label);
    }
  }

  const { sha, dirty } = gitState(absRoot, { exclude });

  const profile = {
    root: absRoot,
    // Lines of code per language (not file counts).
    linesByLanguage: Object.fromEntries(Object.entries(languages).sort((a, b) => b[1] - a[1])),
    frameworks: [...frameworks].sort(),
    packageManagers: [...managers].sort(),
    datastores: [...datastores].sort(),
    gitSha: sha,
    gitDirty: dirty,
  };
  return profile;
}

export function main(argv) {
  const unsupported = platformCheck();
  if (unsupported !== null) return unsupported;
  const target = argv[0];
  if (!target || argv.length > 1 || target.startsWith("-")) {
    console.error("Usage: node detect.mjs PATH");
    return 2;
  }
  if (!fs.existsSync(target) || !fs.statSync(target).isDirectory()) {
    console.error(`Not a directory: ${target}\nUsage: node detect.mjs PATH`);
    return 2;
  }
  const profile = detectProject(target);
  const errors = validateProfile(profile);
  if (errors.length) {
    console.error(errors.join("\n"));
    return 3;
  }
  console.log(JSON.stringify(profile, null, 2));
  return 0;
}

if (isMain(import.meta.url)) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (err) { console.error(`internal error: ${err?.stack ?? err}`); process.exitCode = 3; }
}
