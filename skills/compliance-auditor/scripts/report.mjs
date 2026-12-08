// Builds the standalone HTML report for one framework from the working files.
// Usage: node report.mjs --framework <gdpr|soc2|dpdp|ccpa> --out DIR
// Reads DIR/.work/{profile,evidence,runs,findings.<framework>}.json, writes DIR/<name>-report.html.
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";
import { SKILL_DIR, resolveInRoot } from "./lib/paths.mjs";
import { collectProvenance } from "./lib/provenance.mjs";
import { validateEvidence, validateFinding, validateProfile, validateScannerRun } from "./lib/schema.mjs";
import { loadCatalog, validateCatalog, UsageError } from "./lib/catalog.mjs";

export const DISCLAIMER = "Automated technical assessment. Not a legal opinion or certification.";
const PLACEHOLDER = "__REPORT_DATA__";
const FILE_NAMES = { gdpr: "gdpr-report.html", soc2: "soc2-report.html", dpdp: "dpdp-report.html", ccpa: "ccpa-cpra-report.html" };
export const FRAMEWORKS = Object.freeze(Object.keys(FILE_NAMES));

const MAX_SNIPPET_LINES = 8;
const MAX_LINE_CHARS = 400;
const MAX_SOURCE_BYTES = 2 * 1024 * 1024;
const MAX_DETAIL_CHARS = 300;
const UNAVAILABLE = "(source not available: ";

// Worst first. A control takes the status of its worst finding.
const STATUS_RANK = { fail: 4, partial: 3, unknown: 2, pass: 1, not_applicable: 0 };
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function reportFileName(framework) {
  if (!Object.hasOwn(FILE_NAMES, framework)) {
    throw new UsageError(`unknown framework "${framework}"; valid: ${FRAMEWORKS.join(", ")}`);
  }
  return FILE_NAMES[framework];
}

// ---- evidence snippets ----

const clipLine = (s) => (s.length > MAX_LINE_CHARS ? s.slice(0, MAX_LINE_CHARS) + "…" : s);

function clipSnippet(text, startLine, endLine) {
  const lines = text.split(/\r?\n/).slice(0, MAX_SNIPPET_LINES).map(clipLine);
  return { snippet: lines.join("\n"), endLine: Math.min(endLine, startLine + lines.length - 1) };
}

// Reads lines startLine..endLine (at most MAX_SNIPPET_LINES) of a cited file inside root.
function readSnippet(root, loc) {
  const unavailable = (why) => ({ snippet: `${UNAVAILABLE}${why})`, endLine: loc.endLine, missing: true });
  let file;
  try {
    file = resolveInRoot(root, loc.path);
  } catch {
    return unavailable("path is outside the repository");
  }
  let stat;
  try { stat = fs.statSync(file); } catch { return unavailable("file not found"); }
  if (!stat.isFile()) return unavailable("not a regular file");
  if (stat.size > MAX_SOURCE_BYTES) return unavailable("file too large");
  let lines;
  try { lines = fs.readFileSync(file, "utf8").split(/\r?\n/); } catch { return unavailable("file not readable"); }
  if (lines.length && lines.at(-1) === "") lines.pop();
  if (loc.startLine > lines.length) return unavailable(`line ${loc.startLine} is past the end of the file`);
  const last = Math.min(loc.endLine, lines.length, loc.startLine + MAX_SNIPPET_LINES - 1);
  return { snippet: lines.slice(loc.startLine - 1, last).map(clipLine).join("\n"), endLine: last };
}

const overlaps = (a, b) => a.path === b.path && a.startLine <= b.endLine && b.startLine <= a.endLine;

// Report evidence entries whose cited source could not be read; they never support a pass.
const unreadable = new WeakSet();

function reportEvidence(finding, evById, root) {
  const linked = finding.evidenceIds.map((id) => evById.get(id)).filter((e) => e && e.location);
  const used = new Set();
  const out = [];
  const push = (loc, ev) => {
    const fromScan = ev && typeof ev.snippet === "string" && ev.snippet !== "";
    const at = fromScan ? ev.location : loc;
    const { snippet, endLine, missing } = fromScan ? clipSnippet(ev.snippet, at.startLine, at.endLine) : readSnippet(root, at);
    if (out.some((e) => e.path === at.path && e.start_line === at.startLine)) return;
    out.push({
      path: at.path, start_line: at.startLine, end_line: endLine, snippet,
      tool: ev ? ev.tool : "agent", rule_id: ev ? ev.ruleId || "-" : "-",
    });
    if (missing) unreadable.add(out.at(-1));
  };
  for (const loc of finding.evidence) {
    const ev = linked.find((e) => !used.has(e) && overlaps(e.location, loc));
    if (ev) used.add(ev);
    push(loc, ev);
  }
  for (const ev of linked) if (!used.has(ev)) push(ev.location, ev);
  return out;
}

// ---- aggregation ----

const worst = (items, rank) => items.reduce((w, x) => (w === null || rank[x] > rank[w] ? x : w), null);
const isoSeconds = (iso) => String(iso).replace(/\.\d+Z$/, "Z");
const clipDetail = (s) => (s.length > MAX_DETAIL_CHARS ? s.slice(0, MAX_DETAIL_CHARS) + "…" : s);

function controlStatus(control, list) {
  let status = worst(list.map((f) => f.status), STATUS_RANK) ?? "unknown";
  if (status === "pass") {
    const located = list.some((f) => f.status === "pass" &&
      f.evidence.some((e) => e.path && e.start_line >= 1 && !unreadable.has(e)));
    if (!located) status = "unknown"; // no pass without a readable cited file and line range
    else if (control.orgEvidenceRequired) status = "partial";
  }
  return status;
}

function runLimitation(r) {
  const detail = r.detail ? ` (${clipDetail(r.detail)})` : "";
  switch (r.status) {
    case "missing": return `${r.name} is not installed${detail}, so its checks were not run.`;
    case "failed": return `${r.name} failed${detail}; it contributed no evidence.`;
    case "timeout": return `${r.name} timed out${detail}; it contributed no evidence.`;
    case "skipped":
      return r.consent === "declined"
        ? `${r.name} was skipped because the user declined to run the project's own build tools${detail}.`
        : `${r.name} was skipped${detail}.`;
    default:
      return r.consent === "user_approved"
        ? `${r.name} ran the project's own build tooling with user approval.`
        : null;
  }
}

export function buildReportData({ catalog, findings, evidence = [], profile, runs = [], prov }) {
  const controlsById = new Map(catalog.controls.map((c) => [c.id, c]));
  for (const f of findings) {
    if (!controlsById.has(f.controlId)) {
      throw new UsageError(`finding ${f.id} cites unknown control "${f.controlId}"`);
    }
  }
  const evById = new Map(evidence.map((e) => [e.id, e]));

  const reportFindings = findings.map((f) => ({
    id: f.id, control_id: f.controlId, severity: f.severity, status: f.status, title: f.title,
    explanation: f.explanation, recommendation: f.recommendation, confidence: f.confidence,
    provenance: f.provenance, evidence: reportEvidence(f, evById, profile.root),
    missing_org_evidence: [...new Set(f.missingOrgEvidence)],
  }));

  const controls = catalog.controls.map((c) => {
    const list = reportFindings.filter((f) => f.control_id === c.id);
    return {
      id: c.id, title: c.title, reference: c.reference, reference_url: c.referenceUrl,
      assessment: c.assessment, org_evidence_required: c.orgEvidenceRequired,
      status: controlStatus(c, list),
      severity: worst(list.map((f) => f.severity), SEVERITY_RANK) ?? c.defaultSeverity,
    };
  });

  const org = new Map();
  for (const f of reportFindings) {
    for (const title of f.missing_org_evidence) {
      if (!org.has(title)) org.set(title, new Set());
      org.get(title).add(f.control_id);
    }
  }
  const org_evidence = [...org].map(([title, ids]) => ({
    title,
    description: "Needed to assess " + [...ids].map((id) => `${id} (${controlsById.get(id).title})`).join(", ") + ".",
    controls: [...ids],
  }));

  const limitations = [
    ...runs.map(runLimitation).filter(Boolean),
    ...controls.filter((c) => c.status === "unknown").map((c) =>
      `${c.id} (${c.title}) is unknown: the available evidence was not enough to decide it.` +
      (c.org_evidence_required ? " It depends on records the organization holds." : "")),
    "Absence of a finding is not evidence of compliance. Only code in the audited directory was read; runtime behaviour and production configuration were not examined.",
  ];
  if (reportFindings.some((f) => f.confidence === "low" || f.provenance === "ai_inference")) {
    limitations.push("Findings with low confidence or AI-inference provenance should be confirmed by an engineer before action.");
  }

  return {
    meta: {
      framework: catalog.framework,
      framework_title: catalog.title,
      project: path.basename(path.resolve(profile.root)),
      repo: profile.root,
      commit: profile.gitSha ?? "",
      git_dirty: profile.gitSha ? profile.gitDirty : false,
      assessed_at: isoSeconds(prov.assessedAt),
      skill_version: prov.skillVersion,
      catalog_version: prov.catalogVersion ?? catalog.version,
      ruleset_version: prov.rulesetVersion,
      languages: { ...profile.languages },
      frameworks: [...profile.frameworks],
      datastores: [...profile.datastores],
      build_tools_ran: prov.buildToolsRan,
      disclaimer: DISCLAIMER,
    },
    scanners: runs.map((r) => ({
      name: r.name, version: r.version ?? "-", status: r.status, consent: r.consent,
      evidence_count: r.evidenceCount, detail: clipDetail(r.detail),
    })),
    controls,
    findings: reportFindings,
    org_evidence,
    limitations,
  };
}

// Embeds data at the single placeholder. "<" is escaped so no string can close the
// <script> element or open a comment; the function replacer keeps "$&", "$`", "$'" literal.
export function renderReport(template, data) {
  if (template.split(PLACEHOLDER).length !== 2) {
    throw new Error(`template must contain exactly one ${PLACEHOLDER} placeholder`);
  }
  const json = JSON.stringify(data).replace(/</g, "\\u003c");
  return template.replace(PLACEHOLDER, () => json);
}

// ---- files ----

function readJson(file, what) {
  let text;
  try { text = fs.readFileSync(file, "utf8"); } catch {
    throw new UsageError(`missing ${what}: ${file} (run scan.mjs and assess.mjs with the same --out first)`);
  }
  try { return JSON.parse(text); } catch (e) { throw new UsageError(`${file} is not valid JSON: ${e.message}`); }
}

const listOf = (v, key) => (Array.isArray(v) ? v : v?.[key]);

function checkAll(list, validate, file) {
  if (!Array.isArray(list)) throw new UsageError(`${file} must contain an array`);
  const errors = list.flatMap((x, i) => validate(x).map((e) => `${file} [${i}] ${e}`));
  if (errors.length) throw new UsageError(errors.slice(0, 20).join("\n"));
  return list;
}

function catalogFor(framework) {
  const catalog = loadCatalog(framework);
  const errors = validateCatalog(catalog);
  if (errors.length) throw new Error(`catalog ${framework} is invalid:\n${errors.slice(0, 20).join("\n")}`);
  return catalog;
}

export function writeReport({ framework, out, catalog = null }) {
  const name = reportFileName(framework);
  const work = path.join(out, ".work");
  if (!fs.existsSync(work)) throw new UsageError(`no working directory ${work}; run scan.mjs with --out ${out} first`);
  const profile = readJson(path.join(work, "profile.json"), "profile");
  const profileErrors = validateProfile(profile);
  if (profileErrors.length) throw new UsageError(profileErrors.map((e) => `profile.json ${e}`).join("\n"));
  const evidence = checkAll(listOf(readJson(path.join(work, "evidence.json"), "evidence"), "evidence"), validateEvidence, "evidence.json");
  const runs = checkAll(listOf(readJson(path.join(work, "runs.json"), "scanner runs"), "runs"), validateScannerRun, "runs.json");
  const findingsFile = `findings.${framework}.json`;
  const findings = checkAll(listOf(readJson(path.join(work, findingsFile), "findings"), "findings"), validateFinding, findingsFile);
  const foreign = findings.filter((f) => f.framework !== framework).map((f) => f.id);
  if (foreign.length) throw new UsageError(`${findingsFile}: findings for another framework: ${foreign.join(", ")}`);
  catalog ??= catalogFor(framework);
  const prov = collectProvenance({ runs, catalog });
  const data = buildReportData({ catalog, findings, evidence, profile, runs, prov });
  const template = fs.readFileSync(path.join(SKILL_DIR, "assets", "report-template.html"), "utf8");
  const file = path.join(out, name);
  fs.writeFileSync(file, renderReport(template, data));
  return file;
}

// ---- CLI ----

const USAGE = `usage: node report.mjs --framework <${FRAMEWORKS.join("|")}> --out DIR`;

function insideRoot(dir, root) {
  try {
    const d = fs.realpathSync(dir), r = fs.realpathSync(root);
    return d === r || d.startsWith(r + path.sep);
  } catch { return false; }
}

function main(argv) {
  let values;
  try {
    ({ values } = parseArgs({ args: argv, options: { framework: { type: "string" }, out: { type: "string" } } }));
  } catch (e) {
    console.error(`${e.message}\n${USAGE}`);
    return 2;
  }
  if (!values.framework || !FRAMEWORKS.includes(values.framework)) {
    console.error(`--framework must be one of: ${FRAMEWORKS.join(", ")}\n${USAGE}`);
    return 2;
  }
  if (!values.out) {
    console.error(`--out DIR is required\n${USAGE}`);
    return 2;
  }
  try {
    const file = writeReport({ framework: values.framework, out: values.out });
    try {
      const { root } = JSON.parse(fs.readFileSync(path.join(values.out, ".work", "profile.json"), "utf8"));
      if (insideRoot(values.out, root)) console.error(`warning: ${values.out} is inside the audited repository`);
    } catch { /* already validated */ }
    console.log(file);
    return 0;
  } catch (e) {
    console.error(e.message);
    return e instanceof UsageError ? 2 : 3;
  }
}

function isMain() {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch { return false; }
}
if (isMain()) process.exitCode = main(process.argv.slice(2));
