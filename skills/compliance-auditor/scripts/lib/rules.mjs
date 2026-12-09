// Deterministic part of the assessment: catalog RuleSpecs matched against scanner evidence,
// and which scanner gaps (missing, failed, timed out, skipped without consent) touch a control.

// Evidence categories each scanner can produce. semgrep is left out on purpose: it only
// refines ast-grep's pii-log check, so a missing semgrep leaves no category unchecked.
export const SCANNER_CATEGORIES = Object.freeze({
  "ast-grep": Object.freeze(["consent", "crypto", "database_access", "data_subject_rights", "logging_errors", "personal_data_inventory"]),
  gitleaks: Object.freeze(["credentials"]),
  "npm-audit": Object.freeze(["dependencies"]),
  eslint: Object.freeze(["input_validation"]),
  clippy: Object.freeze(["input_validation"]),
});

// Short human titles for scanner-rule findings, by check name or category.
const CHECK_TITLES = Object.freeze({
  "weak-hash": "Weak hash algorithm (MD5 or SHA-1) in use",
  "sql-concat": "SQL query built by string concatenation",
  "tls-verify-disabled": "TLS certificate verification switched off",
  "pii-log": "Personal data written to logs",
  "no-erasure-endpoint": "No account deletion endpoint found",
  "tracker-without-gpc": "Trackers present but no Global Privacy Control handling found",
  "credentials": "Possible hard-coded secrets in the repository",
  "dependencies": "Dependencies with known vulnerabilities",
});

const CONFIDENCE_RANK = { low: 0, medium: 1, high: 2 };
const MAX_LISTED = 20;

export function ruleMatches(rule, ev) {
  const { check, category } = rule.when;
  return (check === undefined || ev.ruleId === check) && (category === undefined || ev.category === category);
}

const ruleKey = (rule) => rule.when.check ?? rule.when.category;

export function ruleTitle(rule, control) {
  return CHECK_TITLES[rule.when.check] ?? CHECK_TITLES[rule.when.category] ?? `${control.title}: ${ruleKey(rule)} matched`;
}

// One entry per rule of the control that matched at least one evidence item.
export function matchRules(control, evidence) {
  const out = [];
  for (const rule of control.rules) {
    const items = evidence.filter((ev) => ruleMatches(rule, ev));
    if (items.length) out.push({ rule, key: ruleKey(rule), items });
  }
  return out;
}

export function highestConfidence(items) {
  return items.reduce((best, ev) => (CONFIDENCE_RANK[ev.confidence] > CONFIDENCE_RANK[best] ? ev.confidence : best), "low");
}

export function describeMatches(rule, items) {
  const label = ruleKey(rule);
  const lines = items.slice(0, MAX_LISTED).map((ev) => {
    const where = ev.location ? `${ev.location.path}:${ev.location.startLine}: ` : "";
    return `- ${where}${ev.message}`;
  });
  const more = items.length > MAX_LISTED ? [`- and ${items.length - MAX_LISTED} more`] : [];
  const head = `${items.length} scanner match${items.length === 1 ? "" : "es"} for ${label}:`;
  return [head, ...lines, ...more].join("\n");
}

export function isGap(run) {
  return ["missing", "failed", "timeout"].includes(run.status) || (run.status === "skipped" && run.consent === "declined");
}

export function gapReason(run) {
  if (run.status === "skipped") return `${run.name} was skipped (the user declined to run the project's build tools)`;
  if (run.status === "missing") return `${run.name} is not installed`;
  if (run.status === "timeout") return `${run.name} timed out`;
  return `${run.name} failed`;
}

// Scanner runs that could have produced evidence for this control but did not run.
export function scannerGaps(control, runs) {
  return runs.filter((r) => isGap(r) &&
    (SCANNER_CATEGORIES[r.name] ?? []).some((c) => control.evidenceCategories.includes(c)));
}
