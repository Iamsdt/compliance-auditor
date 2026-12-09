// Deterministic part of the assessment: catalog RuleSpecs matched against scanner evidence,
// and which scanner gaps (missing, failed, timed out, skipped without consent) touch a control.

// Evidence categories each scanner can produce. semgrep is left out on purpose: it only
// refines ast-grep's pii-log check, so a missing semgrep leaves no category unchecked.
export const SCANNER_CATEGORIES = Object.freeze({
  "ast-grep": Object.freeze(["ai_systems", "consent", "crypto", "database_access", "data_subject_rights", "logging_errors", "personal_data_inventory"]),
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
  "ai-without-disclosure": "AI used but no AI disclosure to users found",
  "credentials": "Possible hard-coded secrets in the repository",
  "dependencies": "Dependencies with known vulnerabilities",
});

// Supporting evidence for absence checks. An absence inference has no location of its own, so
// its finding would cite no file:line. Each derived check below is paired with the scanner items
// it was inferred from (the routes searched for an erasure endpoint, the trackers that make GPC
// handling relevant, the AI SDK calls that make an AI disclosure relevant); those are attached to
// the finding as context, never as violations, and the finding's confidence still comes from the
// inference alone. `listLabel` is the prefix under which
// the inference message lists the same items; it is cut from the explanation when context is
// attached, so the items are not listed twice.
// A fixed mapping rather than a catalog `contextChecks` key: all derived checks are produced by
// the ast-grep adapter (deriveAbsence), not by catalogs, so the pairing belongs with the code.
const CONTEXT_CHECKS = Object.freeze({
  "no-erasure-endpoint": Object.freeze({
    source: "route-inventory",
    heading: "Routes searched (listed as context, not violations):",
    reportHeading: "Routes searched (not violations)",
    listLabel: "Routes:",
  }),
  "tracker-without-gpc": Object.freeze({
    source: "tracker-sdk",
    heading: "Trackers found (listed as context, not violations):",
    reportHeading: "Trackers found (not violations)",
    listLabel: "Trackers:",
  }),
  "ai-without-disclosure": Object.freeze({
    source: "ai-sdk",
    heading: "AI SDK calls found (listed as context, not violations):",
    reportHeading: "AI SDK calls found (not violations)",
    listLabel: "AI SDKs:",
  }),
});

export const GENERIC_CONTEXT_HEADING = "Context (not violations)";

// Report heading for a finding's context evidence, from the scanner ruleIds the context locations
// link to. One kind of known context gets its specific heading; mixed, unknown or unlinked context
// (e.g. an agent judgment marking a location as context) keeps the generic one.
export function contextHeading(ruleIds) {
  const labels = new Set(ruleIds.map((id) =>
    Object.values(CONTEXT_CHECKS).find((spec) => spec.source === id)?.reportHeading ?? null));
  const [only] = labels;
  return labels.size === 1 && only ? only : GENERIC_CONTEXT_HEADING;
}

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
    if (!items.length) continue;
    const spec = rule.when.check === undefined ? undefined : CONTEXT_CHECKS[rule.when.check];
    const all = spec ? evidence.filter((ev) => ev.ruleId === spec.source) : [];
    const context = all.slice(0, MAX_LISTED);
    out.push({ rule, key: ruleKey(rule), items, context, contextMore: all.length - context.length });
  }
  return out;
}

export function highestConfidence(items) {
  return items.reduce((best, ev) => (CONFIDENCE_RANK[ev.confidence] > CONFIDENCE_RANK[best] ? ev.confidence : best), "low");
}

const located = (ev, text) => `- ${ev.location ? `${ev.location.path}:${ev.location.startLine}: ` : ""}${text}`;

export function describeMatches(rule, items, context = [], contextMore = 0) {
  const label = ruleKey(rule);
  const spec = rule.when.check === undefined ? undefined : CONTEXT_CHECKS[rule.when.check];
  const withContext = Boolean(spec && context.length);
  const text = (ev) => {
    const msg = String(ev.message);
    if (!withContext) return msg;
    const at = msg.lastIndexOf(` ${spec.listLabel} `);
    return at >= 0 ? `${msg.slice(0, at)} ${spec.listLabel} see below.` : msg;
  };
  const lines = items.slice(0, MAX_LISTED).map((ev) => located(ev, text(ev)));
  const more = items.length > MAX_LISTED ? [`- and ${items.length - MAX_LISTED} more`] : [];
  const head = `${items.length} scanner match${items.length === 1 ? "" : "es"} for ${label}:`;
  const ctx = withContext
    ? ["", spec.heading, ...context.map((ev) => located(ev, ev.message)),
      ...(contextMore > 0 ? [`- and ${contextMore} more`] : [])]
    : [];
  return [head, ...lines, ...more, ...ctx].join("\n");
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
