// Shared data shapes and validators. Each validateX(obj) returns string[] of
// errors, each starting with a JSON path ("$.location.startLine ..."). Unknown keys are errors.
import { createHash } from "node:crypto";

const freeze = (list) => Object.freeze([...list]);

export const STATUS = freeze(["pass", "fail", "partial", "unknown", "not_applicable"]);
export const SEVERITY = freeze(["critical", "high", "medium", "low", "info"]);
export const CONFIDENCE = freeze(["high", "medium", "low"]);
export const PROVENANCE = freeze(["scanner", "source_inspection", "ai_inference"]);
export const SCANNER_STATUS = freeze(["ok", "missing", "failed", "timeout", "skipped"]);
export const EVIDENCE_ROLE = freeze(["evidence", "context"]);
export const CONSENT = freeze(["not_needed", "user_approved", "declined"]);
export const EVIDENCE_CATEGORY = freeze([
  "authn_authz", "credentials", "crypto", "sensitive_data", "logging_errors",
  "input_validation", "dependencies", "file_storage", "session_tokens", "database_access",
  "personal_data_inventory", "data_subject_rights", "consent", "retention", "ai_systems",
]);

// ---- field checkers: (value, path, errors) => void ----
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v, p, e) => { if (typeof v !== "string") e.push(`${p} must be a string`); };
const bool = (v, p, e) => { if (typeof v !== "boolean") e.push(`${p} must be a boolean`); };
const int = (v, p, e) => { if (!Number.isInteger(v) || v < 0) e.push(`${p} must be a non-negative integer`); };
const oneOf = (list) => (v, p, e) => { if (!list.includes(v)) e.push(`${p} must be one of ${list.join(" | ")}`); };
const nullable = (check) => (v, p, e) => { if (v !== null) check(v, p, e); };
const arrayOf = (check) => (v, p, e) => {
  if (!Array.isArray(v)) return e.push(`${p} must be an array`);
  v.forEach((x, i) => check(x, `${p}[${i}]`, e));
};
const mapOf = (check) => (v, p, e) => {
  if (!isObj(v)) return e.push(`${p} must be an object`);
  for (const [k, x] of Object.entries(v)) check(x, `${p}.${k}`, e);
};

// Object with exactly these keys, each checked by its checker.
const shape = (spec) => (v, p, e) => {
  if (!isObj(v)) return e.push(`${p} must be an object`);
  for (const k of Object.keys(v)) if (!Object.hasOwn(spec, k)) e.push(`${p}.${k} is an unknown key`);
  for (const [k, check] of Object.entries(spec)) {
    if (!Object.hasOwn(v, k)) e.push(`${p}.${k} is required`);
    else check(v[k], `${p}.${k}`, e);
  }
};

const posixRelPath = (v, p, e) => {
  if (typeof v !== "string" || v === "") return e.push(`${p} must be a non-empty string`);
  if (v.includes("\\")) e.push(`${p} must use POSIX separators`);
  if (v.startsWith("/") || /^[A-Za-z]:/.test(v)) e.push(`${p} must be repo-relative, not absolute`);
  const segs = v.split("/");
  if (segs.includes("..")) e.push(`${p} must not contain ".."`);
  if (segs.includes(".")) e.push(`${p} must not contain "." segments`);
  if (!v.startsWith("/") && segs.includes("")) e.push(`${p} must not contain empty segments (// or a trailing /)`);
};

const locationShape = shape({ path: posixRelPath, startLine: int, endLine: int });
const checkLocation = (v, p, e) => {
  locationShape(v, p, e);
  if (isObj(v) && Number.isInteger(v.startLine) && Number.isInteger(v.endLine)) {
    if (v.startLine < 1) e.push(`${p}.startLine must be >= 1`);
    if (v.endLine < v.startLine) e.push(`${p}.endLine must be >= startLine`);
  }
};

// A finding's cited location. `role` is optional (absent means "evidence"); "context" marks a
// location listed for orientation only (routes searched, trackers found), never as a violation.
const findingLocation = (v, p, e) => {
  if (isObj(v) && Object.hasOwn(v, "role")) {
    oneOf(EVIDENCE_ROLE)(v.role, `${p}.role`, e);
    const { role, ...rest } = v;
    return checkLocation(rest, p, e);
  }
  checkLocation(v, p, e);
};

const evidenceShape = shape({
  id: str, tool: str, ruleId: str, category: oneOf(EVIDENCE_CATEGORY),
  location: nullable(checkLocation), message: str, snippet: nullable(str),
  severity: oneOf(SEVERITY), confidence: oneOf(CONFIDENCE), provenance: oneOf(PROVENANCE),
});
const profileShape = shape({
  root: str, linesByLanguage: mapOf(int), frameworks: arrayOf(str), packageManagers: arrayOf(str),
  datastores: arrayOf(str), gitSha: nullable(str), gitDirty: nullable(bool),
});
const scannerRunShape = shape({
  name: str, version: nullable(str), status: oneOf(SCANNER_STATUS), detail: str,
  evidenceCount: int, consent: oneOf(CONSENT),
});
const findingShape = shape({
  id: str, framework: str, controlId: str, title: str, severity: oneOf(SEVERITY), status: oneOf(STATUS),
  evidence: arrayOf(findingLocation), evidenceIds: arrayOf(str), explanation: str, recommendation: str,
  confidence: oneOf(CONFIDENCE), provenance: oneOf(PROVENANCE), missingOrgEvidence: arrayOf(str),
});

export { isObj, bool, oneOf, arrayOf, shape };

const validator = (check) => (obj) => {
  const errors = [];
  check(obj, "$", errors);
  return errors;
};

export const validateLocation = validator(checkLocation);
export const validateEvidence = validator(evidenceShape);
export const validateProfile = validator(profileShape);
export const validateScannerRun = validator(scannerRunShape);
export const validateFinding = validator(findingShape);

export function evidenceId({ tool, ruleId, path, startLine }) {
  const hash = createHash("sha1").update(`${tool}|${ruleId}|${path}|${startLine}`).digest("hex");
  return "EV-" + hash.slice(0, 10);
}
