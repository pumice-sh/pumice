import { classifyHighRiskPaths, parseUnifiedDiffPaths } from "../../../actions/pumice-run/src/sync.mjs";

const VALID_SEVERITIES = new Set(["high", "medium", "low"]);
const VALID_REPRO_SIGNALS = new Set(["nonzero_exit", "zero_exit"]);

export function normalizeSafeRelPath(raw, label = "path") {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error(`Hypothesis ${label} must be a non-empty string`);
  }
  const trimmed = raw.trim();
  if (trimmed.includes("\0") || trimmed.includes("\\")) {
    throw new Error(`Unsafe ${label} \`${trimmed}\`: contains NUL or backslash`);
  }
  if (trimmed.startsWith("/")) {
    throw new Error(`Unsafe ${label} \`${trimmed}\`: must be relative`);
  }
  const clean = trimmed.replace(/^\.\//, "");
  const parts = clean.split("/");
  if (parts.some((p) => !p || p === "." || p === "..")) {
    throw new Error(`Unsafe ${label} \`${trimmed}\`: contains traversal or empty segment`);
  }
  if (parts.some((p) => p.toLowerCase() === ".git")) {
    throw new Error(`Unsafe ${label} \`${trimmed}\`: touches .git`);
  }
  return clean;
}

export function validateHypothesis(raw, idx = 0) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Hypothesis #${idx + 1} must be a JSON object`);
  }

  const id =
    typeof raw.id === "string" && raw.id.trim() ? raw.id.trim() : `hyp-${idx + 1}`;
  if (typeof raw.title !== "string" || !raw.title.trim()) {
    throw new Error(`Hypothesis \`${id}\` missing non-empty title`);
  }

  const severity =
    typeof raw.severity === "string" ? raw.severity.trim().toLowerCase() : "medium";
  if (!VALID_SEVERITIES.has(severity)) {
    throw new Error(
      `Hypothesis \`${id}\` invalid severity \`${raw.severity}\` (expected high, medium, or low)`,
    );
  }

  const file = normalizeSafeRelPath(raw.file, `file (${id})`);
  const line = Number(raw.line);
  if (!Number.isInteger(line) || line <= 0) {
    throw new Error(`Hypothesis \`${id}\` line must be a positive integer`);
  }

  if (typeof raw.summary !== "string" || !raw.summary.trim()) {
    throw new Error(`Hypothesis \`${id}\` missing non-empty summary`);
  }

  if (typeof raw.verify_command !== "string" || !raw.verify_command.trim()) {
    throw new Error(`Hypothesis \`${id}\` missing non-empty verify_command`);
  }

  const reproSignal =
    typeof raw.repro_signal === "string" && raw.repro_signal.trim()
      ? raw.repro_signal.trim().toLowerCase()
      : "nonzero_exit";
  if (!VALID_REPRO_SIGNALS.has(reproSignal)) {
    throw new Error(
      `Hypothesis \`${id}\` invalid repro_signal \`${raw.repro_signal}\` (expected nonzero_exit or zero_exit)`,
    );
  }

  const rawPocs = raw.poc_files === undefined ? [] : raw.poc_files;
  if (!Array.isArray(rawPocs)) {
    throw new Error(`Hypothesis \`${id}\` poc_files must be an array`);
  }
  const pocFiles = rawPocs.map((poc, pIdx) => {
    if (!poc || typeof poc !== "object" || Array.isArray(poc)) {
      throw new Error(`Hypothesis \`${id}\` poc_files[${pIdx}] must be an object`);
    }
    const path = normalizeSafeRelPath(poc.path, `poc_files[${pIdx}].path (${id})`);
    if (typeof poc.content !== "string") {
      throw new Error(`Hypothesis \`${id}\` poc_files[${pIdx}].content must be a string`);
    }
    const mode =
      typeof poc.mode === "string" && /^[0-7]{3,4}$/.test(poc.mode.trim())
        ? poc.mode.trim()
        : "0644";
    return { path, content: poc.content, mode };
  });

  let suggestedPatch = "";
  if (raw.suggested_patch !== undefined && raw.suggested_patch !== null) {
    if (typeof raw.suggested_patch !== "string") {
      throw new Error(`Hypothesis \`${id}\` suggested_patch must be a string`);
    }
    suggestedPatch = raw.suggested_patch;
  }

  return {
    id,
    title: raw.title.trim(),
    severity,
    file,
    line,
    summary: raw.summary.trim(),
    poc_files: pocFiles,
    verify_command: raw.verify_command,
    repro_signal: reproSignal,
    suggested_patch: suggestedPatch,
  };
}

export function validateHypothesesList(list) {
  if (!Array.isArray(list)) {
    throw new Error("Hypotheses payload must be a JSON array or { hypotheses: [...] }");
  }
  return list.map((item, idx) => validateHypothesis(item, idx));
}

export function guardSuggestedPatch(patchText, { allowHighRisk = false } = {}) {
  if (!patchText || !String(patchText).trim()) {
    return { status: "none", paths: [], warnings: [] };
  }
  const paths = parseUnifiedDiffPaths(patchText);
  const warnings = classifyHighRiskPaths(paths);
  if (warnings.length > 0 && !allowHighRisk) {
    return { status: "blocked", paths, warnings };
  }
  return { status: "safe", paths, warnings };
}
