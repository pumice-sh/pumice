import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { promisify } from "node:util";

import { validateHypothesesList } from "./schema.mjs";

const defaultExecFile = promisify(execFile);

export function truncateUtf8(text, maxBytes, suffix = "\n... [diff truncated]\n") {
  const buf = Buffer.from(text, "utf8");
  if (buf.length <= maxBytes) {
    return text;
  }
  const slice = buf.subarray(0, Math.max(0, maxBytes));
  return `${slice.toString("utf8")}${suffix}`;
}

export async function readPrDiff({
  repoDir = ".",
  baseRef = "",
  headRef = "",
  diffFile = "",
  maxDiffBytes = 131072,
  execFileImpl = defaultExecFile,
} = {}) {
  let diff = "";
  if (diffFile) {
    diff = await readFile(diffFile, "utf8");
  } else {
    const args = ["-C", repoDir, "diff"];
    if (baseRef && headRef) {
      args.push(`${baseRef}...${headRef}`);
    } else if (baseRef) {
      args.push(baseRef);
    } else {
      args.push("HEAD");
    }
    const { stdout } = await execFileImpl("git", args, {
      maxBuffer: Math.max(4 * 1024 * 1024, maxDiffBytes * 2),
    });
    diff = stdout || "";
  }
  return truncateUtf8(diff, maxDiffBytes);
}

export async function loadHypothesesFromFile(filePath, maxHypotheses = 20) {
  const raw = await readFile(filePath, "utf8");
  const parsed = JSON.parse(raw);
  const items = Array.isArray(parsed) ? parsed : parsed?.hypotheses;
  const validated = validateHypothesesList(items);
  return validated.slice(0, maxHypotheses);
}

export function extractJsonPayload(rawText) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) {
    throw new Error("LLM returned empty response");
  }
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  try {
    return JSON.parse(candidate);
  } catch {
    const objStart = candidate.indexOf("{");
    const objEnd = candidate.lastIndexOf("}");
    if (objStart >= 0 && objEnd > objStart) {
      return JSON.parse(candidate.slice(objStart, objEnd + 1));
    }
    throw new Error("Could not parse JSON hypotheses from LLM response");
  }
}

export async function proposeWithOpenAICompat({
  diffText,
  baseUrl,
  model,
  apiKey,
  maxHypotheses = 5,
  fetchImpl = fetch,
}) {
  if (!baseUrl || !model || !apiKey) {
    throw new Error("OpenAI-compatible proposer requires baseUrl, model, and apiKey");
  }
  const cleanBase = baseUrl.trim().replace(/\/+$/, "");
  const systemPrompt = [
    "You are an execution-verified code reviewer.",
    `Propose at most ${maxHypotheses} concrete bug hypotheses from the PR diff.`,
    "Each hypothesis MUST include a self-contained PoC/test command runnable inside /bin/sh -euc.",
    "Return ONLY valid JSON with shape:",
    '{ "hypotheses": [{ "id": "...", "title": "...", "severity": "high|medium|low", "file": "rel/path", "line": 1, "summary": "...", "poc_files": [{ "path": "rel/poc", "content": "..." }], "verify_command": "...", "repro_signal": "nonzero_exit", "suggested_patch": "" }] }',
  ].join("\n");

  const res = await fetchImpl(`${cleanBase}/chat/completions`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model,
      temperature: 0.1,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: `PR diff:\n\n${diffText}` },
      ],
    }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`LLM chat/completions failed (HTTP ${res.status}): ${errText}`);
  }

  const data = await res.json();
  const content = data?.choices?.[0]?.message?.content;
  const parsed = extractJsonPayload(content);
  const items = Array.isArray(parsed) ? parsed : parsed?.hypotheses;
  return validateHypothesesList(items).slice(0, maxHypotheses);
}
