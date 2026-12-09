export const COMMENT_MARKER = "<!-- pumice-verified-ai-review -->";

function clipText(raw, maxBytes = 2048) {
  if (!raw) return "";
  const buf = Buffer.from(String(raw), "utf8");
  if (buf.length <= maxBytes) return String(raw).trimEnd();
  return `${buf.subarray(0, maxBytes).toString("utf8").trimEnd()}\n... [output clipped]`;
}

function renderPatchSection(finding) {
  const guard = finding.patch_guard;
  if (!guard || guard.status === "none") {
    return "";
  }
  if (guard.status === "blocked") {
    const reasons = guard.warnings.map((w) => `\`${w.path}\` (${w.reason})`).join(", ");
    return `\n> **Warning (\`merge_guard\`)**: suggested patch was blocked because it touches high-risk paths: ${reasons}.\n`;
  }
  return `\n**Suggested patch (\`merge_guard\` passed)**:\n\n\`\`\`diff\n${finding.suggested_patch.trimEnd()}\n\`\`\`\n`;
}

export function formatMarkdownReport(reviewResult) {
  const m = reviewResult.metrics;
  const verified = reviewResult.results.filter((r) => r.verdict === "verified");
  const lines = [
    COMMENT_MARKER,
    "## Pumice Execution-Verified AI Review",
    "",
  ];

  if (verified.length === 0) {
    lines.push(
      `No bug hypotheses reproduced in isolated KVM sandboxes (**${m.false_positive_count}** false positive(s) rolled back and silently suppressed).`,
      "",
    );
  } else {
    lines.push(
      `Reproduced **${verified.length}** verified issue(s) inside isolated microVMs (**${m.false_positive_count}** false positive(s) suppressed after rollback).`,
      "",
    );

    for (const f of verified) {
      const output = [clipText(f.stdout, 1024), clipText(f.stderr, 1024)]
        .filter(Boolean)
        .join("\n--- stderr ---\n");
      lines.push(
        `### [${f.severity.toUpperCase()}] ${f.title}`,
        `- **Location**: \`${f.file}:${f.line}\` (\`${f.id}\`)`,
        `- **Summary**: ${f.summary}`,
        `- **Reproduction**: \`${f.verify_command.replace(/\s+/g, " ").trim()}\` -> exit \`${f.exit_code}\` (${f.duration_ms} ms, rollback: \`${f.rollback_mode}\` ${f.rollback_us} us)`,
      );
      if (output) {
        lines.push("", "<details>", "<summary>Captured reproduction output</summary>", "", "```text", output, "```", "</details>");
      }
      const patchMd = renderPatchSection(f);
      if (patchMd) lines.push(patchMd.trimEnd());
      lines.push("");
    }
  }

  const pct = (m.false_positive_suppression_rate * 100).toFixed(1);
  lines.push(
    "### Verification Telemetry",
    "| Metric | Value |",
    "|---|---|",
    `| Candidates tested | ${m.total_candidates} |`,
    `| Verified (reported) | ${m.verified_count} |`,
    `| False positives (suppressed) | ${m.false_positive_count} (${pct}%) |`,
    `| Execution errors | ${m.error_count} |`,
    `| Rollbacks (in-place / cleanup) | ${m.in_place_rollbacks} / ${m.workspace_cleanups} (avg ${m.avg_rollback_us} us, max ${m.max_rollback_us} us) |`,
    `| Total verification time | ${m.total_duration_ms} ms |`,
    `| Fleet target | host \`${reviewResult.host_id || "none"}\` / sandbox \`${reviewResult.sandbox_id || "none"}\` |`,
    "",
  );
  return `${lines.join("\n")}\n`;
}

export async function postOrUpdateGitHubPrComment({
  repo,
  prNumber,
  token,
  body,
  apiUrl = "https://api.github.com",
  fetchImpl = fetch,
}) {
  if (!repo || !prNumber || !token) {
    throw new Error("Posting PR comment requires repo, prNumber, and token");
  }
  const cleanApi = apiUrl.replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  const listUrl = `${cleanApi}/repos/${repo}/issues/${prNumber}/comments?per_page=100`;
  const listRes = await fetchImpl(listUrl, { method: "GET", headers });
  if (!listRes.ok) {
    throw new Error(`GET ${listUrl} failed (HTTP ${listRes.status}): ${await listRes.text()}`);
  }
  const comments = await listRes.json();
  const existing = Array.isArray(comments)
    ? comments.find((c) => typeof c?.body === "string" && c.body.includes(COMMENT_MARKER))
    : null;

  if (existing) {
    const patchUrl = `${cleanApi}/repos/${repo}/issues/comments/${existing.id}`;
    const patchRes = await fetchImpl(patchUrl, {
      method: "PATCH",
      headers,
      body: JSON.stringify({ body }),
    });
    if (!patchRes.ok) {
      throw new Error(`PATCH ${patchUrl} failed (HTTP ${patchRes.status}): ${await patchRes.text()}`);
    }
    const updated = await patchRes.json();
    return { action: "updated", id: updated.id, htmlUrl: updated.html_url || "" };
  }

  const createUrl = `${cleanApi}/repos/${repo}/issues/${prNumber}/comments`;
  const createRes = await fetchImpl(createUrl, {
    method: "POST",
    headers,
    body: JSON.stringify({ body }),
  });
  if (!createRes.ok) {
    throw new Error(`POST ${createUrl} failed (HTTP ${createRes.status}): ${await createRes.text()}`);
  }
  const created = await createRes.json();
  return { action: "created", id: created.id, htmlUrl: created.html_url || "" };
}
