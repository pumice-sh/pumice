import { appendFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

import { createHubClient } from "./hub_client.mjs";
import { resolveHubBearer } from "./oidc.mjs";
import { exportGuardedPatch, resolveSyncMode, syncWorkspaceToSandbox } from "./sync.mjs";

function parseBool(raw, fallback = false) {
  if (raw === undefined || raw === "") return fallback;
  return ["1", "true", "yes", "on"].includes(String(raw).trim().toLowerCase());
}

function parseIntStrict(raw, fallback, name) {
  if (raw === undefined || raw === "") return fallback;
  const val = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(val)) {
    throw new Error(`Invalid integer for ${name}: ${raw}`);
  }
  return val;
}

export function configFromEnv(env = process.env) {
  const runId = env.GITHUB_RUN_ID || "local";
  const job = env.GITHUB_JOB || "job";
  const attempt = env.GITHUB_RUN_ATTEMPT || "1";
  const prMatch = /^refs\/pull\/(\d+)\//.exec(env.GITHUB_REF || "");

  return {
    hubUrl: (env.INPUT_HUB_URL || "").trim(),
    command: env.INPUT_COMMAND || "",
    hubToken: env.INPUT_HUB_TOKEN || "",
    oidcAudience: env.INPUT_OIDC_AUDIENCE || "pumice-hub",
    arch: (env.INPUT_ARCH || "x86_64").trim(),
    tier: (env.INPUT_TIER || "").trim(),
    vcpu: parseIntStrict(env.INPUT_VCPU, 2, "vcpu"),
    memMib: parseIntStrict(env.INPUT_MEM_MIB, 1024, "mem-mib"),
    ttlSecs: parseIntStrict(env.INPUT_TTL_SECS, 900, "ttl-secs"),
    warmSpecHash: (env.INPUT_WARM_SPEC_HASH || "").trim(),
    ociImageDigest: (env.INPUT_OCI_IMAGE_DIGEST || "").trim(),
    setupScript: env.INPUT_SETUP_SCRIPT || "",
    cacheKey: (env.INPUT_CACHE_KEY || "").trim(),
    cacheMountPath: (env.INPUT_CACHE_MOUNT_PATH || "/cache").trim(),
    workingDirectory: (env.INPUT_WORKING_DIRECTORY || ".").trim(),
    guestWorkdir: (env.INPUT_GUEST_WORKDIR || "/workspace").trim(),
    syncMode: (env.INPUT_SYNC_MODE || "auto").trim(),
    pumiceBin: (env.INPUT_PUMICE_BIN || "pumice").trim(),
    maxRetries: Math.max(0, parseIntStrict(env.INPUT_MAX_RETRIES, 0, "max-retries")),
    commandTimeoutSecs: Math.max(
      1,
      parseIntStrict(env.INPUT_COMMAND_TIMEOUT_SECS, 600, "command-timeout-secs"),
    ),
    exportPatch: parseBool(env.INPUT_EXPORT_PATCH, false),
    patchFile: (env.INPUT_PATCH_FILE || "pumice-patch.diff").trim(),
    allowHighRiskPatch: parseBool(env.INPUT_ALLOW_HIGH_RISK_PATCH, false),
    idempotencyKey:
      (env.INPUT_IDEMPOTENCY_KEY || "").trim() || `gh-${runId}-${job}-${attempt}`,
    workspaceBranch:
      (env.INPUT_WORKSPACE_BRANCH || "").trim() || `ci-${runId}-${attempt}`,
    failOnNonzero: parseBool(env.INPUT_FAIL_ON_NONZERO, true),
    repo: (env.GITHUB_REPOSITORY || "").trim(),
    prNumber: prMatch ? Number.parseInt(prMatch[1], 10) : undefined,
  };
}

async function emitOutput(env, key, value) {
  const outPath = env.GITHUB_OUTPUT;
  if (!outPath) return;
  const text = String(value);
  if (text.includes("\n")) {
    const delim = `EOF_${Math.random().toString(36).slice(2)}`;
    await appendFile(outPath, `${key}<<${delim}\n${text}\n${delim}\n`, "utf8");
  } else {
    await appendFile(outPath, `${key}=${text}\n`, "utf8");
  }
}

async function emitStepSummary(env, summary) {
  const sumPath = env.GITHUB_STEP_SUMMARY;
  if (!sumPath) return;
  const md = [
    "### Pumice MicroVM Run",
    "",
    `| Field | Value |`,
    `|---|---|`,
    `| Lease | \`${summary.leaseId}\` |`,
    `| Host / Sandbox | \`${summary.hostId}\` / \`${summary.sandboxId}\` |`,
    `| Auth / Sync | \`${summary.authKind}\` / \`${summary.syncMode}\` |`,
    `| Exit Code | \`${summary.exitCode}\` |`,
    `| Attempts / Rollbacks | \`${summary.attempts}\` / \`${summary.rollbacks}\` |`,
    `| Duration | \`${summary.durationMs} ms\` |`,
    summary.patchFile ? `| Exported Patch | \`${summary.patchFile}\` |` : "",
    "",
  ]
    .filter(Boolean)
    .join("\n");
  await appendFile(sumPath, md, "utf8");
}

export async function runAction(
  cfg,
  { env = process.env, fetchImpl = fetch, stdout = process.stdout, execFileImpl } = {},
) {
  if (!cfg.hubUrl) throw new Error("Input `hub-url` is required");
  if (!cfg.command) throw new Error("Input `command` is required");

  const startMs = Date.now();
  const { bearer, kind: authKind } = await resolveHubBearer({
    hubToken: cfg.hubToken,
    oidcAudience: cfg.oidcAudience,
    env,
    fetchImpl,
    stdout,
  });

  const client = createHubClient({ hubUrl: cfg.hubUrl, bearer, fetchImpl });

  const labels = {};
  if (cfg.tier) {
    labels.tier = cfg.tier;
  }

  const leaseReq = {
    idempotency_key: cfg.idempotencyKey,
    arch: cfg.arch,
    labels,
    vcpu: cfg.vcpu,
    mem_mib: cfg.memMib,
    ttl_secs: cfg.ttlSecs,
    access_mode: "PROXY",
    workspace_branch: cfg.workspaceBranch,
    allow_exec: true,
    allow_rollback: true,
    allow_cas_sync: true,
    allow_mcp: false,
  };
  if (cfg.repo) leaseReq.repo = cfg.repo;
  if (cfg.prNumber) leaseReq.pr_number = cfg.prNumber;
  if (cfg.warmSpecHash) {
    leaseReq.warm_spec_hash = cfg.warmSpecHash;
  } else if (cfg.ociImageDigest) {
    leaseReq.warm_spec = {
      oci_image_digest: cfg.ociImageDigest,
      setup_script: cfg.setupScript || undefined,
      arch: cfg.arch,
      mem_mib: cfg.memMib,
      vcpu: cfg.vcpu,
    };
  }
  if (cfg.cacheKey) {
    leaseReq.cache_key = cfg.cacheKey;
    leaseReq.cache_mount_path = cfg.cacheMountPath;
  }

  const leaseResp = await client.createLease(leaseReq);
  const leaseId = leaseResp?.lease?.lease_id;
  const hostId = leaseResp?.lease?.host_id || "";
  const sandboxId = leaseResp?.lease?.sandbox_id || "";
  const proxyPath = leaseResp?.proxy_url || `/v1/fleet/leases/${leaseId}/proxy`;

  if (!leaseId || !sandboxId) {
    throw new Error(`Invalid lease response from pumice-hub: ${JSON.stringify(leaseResp)}`);
  }

  let attempts = 0;
  let rollbacks = 0;
  let lastRes = { exit_code: 1, timed_out: false, stdout: "", stderr: "" };
  let writtenPatchFile = "";
  let warnings = [];
  let effectiveMode = cfg.syncMode;

  try {
    effectiveMode = await resolveSyncMode({
      syncMode: cfg.syncMode,
      pumiceBin: cfg.pumiceBin,
      execFileImpl,
    });

    await syncWorkspaceToSandbox({
      mode: effectiveMode,
      client,
      proxyPath,
      sandboxId,
      bearer,
      pumiceBin: cfg.pumiceBin,
      workingDirectory: cfg.workingDirectory,
      guestWorkdir: cfg.guestWorkdir,
      workspaceBranch: cfg.workspaceBranch,
      exportPatch: cfg.exportPatch,
      execFileImpl,
    });

    for (let attempt = 0; attempt <= cfg.maxRetries; attempt += 1) {
      attempts = attempt + 1;
      lastRes = await client.runCommand(proxyPath, sandboxId, {
        argv: ["/bin/sh", "-euc", cfg.command],
        cwd: cfg.guestWorkdir,
        timeoutMs: cfg.commandTimeoutSecs * 1000,
      });

      if (lastRes.stdout) stdout.write(lastRes.stdout);
      if (lastRes.stderr) process.stderr.write(lastRes.stderr);

      if (!lastRes.timed_out && lastRes.exit_code === 0) {
        break;
      }

      if (attempt < cfg.maxRetries) {
        await client.rollbackSandbox(proxyPath, sandboxId);
        rollbacks += 1;
      }
    }

    if (cfg.exportPatch && !lastRes.timed_out && lastRes.exit_code === 0) {
      const exported = await exportGuardedPatch({
        mode: effectiveMode,
        client,
        proxyPath,
        sandboxId,
        bearer,
        pumiceBin: cfg.pumiceBin,
        workingDirectory: cfg.workingDirectory,
        guestWorkdir: cfg.guestWorkdir,
        workspaceBranch: cfg.workspaceBranch,
        patchFile: cfg.patchFile,
        allowHighRiskPatch: cfg.allowHighRiskPatch,
        execFileImpl,
      });
      writtenPatchFile = exported.writtenPatchFile;
      warnings = exported.warnings;
    }
  } finally {
    try {
      await client.releaseLease(leaseId);
    } catch (releaseErr) {
      process.stderr.write(`warning: failed releasing lease ${leaseId}: ${releaseErr.message}\n`);
    }
  }

  const exitCode = lastRes.timed_out ? 124 : (lastRes.exit_code ?? 1);
  const summary = {
    leaseId,
    hostId,
    sandboxId,
    authKind,
    syncMode: effectiveMode,
    exitCode,
    timedOut: Boolean(lastRes.timed_out),
    attempts,
    rollbacks,
    durationMs: Date.now() - startMs,
    patchFile: writtenPatchFile,
    highRiskWarnings: warnings,
  };

  await emitOutput(env, "lease-id", leaseId);
  await emitOutput(env, "host-id", hostId);
  await emitOutput(env, "sandbox-id", sandboxId);
  await emitOutput(env, "exit-code", exitCode);
  await emitOutput(env, "attempts", attempts);
  await emitOutput(env, "rollbacks", rollbacks);
  await emitOutput(env, "duration-ms", summary.durationMs);
  await emitOutput(env, "patch-file", writtenPatchFile);
  await emitOutput(env, "high-risk-warnings", JSON.stringify(warnings));
  await emitOutput(env, "summary-json", JSON.stringify(summary));
  await emitStepSummary(env, summary);

  if (cfg.failOnNonzero && exitCode !== 0) {
    throw new Error(`Sandbox command exited with code ${exitCode} after ${attempts} attempt(s)`);
  }
  return summary;
}

const isDirectEntry =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectEntry) {
  runAction(configFromEnv()).catch((err) => {
    process.stderr.write(`::error::${err.message}\n`);
    process.exitCode = 1;
  });
}
