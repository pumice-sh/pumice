import { execFile } from "node:child_process";
import { performance } from "node:perf_hooks";
import { promisify } from "node:util";

import { resolveSyncMode, syncWorkspaceToSandbox } from "../../../actions/pumice-run/src/sync.mjs";
import { guardSuggestedPatch } from "./schema.mjs";

const defaultExecFile = promisify(execFile);

function joinGuestPath(workdir, relPath) {
  const base = workdir.replace(/\/+$/, "");
  return base ? `${base}/${relPath}` : relPath;
}

function evaluateVerdict(hyp, runRes) {
  if (runRes.timed_out) {
    return "error";
  }
  const code = runRes.exit_code ?? 1;
  if (hyp.repro_signal === "zero_exit") {
    return code === 0 ? "verified" : "false_positive";
  }
  return code !== 0 ? "verified" : "false_positive";
}

async function resetSandboxState({
  client,
  proxyPath,
  sandboxId,
  guestWorkdir,
  hasMoreHypotheses,
}) {
  const startUs = performance.now() * 1000;
  try {
    const rb = await client.rollbackSandbox(proxyPath, sandboxId);
    const measuredUs = Math.round(performance.now() * 1000 - startUs);
    const rollbackUs = Number.isFinite(Number(rb?.rollback_us))
      ? Number(rb.rollback_us)
      : measuredUs;
    return {
      rollbackMode: "in_place_vm_rollback",
      rollbackUs,
      needsWorkspaceSync: true,
    };
  } catch (err) {
    if (err?.status !== 412) {
      throw err;
    }
    if (hasMoreHypotheses) {
      await client.runCommand(proxyPath, sandboxId, {
        argv: ["/bin/sh", "-euc", 'rm -rf "$1" && mkdir -p "$1"', "sh", guestWorkdir],
        cwd: "/",
        timeoutMs: 30_000,
      });
    }
    return {
      rollbackMode: "workspace_cleanup",
      rollbackUs: 0,
      needsWorkspaceSync: true,
    };
  }
}

export async function verifyHypotheses({
  hypotheses,
  client,
  lease,
  bearer,
  workingDirectory = ".",
  guestWorkdir = "/workspace",
  syncMode = "auto",
  pumiceBin = "pumice",
  workspaceBranch = "review/main",
  commandTimeoutSecs = 120,
  allowHighRiskPatch = false,
  execFileImpl = defaultExecFile,
}) {
  const startMs = Date.now();
  const leaseId = lease?.lease?.lease_id || "";
  const hostId = lease?.lease?.host_id || "";
  const sandboxId = lease?.lease?.sandbox_id || "";
  const proxyPath = lease?.proxy_url || `/v1/fleet/leases/${leaseId}/proxy`;

  const effectiveSyncMode = await resolveSyncMode({
    syncMode,
    pumiceBin,
    execFileImpl,
  });

  const results = [];
  let needsWorkspaceSync = true;
  let inPlaceRollbacks = 0;
  let workspaceCleanups = 0;
  const rollbackSamplesUs = [];

  for (let i = 0; i < hypotheses.length; i += 1) {
    const hyp = hypotheses[i];
    if (needsWorkspaceSync && effectiveSyncMode !== "none") {
      await syncWorkspaceToSandbox({
        mode: effectiveSyncMode,
        client,
        proxyPath,
        sandboxId,
        bearer,
        pumiceBin,
        workingDirectory,
        guestWorkdir,
        workspaceBranch,
        exportPatch: false,
        execFileImpl,
      });
      needsWorkspaceSync = false;
    }

    for (const poc of hyp.poc_files) {
      const targetPath = joinGuestPath(guestWorkdir, poc.path);
      await client.uploadSingleFile(proxyPath, sandboxId, targetPath, poc.content, poc.mode);
    }

    const hypStartMs = Date.now();
    const runRes = await client.runCommand(proxyPath, sandboxId, {
      argv: ["/bin/sh", "-euc", hyp.verify_command],
      cwd: guestWorkdir,
      timeoutMs: commandTimeoutSecs * 1000,
    });

    const verdict = evaluateVerdict(hyp, runRes);
    const patchGuard = guardSuggestedPatch(hyp.suggested_patch, {
      allowHighRisk: allowHighRiskPatch,
    });

    const resetInfo = await resetSandboxState({
      client,
      proxyPath,
      sandboxId,
      guestWorkdir,
      hasMoreHypotheses: i + 1 < hypotheses.length,
    });

    if (resetInfo.rollbackMode === "in_place_vm_rollback") {
      inPlaceRollbacks += 1;
      rollbackSamplesUs.push(resetInfo.rollbackUs);
    } else {
      workspaceCleanups += 1;
    }
    needsWorkspaceSync = resetInfo.needsWorkspaceSync;

    results.push({
      id: hyp.id,
      title: hyp.title,
      severity: hyp.severity,
      file: hyp.file,
      line: hyp.line,
      summary: hyp.summary,
      verify_command: hyp.verify_command,
      repro_signal: hyp.repro_signal,
      verdict,
      exit_code: runRes.timed_out ? 124 : (runRes.exit_code ?? 1),
      timed_out: Boolean(runRes.timed_out),
      stdout: typeof runRes.stdout === "string" ? runRes.stdout : "",
      stderr: typeof runRes.stderr === "string" ? runRes.stderr : "",
      duration_ms: Date.now() - hypStartMs,
      rollback_mode: resetInfo.rollbackMode,
      rollback_us: resetInfo.rollbackUs,
      suggested_patch: hyp.suggested_patch,
      patch_guard: patchGuard,
    });
  }

  let sandboxTelemetry = null;
  if (hypotheses.length > 0 && typeof client.getSandbox === "function") {
    try {
      sandboxTelemetry = await client.getSandbox(proxyPath, sandboxId);
    } catch {
      sandboxTelemetry = null;
    }
  }

  const verifiedCount = results.filter((r) => r.verdict === "verified").length;
  const falsePositiveCount = results.filter((r) => r.verdict === "false_positive").length;
  const errorCount = results.filter((r) => r.verdict === "error").length;
  const totalCandidates = results.length;
  const avgRollbackUs =
    rollbackSamplesUs.length > 0
      ? Math.round(rollbackSamplesUs.reduce((a, b) => a + b, 0) / rollbackSamplesUs.length)
      : 0;
  const maxRollbackUs = rollbackSamplesUs.length > 0 ? Math.max(...rollbackSamplesUs) : 0;

  return {
    lease_id: leaseId,
    host_id: hostId,
    sandbox_id: sandboxId,
    sync_mode: effectiveSyncMode,
    sandbox_telemetry: sandboxTelemetry,
    results,
    metrics: {
      total_candidates: totalCandidates,
      verified_count: verifiedCount,
      false_positive_count: falsePositiveCount,
      error_count: errorCount,
      false_positive_suppression_rate:
        totalCandidates > 0 ? Number((falsePositiveCount / totalCandidates).toFixed(4)) : 0,
      in_place_rollbacks: inPlaceRollbacks,
      workspace_cleanups: workspaceCleanups,
      avg_rollback_us: avgRollbackUs,
      max_rollback_us: maxRollbackUs,
      total_duration_ms: Date.now() - startMs,
    },
  };
}
