import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PassThrough } from "node:stream";

import { createHubClient } from "../src/hub_client.mjs";
import { runAction } from "../src/index.mjs";

async function startServer(handler) {
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    await handler(req, res, body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

test("keyless OIDC flow allocates PROXY lease, syncs tar, executes command, and releases lease", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "pumice-act-work-"));
  const outDir = await mkdtemp(join(tmpdir(), "pumice-act-out-"));
  const ghOutput = join(outDir, "github_output");
  const ghSummary = join(outDir, "github_summary");
  await writeFile(join(workDir, "hello.txt"), "world\n", "utf8");

  const calls = [];
  let capturedTarSize = 0;

  const oidcSrv = await startServer((req, res) => {
    assert.equal(req.headers.authorization, "Bearer req-tok-123");
    assert.ok(req.url.includes("audience=pumice-hub"));
    sendJson(res, 200, { value: "jwt.header.sig" });
  });

  const hubSrv = await startServer((req, res, body) => {
    calls.push(`${req.method} ${req.url}`);
    assert.equal(req.headers.authorization, "Bearer jwt.header.sig");

    if (req.method === "POST" && req.url === "/v1/fleet/leases") {
      const parsed = JSON.parse(body.toString("utf8"));
      assert.equal(parsed.access_mode, "PROXY");
      assert.equal(parsed.cache_key, "cargo-main");
      assert.equal(parsed.warm_spec.oci_image_digest, "sha256:rust-1.85");
      assert.equal(parsed.repo, "pumice-sh/pumice");
      assert.equal(parsed.pr_number, 42);
      return sendJson(res, 201, {
        lease: { lease_id: "ls-1", host_id: "host-a", sandbox_id: "sb-1", state: "RUNNING" },
        proxy_url: "/v1/fleet/leases/ls-1/proxy",
      });
    }
    if (req.method === "PUT" && req.url.startsWith("/v1/fleet/leases/ls-1/proxy/v1/sandboxes/sb-1/files")) {
      capturedTarSize = body.length;
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "POST" && req.url === "/v1/fleet/leases/ls-1/proxy/v1/sandboxes/sb-1/run") {
      return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: "ok\n", stderr: "" });
    }
    if (req.method === "DELETE" && req.url === "/v1/fleet/leases/ls-1") {
      return sendJson(res, 200, { released: true, state: "COMPLETED" });
    }
    return sendJson(res, 404, { error: { code: "not_found", message: req.url } });
  });

  try {
    const outStream = new PassThrough();
    const summary = await runAction(
      {
        hubUrl: hubSrv.url,
        command: "cargo test",
        hubToken: "",
        oidcAudience: "pumice-hub",
        arch: "x86_64",
        tier: "untrusted-pr",
        vcpu: 2,
        memMib: 1024,
        ttlSecs: 900,
        warmSpecHash: "",
        ociImageDigest: "sha256:rust-1.85",
        setupScript: "",
        cacheKey: "cargo-main",
        cacheMountPath: "/cache",
        workingDirectory: workDir,
        guestWorkdir: "/workspace",
        syncMode: "tar",
        pumiceBin: "pumice",
        maxRetries: 0,
        commandTimeoutSecs: 60,
        exportPatch: false,
        patchFile: join(outDir, "patch.diff"),
        allowHighRiskPatch: false,
        idempotencyKey: "gh-1-2-1",
        workspaceBranch: "pr-42",
        failOnNonzero: true,
        repo: "pumice-sh/pumice",
        prNumber: 42,
      },
      {
        env: {
          ACTIONS_ID_TOKEN_REQUEST_URL: `${oidcSrv.url}/token`,
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok-123",
          GITHUB_OUTPUT: ghOutput,
          GITHUB_STEP_SUMMARY: ghSummary,
        },
        stdout: outStream,
      },
    );

    assert.equal(summary.leaseId, "ls-1");
    assert.equal(summary.exitCode, 0);
    assert.equal(summary.authKind, "oidc");
    assert.equal(summary.syncMode, "tar");
    assert.ok(capturedTarSize > 0);
    assert.ok(calls.includes("DELETE /v1/fleet/leases/ls-1"));

    const outputTxt = await readFile(ghOutput, "utf8");
    assert.ok(outputTxt.includes("lease-id=ls-1\n"));
    assert.ok(outputTxt.includes("exit-code=0\n"));

    const summaryTxt = await readFile(ghSummary, "utf8");
    assert.ok(summaryTxt.includes("| Lease | `ls-1` |"));
    assert.ok(!summaryTxt.includes("jwt.header.sig"));
  } finally {
    await hubSrv.close();
    await oidcSrv.close();
    await rm(workDir, { recursive: true, force: true });
    await rm(outDir, { recursive: true, force: true });
  }
});

test("command failure triggers rollback retry, blocks high-risk patch, and always releases lease", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "pumice-act-retry-"));
  await writeFile(join(workDir, "main.rs"), "fn main() {}\n", "utf8");

  let runAttempt = 0;
  let rollbackCount = 0;
  let diffToReturn = "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n";
  let released = false;

  const hubSrv = await startServer((req, res, body) => {
    if (req.method === "POST" && req.url === "/v1/fleet/leases") {
      return sendJson(res, 201, {
        lease: { lease_id: "ls-r", host_id: "host-r", sandbox_id: "sb-r", state: "RUNNING" },
        proxy_url: "/v1/fleet/leases/ls-r/proxy",
      });
    }
    if (req.method === "POST" && req.url.endsWith("/run")) {
      const parsed = JSON.parse(body.toString("utf8"));
      const script = parsed.argv?.[2] ?? "";
      if (script.includes("git diff")) {
        return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: diffToReturn, stderr: "" });
      }
      runAttempt += 1;
      if (runAttempt === 1) {
        return sendJson(res, 200, { exit_code: 1, timed_out: false, stdout: "", stderr: "flaky\n" });
      }
      return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: "fixed\n", stderr: "" });
    }
    if (req.method === "POST" && req.url.endsWith("/rollback")) {
      rollbackCount += 1;
      return sendJson(res, 200, { epoch_id: 2, rollback_us: 450 });
    }
    if (req.method === "DELETE" && req.url === "/v1/fleet/leases/ls-r") {
      released = true;
      return sendJson(res, 200, { released: true, state: "COMPLETED" });
    }
    return sendJson(res, 404, {});
  });

  const patchPath = join(workDir, "out.diff");
  const baseCfg = {
    hubUrl: hubSrv.url,
    command: "cargo test",
    hubToken: "pm_hub_static_tok",
    oidcAudience: "pumice-hub",
    arch: "x86_64",
    tier: "untrusted-pr",
    vcpu: 2,
    memMib: 1024,
    ttlSecs: 900,
    warmSpecHash: "",
    ociImageDigest: "",
    setupScript: "",
    cacheKey: "",
    cacheMountPath: "/cache",
    workingDirectory: workDir,
    guestWorkdir: "/workspace",
    syncMode: "none",
    pumiceBin: "pumice",
    maxRetries: 1,
    commandTimeoutSecs: 60,
    exportPatch: true,
    patchFile: patchPath,
    allowHighRiskPatch: false,
    idempotencyKey: "k-1",
    workspaceBranch: "b-1",
    failOnNonzero: true,
    repo: "pumice-sh/pumice",
  };

  try {
    await assert.rejects(
      () => runAction(baseCfg, { env: {}, stdout: new PassThrough() }),
      /merge_guard blocked exported patch/,
    );
    assert.equal(rollbackCount, 1);
    assert.equal(runAttempt, 2);
    assert.equal(released, true);

    runAttempt = 1;
    rollbackCount = 0;
    released = false;
    diffToReturn = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-x\n+y\n";
    const okSummary = await runAction(
      { ...baseCfg, maxRetries: 0 },
      { env: {}, stdout: new PassThrough() },
    );
    assert.equal(okSummary.patchFile, patchPath);
    assert.equal(released, true);
    const savedDiff = await readFile(patchPath, "utf8");
    assert.ok(savedDiff.includes("src/lib.rs"));
  } finally {
    await hubSrv.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

test("failing command cleans up lease even when failOnNonzero throws", async () => {
  let deleted = false;
  const hubSrv = await startServer((req, res) => {
    if (req.method === "POST" && req.url === "/v1/fleet/leases") {
      return sendJson(res, 201, {
        lease: { lease_id: "ls-fail", host_id: "h1", sandbox_id: "sb-fail", state: "RUNNING" },
        proxy_url: "/v1/fleet/leases/ls-fail/proxy",
      });
    }
    if (req.method === "POST" && req.url.endsWith("/run")) {
      return sendJson(res, 200, { exit_code: 2, timed_out: false, stdout: "", stderr: "err\n" });
    }
    if (req.method === "DELETE" && req.url === "/v1/fleet/leases/ls-fail") {
      deleted = true;
      return sendJson(res, 200, { released: true, state: "COMPLETED" });
    }
    return sendJson(res, 404, {});
  });

  try {
    await assert.rejects(
      () =>
        runAction(
          {
            hubUrl: hubSrv.url,
            command: "false",
            hubToken: "pm_hub_tok",
            oidcAudience: "pumice-hub",
            arch: "x86_64",
            tier: "",
            vcpu: 2,
            memMib: 512,
            ttlSecs: 300,
            warmSpecHash: "",
            ociImageDigest: "",
            setupScript: "",
            cacheKey: "",
            cacheMountPath: "/cache",
            workingDirectory: ".",
            guestWorkdir: "/workspace",
            syncMode: "none",
            pumiceBin: "pumice",
            maxRetries: 0,
            commandTimeoutSecs: 30,
            exportPatch: false,
            patchFile: "",
            allowHighRiskPatch: false,
            idempotencyKey: "k-fail",
            workspaceBranch: "b-fail",
            failOnNonzero: true,
            repo: "",
          },
          { env: {}, stdout: new PassThrough() },
        ),
      /exited with code 2/,
    );
    assert.equal(deleted, true);
  } finally {
    await hubSrv.close();
  }
});

test("hub client supports uploadSingleFile, getSandbox, and preserves HTTP error status", async () => {
  const seenUrls = [];
  let uploadedBody = "";
  const hubSrv = await startServer((req, res, body) => {
    seenUrls.push(`${req.method} ${req.url}`);
    if (req.method === "PUT" && req.url.startsWith("/v1/fleet/leases/ls-u/proxy/v1/sandboxes/sb-u/files")) {
      uploadedBody = body.toString("utf8");
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "GET" && req.url === "/v1/fleet/leases/ls-u/proxy/v1/sandboxes/sb-u") {
      return sendJson(res, 200, { sandbox_id: "sb-u", rollback_count: 1, last_rollback_us: 420 });
    }
    if (req.method === "POST" && req.url.endsWith("/rollback")) {
      return sendJson(res, 412, { error: { code: "failed_precondition", message: "cold sandbox" } });
    }
    return sendJson(res, 404, {});
  });

  try {
    const client = createHubClient({ hubUrl: hubSrv.url, bearer: "pm_hub_test" });
    const putRes = await client.uploadSingleFile(
      "/v1/fleet/leases/ls-u/proxy",
      "sb-u",
      "/workspace/repro.mjs",
      "console.log('hi');\n",
      "0755",
    );
    assert.equal(putRes.bytes_written, 19);
    assert.equal(uploadedBody, "console.log('hi');\n");
    assert.ok(
      seenUrls.some((u) => u.includes("format=single_file") && u.includes("mode=0755")),
    );

    const sb = await client.getSandbox("/v1/fleet/leases/ls-u/proxy", "sb-u");
    assert.equal(sb.rollback_count, 1);
    assert.equal(sb.last_rollback_us, 420);

    await assert.rejects(
      () => client.rollbackSandbox("/v1/fleet/leases/ls-u/proxy", "sb-u"),
      (err) => err.status === 412 && /cold sandbox/.test(err.message),
    );
  } finally {
    await hubSrv.close();
  }
});
