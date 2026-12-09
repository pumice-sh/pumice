import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { createHubClient } from "../../../actions/pumice-run/src/hub_client.mjs";
import { runVerifiedReview } from "../src/index.mjs";
import { COMMENT_MARKER } from "../src/report.mjs";
import { validateHypothesesList } from "../src/schema.mjs";
import { verifyHypotheses } from "../src/verifier.mjs";

const execFileAsync = promisify(execFile);
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

async function startServer(handler) {
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    await handler(req, res, Buffer.concat(chunks));
  });
  await new Promise((resolveFn) => server.listen(0, "127.0.0.1", resolveFn));
  const addr = server.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolveFn) => server.close(resolveFn)),
  };
}

function sendJson(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

test("keyless OIDC + OpenAI proposer verifies bug, suppresses false positive, blocks unsafe patch, and upserts PR comment", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "pumice-rev-work-"));
  const diffPath = join(workDir, "pr.diff");
  await writeFile(join(workDir, "app.mjs"), "export const x = 1;\n", "utf8");
  await writeFile(diffPath, "--- a/app.mjs\n+++ b/app.mjs\n@@ -1 +1 @@\n-export const x = 0;\n+export const x = 1;\n", "utf8");

  let leaseReleased = false;
  let existingComments = [];
  const postedComments = [];
  const patchedComments = [];
  const uploadedSingleFiles = [];

  const oidcSrv = await startServer((req, res) => {
    assert.equal(req.headers.authorization, "Bearer gh-oidc-req");
    sendJson(res, 200, { value: "jwt.review.oidc" });
  });

  const llmSrv = await startServer((req, res, body) => {
    assert.equal(req.headers.authorization, "Bearer sk-llm-test");
    assert.equal(req.url, "/v1/chat/completions");
    const reqJson = JSON.parse(body.toString("utf8"));
    assert.equal(reqJson.model, "gpt-test");
    const payload = {
      hypotheses: [
        {
          id: "bug-1",
          title: "Integer overflow in parser",
          severity: "high",
          file: "app.mjs",
          line: 1,
          summary: "Parsing overflows on boundary input",
          poc_files: [{ path: ".poc/repro.mjs", content: "process.exit(1);\n" }],
          verify_command: "node .poc/repro.mjs",
          repro_signal: "nonzero_exit",
          suggested_patch: "--- a/.github/workflows/pumice.yml\n+++ b/.github/workflows/pumice.yml\n@@ -1 +1 @@\n-a\n+b\n",
        },
        {
          id: "fp-1",
          title: "Suspected race condition",
          severity: "low",
          file: "app.mjs",
          line: 1,
          summary: "Did not actually reproduce",
          poc_files: [],
          verify_command: "node -e 'process.exit(0)'",
          repro_signal: "nonzero_exit",
          suggested_patch: "",
        },
      ],
    };
    sendJson(res, 200, {
      choices: [{ message: { content: `\`\`\`json\n${JSON.stringify(payload)}\n\`\`\`` } }],
    });
  });

  const hubSrv = await startServer((req, res, body) => {
    assert.equal(req.headers.authorization, "Bearer jwt.review.oidc");
    if (req.method === "POST" && req.url === "/v1/fleet/leases") {
      return sendJson(res, 201, {
        lease: { lease_id: "ls-rev", host_id: "host-kvm-1", sandbox_id: "sb-rev", state: "RUNNING" },
        proxy_url: "/v1/fleet/leases/ls-rev/proxy",
      });
    }
    if (req.method === "PUT" && req.url.includes("format=tar_gz")) {
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "PUT" && req.url.includes("format=single_file")) {
      uploadedSingleFiles.push(req.url);
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "POST" && req.url.endsWith("/run")) {
      const cmd = JSON.parse(body.toString("utf8")).argv.at(-1);
      if (cmd.includes("repro.mjs")) {
        return sendJson(res, 200, { exit_code: 1, timed_out: false, stdout: "", stderr: "reproduced bug\n" });
      }
      return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: "ok\n", stderr: "" });
    }
    if (req.method === "POST" && req.url.endsWith("/rollback")) {
      return sendJson(res, 200, { rollback_us: 390 });
    }
    if (req.method === "GET" && req.url === "/v1/fleet/leases/ls-rev/proxy/v1/sandboxes/sb-rev") {
      return sendJson(res, 200, { sandbox_id: "sb-rev", rollback_count: 2, last_rollback_us: 390 });
    }
    if (req.method === "DELETE" && req.url === "/v1/fleet/leases/ls-rev") {
      leaseReleased = true;
      return sendJson(res, 200, { released: true, state: "COMPLETED" });
    }
    return sendJson(res, 404, {});
  });

  const ghSrv = await startServer((req, res, body) => {
    if (req.method === "GET" && req.url === "/repos/pumice-sh/pumice/issues/26/comments?per_page=100") {
      return sendJson(res, 200, existingComments);
    }
    if (req.method === "POST" && req.url === "/repos/pumice-sh/pumice/issues/26/comments") {
      const parsed = JSON.parse(body.toString("utf8"));
      postedComments.push(parsed.body);
      return sendJson(res, 201, { id: 700, html_url: "https://github.com/comment/700" });
    }
    if (req.method === "PATCH" && req.url === "/repos/pumice-sh/pumice/issues/comments/700") {
      const parsed = JSON.parse(body.toString("utf8"));
      patchedComments.push(parsed.body);
      return sendJson(res, 200, { id: 700, html_url: "https://github.com/comment/700" });
    }
    return sendJson(res, 404, {});
  });

  try {
    const baseCfg = {
      hubUrl: hubSrv.url,
      hubToken: "",
      oidcAudience: "pumice-hub",
      tier: "untrusted-pr",
      arch: "x86_64",
      vcpu: 2,
      memMib: 1024,
      ttlSecs: 900,
      warmSpecHash: "",
      ociImageDigest: "sha256:test",
      setupScript: "",
      cacheKey: "cargo-main",
      cacheMountPath: "/cache",
      workingDirectory: workDir,
      guestWorkdir: "/workspace",
      syncMode: "tar",
      pumiceBin: "pumice",
      commandTimeoutSecs: 30,
      hypothesesFile: "",
      llmBaseUrl: `${llmSrv.url}/v1`,
      llmModel: "gpt-test",
      llmApiKey: "sk-llm-test",
      maxHypotheses: 5,
      diffFile: diffPath,
      baseRef: "",
      headRef: "",
      reportJson: "",
      reportMd: "",
      githubRepo: "pumice-sh/pumice",
      prNumber: 26,
      githubToken: "ghs-tok",
      githubApiUrl: ghSrv.url,
      postPrComment: true,
      allowHighRiskPatch: false,
      failOnVerified: false,
    };
    const env = {
      ACTIONS_ID_TOKEN_REQUEST_URL: oidcSrv.url,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "gh-oidc-req",
      GITHUB_RUN_ID: "101",
      GITHUB_JOB: "review",
      GITHUB_RUN_ATTEMPT: "1",
    };

    const first = await runVerifiedReview(baseCfg, { env });
    assert.equal(leaseReleased, true);
    assert.equal(uploadedSingleFiles.length, 1);
    assert.equal(first.reviewResult.metrics.verified_count, 1);
    assert.equal(first.reviewResult.metrics.false_positive_count, 1);
    assert.equal(first.reviewResult.metrics.false_positive_suppression_rate, 0.5);
    assert.equal(first.reviewResult.metrics.in_place_rollbacks, 2);
    assert.equal(first.reviewResult.metrics.avg_rollback_us, 390);
    assert.equal(first.commentResult.action, "created");
    assert.equal(postedComments.length, 1);
    assert.ok(postedComments[0].includes("Integer overflow in parser"));
    assert.ok(postedComments[0].includes("merge_guard"));
    assert.ok(!postedComments[0].includes("Suspected race condition"));

    existingComments = [{ id: 700, body: postedComments[0] }];
    const second = await runVerifiedReview(baseCfg, { env });
    assert.equal(second.commentResult.action, "updated");
    assert.equal(patchedComments.length, 1);
    assert.ok(patchedComments[0].startsWith(COMMENT_MARKER));
  } finally {
    await Promise.all([oidcSrv.close(), llmSrv.close(), hubSrv.close(), ghSrv.close()]);
    await rm(workDir, { recursive: true, force: true });
  }
});

test("rejects unsafe PoC paths and falls back to workspace cleanup when rollback returns HTTP 412", async () => {
  assert.throws(
    () =>
      validateHypothesesList([
        {
          id: "bad-1",
          title: "bad",
          severity: "high",
          file: "src/lib.rs",
          line: 1,
          summary: "bad",
          poc_files: [{ path: "../escape.js", content: "x" }],
          verify_command: "true",
        },
      ]),
    /traversal/,
  );
  assert.throws(
    () =>
      validateHypothesesList([
        {
          id: "bad-2",
          title: "bad",
          severity: "high",
          file: ".git/hooks/pre-commit",
          line: 1,
          summary: "bad",
          verify_command: "true",
        },
      ]),
    /\.git/,
  );

  let tarSyncCount = 0;
  let cleanupCommands = 0;
  const hubSrv = await startServer((req, res) => {
    if (req.method === "PUT" && req.url.includes("format=tar_gz")) {
      tarSyncCount += 1;
      return sendJson(res, 200, { bytes_written: 12 });
    }
    if (req.method === "POST" && req.url.endsWith("/run")) {
      return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: "", stderr: "" });
    }
    if (req.method === "POST" && req.url.endsWith("/rollback")) {
      return sendJson(res, 412, { error: { code: "failed_precondition", message: "attached disk" } });
    }
    if (req.method === "GET") {
      return sendJson(res, 200, { sandbox_id: "sb-cold", rollback_count: 0 });
    }
    return sendJson(res, 404, {});
  });

  const workDir = await mkdtemp(join(tmpdir(), "pumice-412-work-"));
  await writeFile(join(workDir, "f.txt"), "hi\n", "utf8");

  try {
    const client = createHubClient({ hubUrl: hubSrv.url, bearer: "pm_hub_t" });
    const origRun = client.runCommand.bind(client);
    client.runCommand = async (proxyPath, sandboxId, payload) => {
      if (payload.argv.some((a) => a.includes("rm -rf"))) {
        cleanupCommands += 1;
      }
      return origRun(proxyPath, sandboxId, payload);
    };

    const hyps = validateHypothesesList([
      {
        id: "h1",
        title: "First",
        severity: "low",
        file: "f.txt",
        line: 1,
        summary: "zero exit verifier",
        verify_command: "true",
        repro_signal: "zero_exit",
      },
      {
        id: "h2",
        title: "Second",
        severity: "low",
        file: "f.txt",
        line: 1,
        summary: "false positive",
        verify_command: "true",
        repro_signal: "nonzero_exit",
      },
    ]);

    const res = await verifyHypotheses({
      hypotheses: hyps,
      client,
      lease: { lease: { lease_id: "ls-cold", host_id: "h1", sandbox_id: "sb-cold" } },
      bearer: "pm_hub_t",
      workingDirectory: workDir,
      guestWorkdir: "/workspace",
      syncMode: "tar",
    });

    assert.equal(tarSyncCount, 2);
    assert.equal(cleanupCommands, 1);
    assert.equal(res.metrics.workspace_cleanups, 2);
    assert.equal(res.metrics.in_place_rollbacks, 0);
    assert.equal(res.metrics.verified_count, 1);
    assert.equal(res.metrics.false_positive_count, 1);
  } finally {
    await hubSrv.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

test("CLI dogfood run executes real dogfood_hypotheses.json against repo actions/ code and exits 2", async () => {
  const scratchRoot = await mkdtemp(join(tmpdir(), "pumice-dogfood-"));
  const stagingRepo = join(scratchRoot, "repo");
  const guestWorkspace = join(scratchRoot, "guest-workspace");
  const reportJsonPath = join(scratchRoot, "out/review.json");
  const reportMdPath = join(scratchRoot, "out/review.md");

  await mkdir(stagingRepo, { recursive: true });
  await mkdir(guestWorkspace, { recursive: true });
  await cp(join(REPO_ROOT, "actions"), join(stagingRepo, "actions"), { recursive: true });

  const hubSrv = await startServer(async (req, res, body) => {
    if (req.method === "POST" && req.url === "/v1/fleet/leases") {
      return sendJson(res, 201, {
        lease: { lease_id: "ls-dogfood", host_id: "host-dogfood", sandbox_id: "sb-dogfood", state: "RUNNING" },
        proxy_url: "/v1/fleet/leases/ls-dogfood/proxy",
      });
    }
    if (req.method === "PUT" && req.url.includes("format=tar_gz")) {
      const tarPath = join(scratchRoot, "upload.tar.gz");
      await writeFile(tarPath, body);
      await execFileAsync("tar", ["-xzf", tarPath, "-C", guestWorkspace]);
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "PUT" && req.url.includes("format=single_file")) {
      const urlObj = new URL(req.url, "http://127.0.0.1");
      const guestPath = urlObj.searchParams.get("path") || "";
      assert.ok(guestPath.startsWith("/workspace/"));
      const rel = guestPath.slice("/workspace/".length);
      const dest = join(guestWorkspace, rel);
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, body);
      return sendJson(res, 200, { bytes_written: body.length });
    }
    if (req.method === "POST" && req.url.endsWith("/run")) {
      const { argv } = JSON.parse(body.toString("utf8"));
      try {
        const out = await execFileAsync(argv[0], argv.slice(1), { cwd: guestWorkspace, timeout: 15_000 });
        return sendJson(res, 200, { exit_code: 0, timed_out: false, stdout: out.stdout, stderr: out.stderr });
      } catch (err) {
        return sendJson(res, 200, {
          exit_code: typeof err.code === "number" ? err.code : 1,
          timed_out: Boolean(err.killed),
          stdout: err.stdout || "",
          stderr: err.stderr || "",
        });
      }
    }
    if (req.method === "POST" && req.url.endsWith("/rollback")) {
      return sendJson(res, 200, { rollback_us: 310 });
    }
    if (req.method === "GET" && req.url === "/v1/fleet/leases/ls-dogfood/proxy/v1/sandboxes/sb-dogfood") {
      return sendJson(res, 200, { sandbox_id: "sb-dogfood", rollback_count: 2, last_rollback_us: 310 });
    }
    if (req.method === "DELETE" && req.url === "/v1/fleet/leases/ls-dogfood") {
      return sendJson(res, 200, { released: true, state: "COMPLETED" });
    }
    return sendJson(res, 404, {});
  });

  try {
    let exitCode = 0;
    try {
      await execFileAsync(
        process.execPath,
        [
          join(REPO_ROOT, "examples/verified_pr_reviewer/src/index.mjs"),
          "--hub-url",
          hubSrv.url,
          "--hub-token",
          "pm_hub_dogfood",
          "--working-directory",
          stagingRepo,
          "--sync-mode",
          "tar",
          "--hypotheses-file",
          join(REPO_ROOT, "examples/verified_pr_reviewer/fixtures/dogfood_hypotheses.json"),
          "--report-json",
          reportJsonPath,
          "--report-md",
          reportMdPath,
          "--fail-on-verified",
        ],
        { cwd: REPO_ROOT, timeout: 30_000 },
      );
    } catch (err) {
      exitCode = err.code;
    }

    assert.equal(exitCode, 2);
    const report = JSON.parse(await readFile(reportJsonPath, "utf8"));
    const md = await readFile(reportMdPath, "utf8");

    assert.equal(report.metrics.total_candidates, 2);
    assert.equal(report.metrics.false_positive_count, 1);
    assert.equal(report.metrics.verified_count, 1);
    assert.equal(report.metrics.false_positive_suppression_rate, 0.5);
    assert.equal(report.metrics.in_place_rollbacks, 2);
    assert.equal(report.results[0].verdict, "false_positive");
    assert.equal(report.results[1].verdict, "verified");
    assert.equal(report.results[1].patch_guard.status, "blocked");
    assert.ok(md.includes("configFromEnv accepts unbounded max-retries"));
    assert.ok(!md.includes("False positive: classifyHighRiskPaths misses uppercase"));
  } finally {
    await hubSrv.close();
    await rm(scratchRoot, { recursive: true, force: true });
  }
});
