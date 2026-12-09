import { appendFile, mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";

import { createHubClient } from "../../../actions/pumice-run/src/hub_client.mjs";
import { resolveHubBearer } from "../../../actions/pumice-run/src/oidc.mjs";
import { loadHypothesesFromFile, proposeWithOpenAICompat, readPrDiff } from "./proposer.mjs";
import { formatMarkdownReport, postOrUpdateGitHubPrComment } from "./report.mjs";
import { verifyHypotheses } from "./verifier.mjs";

const VALUE_FLAGS = new Map([
  ["--hub-url", "hubUrl"],
  ["--hub-token", "hubToken"],
  ["--oidc-audience", "oidcAudience"],
  ["--tier", "tier"],
  ["--arch", "arch"],
  ["--vcpu", "vcpu"],
  ["--mem-mib", "memMib"],
  ["--ttl-secs", "ttlSecs"],
  ["--warm-spec-hash", "warmSpecHash"],
  ["--oci-image-digest", "ociImageDigest"],
  ["--setup-script", "setupScript"],
  ["--cache-key", "cacheKey"],
  ["--cache-mount-path", "cacheMountPath"],
  ["--working-directory", "workingDirectory"],
  ["--guest-workdir", "guestWorkdir"],
  ["--sync-mode", "syncMode"],
  ["--pumice-bin", "pumiceBin"],
  ["--command-timeout-secs", "commandTimeoutSecs"],
  ["--hypotheses-file", "hypothesesFile"],
  ["--llm-base-url", "llmBaseUrl"],
  ["--llm-model", "llmModel"],
  ["--llm-api-key", "llmApiKey"],
  ["--max-hypotheses", "maxHypotheses"],
  ["--diff-file", "diffFile"],
  ["--base-ref", "baseRef"],
  ["--head-ref", "headRef"],
  ["--report-json", "reportJson"],
  ["--report-md", "reportMd"],
  ["--github-repo", "githubRepo"],
  ["--pr-number", "prNumber"],
  ["--github-token", "githubToken"],
  ["--github-api-url", "githubApiUrl"],
]);

const BOOL_FLAGS = new Map([
  ["--post-pr-comment", "postPrComment"],
  ["--allow-high-risk-patch", "allowHighRiskPatch"],
  ["--fail-on-verified", "failOnVerified"],
]);

function parseIntOpt(raw, fallback, name) {
  if (raw === undefined || raw === "") return fallback;
  const val = Number.parseInt(String(raw), 10);
  if (!Number.isFinite(val)) throw new Error(`Invalid integer for ${name}: ${raw}`);
  return val;
}

export function parseArgs(argv, env = process.env) {
  const prMatch = /^refs\/pull\/(\d+)\//.exec(env.GITHUB_REF || "");
  const opts = {
    hubUrl: (env.PUMICE_HUB_URL || "").trim(),
    hubToken: env.PUMICE_HUB_TOKEN || "",
    oidcAudience: env.PUMICE_OIDC_AUDIENCE || "pumice-hub",
    tier: env.PUMICE_TIER || "untrusted-pr",
    arch: env.PUMICE_ARCH || "x86_64",
    vcpu: 2,
    memMib: 1024,
    ttlSecs: 900,
    warmSpecHash: (env.PUMICE_WARM_SPEC_HASH || "").trim(),
    ociImageDigest: (env.PUMICE_OCI_IMAGE_DIGEST || "").trim(),
    setupScript: "",
    cacheKey: (env.PUMICE_CACHE_KEY || "").trim(),
    cacheMountPath: "/cache",
    workingDirectory: ".",
    guestWorkdir: "/workspace",
    syncMode: "auto",
    pumiceBin: "pumice",
    commandTimeoutSecs: 120,
    hypothesesFile: "",
    llmBaseUrl: (env.LLM_BASE_URL || env.OPENAI_BASE_URL || "").trim(),
    llmModel: (env.LLM_MODEL || "").trim(),
    llmApiKey: env.LLM_API_KEY || env.OPENAI_API_KEY || "",
    maxHypotheses: 5,
    diffFile: "",
    baseRef: env.GITHUB_BASE_REF ? `origin/${env.GITHUB_BASE_REF}` : "",
    headRef: env.GITHUB_SHA || "HEAD",
    reportJson: "",
    reportMd: "",
    githubRepo: env.GITHUB_REPOSITORY || "",
    prNumber: prMatch ? Number.parseInt(prMatch[1], 10) : null,
    githubToken: env.GITHUB_TOKEN || "",
    githubApiUrl: env.GITHUB_API_URL || "https://api.github.com",
    postPrComment: false,
    allowHighRiskPatch: false,
    failOnVerified: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (BOOL_FLAGS.has(arg)) {
      opts[BOOL_FLAGS.get(arg)] = true;
      continue;
    }
    if (!VALUE_FLAGS.has(arg)) {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
    if (i + 1 >= argv.length) {
      throw new Error(`Missing value for CLI argument: ${arg}`);
    }
    const key = VALUE_FLAGS.get(arg);
    const val = argv[i + 1];
    i += 1;
    if (["vcpu", "memMib", "ttlSecs", "commandTimeoutSecs", "maxHypotheses"].includes(key)) {
      opts[key] = parseIntOpt(val, opts[key], arg);
    } else if (key === "prNumber") {
      opts[key] = parseIntOpt(val, null, arg);
    } else {
      opts[key] = val;
    }
  }

  return opts;
}

export async function runVerifiedReview(cfg, { env = process.env, fetchImpl = fetch, execFileImpl } = {}) {
  const hypotheses = cfg.hypothesesFile
    ? await loadHypothesesFromFile(cfg.hypothesesFile, cfg.maxHypotheses)
    : await proposeWithOpenAICompat({
        diffText: await readPrDiff({
          repoDir: cfg.workingDirectory,
          baseRef: cfg.baseRef,
          headRef: cfg.headRef,
          diffFile: cfg.diffFile,
          execFileImpl,
        }),
        baseUrl: cfg.llmBaseUrl,
        model: cfg.llmModel,
        apiKey: cfg.llmApiKey,
        maxHypotheses: cfg.maxHypotheses,
        fetchImpl,
      });

  let reviewResult;
  if (hypotheses.length === 0) {
    reviewResult = {
      lease_id: "",
      host_id: "",
      sandbox_id: "",
      sync_mode: "none",
      sandbox_telemetry: null,
      results: [],
      metrics: {
        total_candidates: 0,
        verified_count: 0,
        false_positive_count: 0,
        error_count: 0,
        false_positive_suppression_rate: 0,
        in_place_rollbacks: 0,
        workspace_cleanups: 0,
        avg_rollback_us: 0,
        max_rollback_us: 0,
        total_duration_ms: 0,
      },
    };
  } else {
    if (!cfg.hubUrl) {
      throw new Error("--hub-url (or PUMICE_HUB_URL) is required when hypotheses > 0");
    }
    const { bearer } = await resolveHubBearer({
      hubToken: cfg.hubToken,
      oidcAudience: cfg.oidcAudience,
      env,
      fetchImpl,
    });
    const client = createHubClient({ hubUrl: cfg.hubUrl, bearer, fetchImpl });

    const runId = env.GITHUB_RUN_ID || "local";
    const job = env.GITHUB_JOB || "verified-ai-review";
    const attempt = env.GITHUB_RUN_ATTEMPT || "1";
    const leaseReq = {
      access_mode: "PROXY",
      arch: cfg.arch,
      ttl_secs: cfg.ttlSecs,
      idempotency_key: `gh-review-${runId}-${job}-${attempt}`,
      allow_cas_sync: true,
    };
    if (cfg.tier) leaseReq.labels = { tier: cfg.tier };
    if (cfg.githubRepo) leaseReq.repo = cfg.githubRepo;
    if (cfg.prNumber) leaseReq.pr_number = cfg.prNumber;
    if (cfg.warmSpecHash) {
      leaseReq.warm_spec_hash = cfg.warmSpecHash;
    } else if (cfg.ociImageDigest) {
      leaseReq.warm_spec = {
        oci_image_digest: cfg.ociImageDigest,
        setup_script: cfg.setupScript || "",
        arch: cfg.arch,
        mem_mb: cfg.memMib,
        vcpu: cfg.vcpu,
      };
    }
    if (cfg.cacheKey) {
      leaseReq.cache_key = cfg.cacheKey;
      leaseReq.cache_mount_path = cfg.cacheMountPath;
    }

    const lease = await client.createLease(leaseReq);
    const leaseId = lease?.lease?.lease_id;
    try {
      reviewResult = await verifyHypotheses({
        hypotheses,
        client,
        lease,
        bearer,
        workingDirectory: cfg.workingDirectory,
        guestWorkdir: cfg.guestWorkdir,
        syncMode: cfg.syncMode,
        pumiceBin: cfg.pumiceBin,
        workspaceBranch: cfg.prNumber ? `pr/${cfg.prNumber}` : "review/main",
        commandTimeoutSecs: cfg.commandTimeoutSecs,
        allowHighRiskPatch: cfg.allowHighRiskPatch,
        execFileImpl,
      });
    } finally {
      if (leaseId) {
        try {
          await client.releaseLease(leaseId);
        } catch (err) {
          process.stderr.write(`warning: failed releasing lease ${leaseId}: ${err.message}\n`);
        }
      }
    }
  }

  const markdown = formatMarkdownReport(reviewResult);
  if (cfg.reportJson) {
    await mkdir(dirname(cfg.reportJson), { recursive: true });
    await writeFile(cfg.reportJson, `${JSON.stringify(reviewResult, null, 2)}\n`, "utf8");
  }
  if (cfg.reportMd) {
    await mkdir(dirname(cfg.reportMd), { recursive: true });
    await writeFile(cfg.reportMd, markdown, "utf8");
  }
  if (env.GITHUB_STEP_SUMMARY) {
    await appendFile(env.GITHUB_STEP_SUMMARY, `${markdown}\n`, "utf8");
  }

  let commentResult = null;
  if (cfg.postPrComment) {
    commentResult = await postOrUpdateGitHubPrComment({
      repo: cfg.githubRepo,
      prNumber: cfg.prNumber,
      token: cfg.githubToken,
      body: markdown,
      apiUrl: cfg.githubApiUrl,
      fetchImpl,
    });
  }

  return { reviewResult, markdown, commentResult };
}

async function main() {
  const cfg = parseArgs(process.argv.slice(2));
  const { reviewResult, markdown } = await runVerifiedReview(cfg);
  process.stdout.write(markdown);
  if (cfg.failOnVerified && reviewResult.metrics.verified_count > 0) {
    process.exitCode = 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`pumice verified-pr-reviewer failed: ${err.message}\n`);
    process.exitCode = 1;
  });
}
