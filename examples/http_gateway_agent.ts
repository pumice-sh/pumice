import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import {
  ProxyUpstreamTlsMode,
  PumiceClient,
  PumiceError,
  RolloutPool,
  type SandboxHandle,
  type SecretPlaceholderConfig,
} from "@pumice-sh/sdk";

interface CliOptions {
  baseUrl: string;
  authToken: string;
  checkpointId: string;
  poolSize: number;
  tasks: number;
}

function parseCliArgs(): CliOptions {
  const { values } = parseArgs({
    options: {
      url: { type: "string" },
      token: { type: "string" },
      checkpoint: { type: "string" },
      "pool-size": { type: "string" },
      tasks: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
    strict: true,
  });

  if (values.help) {
    console.log(
      [
        "Usage: node examples/http_gateway_agent.ts --checkpoint <C0_ID> [options]",
        "",
        "Options:",
        "  --url <http-url>        pumiced HTTP gateway base URL (env: PUMICE_HTTP_URL, default: http://127.0.0.1:8080)",
        "  --token <bearer-token>  Bearer token matching pumiced --http-auth-token (env: PUMICE_HTTP_AUTH_TOKEN)",
        "  --checkpoint <cp-id>    Warm C0 checkpoint ID (env: PUMICE_CHECKPOINT)",
        "  --pool-size <n>         Sibling sandboxes in RolloutPool (default: 2)",
        "  --tasks <n>             Candidate rollout tasks to run (default: 4)",
      ].join("\n"),
    );
    process.exit(0);
  }

  const rawAddr =
    values.url ??
    process.env.PUMICE_HTTP_URL ??
    process.env.PUMICE_HTTP_ADDR ??
    "http://127.0.0.1:8080";
  const baseUrl = (
    rawAddr.startsWith("http://") || rawAddr.startsWith("https://") ? rawAddr : `http://${rawAddr}`
  ).replace(/\/+$/, "");
  const authToken = values.token ?? process.env.PUMICE_HTTP_AUTH_TOKEN ?? "";
  const checkpointId = values.checkpoint ?? process.env.PUMICE_CHECKPOINT ?? "";
  const poolSize = Number.parseInt(values["pool-size"] ?? "2", 10);
  const tasks = Number.parseInt(values.tasks ?? "4", 10);

  if (!checkpointId) {
    throw new Error("Missing --checkpoint <C0_ID> (or PUMICE_CHECKPOINT environment variable).");
  }
  if (!Number.isInteger(poolSize) || poolSize <= 0) {
    throw new Error(`--pool-size must be a positive integer, got ${values["pool-size"]}`);
  }
  if (!Number.isInteger(tasks) || tasks <= 0) {
    throw new Error(`--tasks must be a positive integer, got ${values.tasks}`);
  }

  return { baseUrl, authToken, checkpointId, poolSize, tasks };
}

function buildSecretBinding(
  name: string,
  allowedHosts: string[],
  hostEnvVar: string,
  tempDir: string,
): SecretPlaceholderConfig {
  if (process.env[hostEnvVar]) {
    return {
      name,
      allowed_hosts: allowedHosts,
      host_env_var: hostEnvVar,
    };
  }
  const secretPath = join(tempDir, `${name.toLowerCase()}.secret`);
  writeFileSync(secretPath, `demo-only-${name.toLowerCase()}`, { encoding: "utf8", mode: 0o600 });
  chmodSync(secretPath, 0o600);
  return {
    name,
    allowed_hosts: allowedHosts,
    host_file_path: secretPath,
  };
}

function decodeStreamChunk(event: Record<string, unknown>): string {
  if (typeof event.text === "string") {
    return event.text;
  }
  if (typeof event.data === "string") {
    return event.data;
  }
  if (event.data instanceof Uint8Array) {
    return new TextDecoder().decode(event.data);
  }
  if (typeof event.data_b64 === "string") {
    return Buffer.from(event.data_b64, "base64").toString("utf8");
  }
  return "";
}

async function probeGatewayMetadata(client: PumiceClient): Promise<void> {
  const health = await client.healthz();
  const spec = await client.openapi();
  const paths =
    spec.paths && typeof spec.paths === "object" ? Object.keys(spec.paths as object) : [];
  const openapiVersion = typeof spec.openapi === "string" ? spec.openapi : "3.1.0";
  console.log(
    `Gateway healthy (${health.status}), OpenAPI ${openapiVersion} routes=${paths.length}`,
  );
}

async function runSingleAgentLifecycle(client: PumiceClient, checkpointId: string): Promise<void> {
  const tempSecretDir = mkdtempSync(join(tmpdir(), "pumice-http-example-"));
  try {
    const openaiSecret = buildSecretBinding(
      "OPENAI_API_KEY",
      ["api.openai.com"],
      "HOST_OPENAI_KEY",
      tempSecretDir,
    );
    const anthropicSecret = buildSecretBinding(
      "ANTHROPIC_API_KEY",
      ["api.anthropic.com"],
      "HOST_ANTHROPIC_KEY",
      tempSecretDir,
    );

    const sb: SandboxHandle = await client.forkSandbox(checkpointId, {
      name: "ts-http-agent",
      labels: { sdk: "typescript", track: "http-gateway" },
      network: {
        enabled: true,
        allowed_hosts: ["api.openai.com:443"],
        deny_connect: true,
        upstream_tls_mode: ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
        secrets: [openaiSecret],
      },
    });

    try {
      console.log(
        `Forked sandbox ${sb.id} (epoch=${sb.info.epoch_id}, deny_connect=${Boolean(sb.network?.deny_connect)})`,
      );

      const exec1 = await sb.run([
        "/bin/sh",
        "-c",
        "echo 'step-1' > /tmp/agent-state.txt && cat /tmp/agent-state.txt",
      ]);
      console.log(
        `Initial run exit=${exec1.exit_code} duration=${exec1.duration_ms}ms stdout=${exec1.stdout.trim()}`,
      );

      const configPayload = new TextEncoder().encode("agent-config-v1\n");
      await sb.copyInBytes(configPayload, "/tmp/agent-config.txt");
      const copiedOutBytes = await sb.copyOutBytes("/tmp/agent-config.txt");
      const copiedOutText = new TextDecoder().decode(copiedOutBytes).trim();
      if (copiedOutText !== "agent-config-v1") {
        throw new Error(`Unexpected copyOutBytes content: ${copiedOutText}`);
      }
      console.log(
        `File transfer roundtrip /tmp/agent-config.txt (${copiedOutBytes.byteLength} bytes): ${copiedOutText}`,
      );

      let streamStdout = "";
      let streamStderr = "";
      let streamExitCode: number | undefined;
      for await (const event of sb.runStream([
        "/bin/sh",
        "-c",
        "cat /tmp/agent-config.txt && echo 'stream-stderr-line' >&2",
      ])) {
        const payload: Record<string, unknown> = { ...event };
        switch (event.type) {
          case "stdout":
            streamStdout += decodeStreamChunk(payload);
            break;
          case "stderr":
            streamStderr += decodeStreamChunk(payload);
            break;
          case "exit": {
            const exitObj =
              payload.exit && typeof payload.exit === "object"
                ? (payload.exit as Record<string, unknown>)
                : payload;
            if (typeof exitObj.exit_code === "number") {
              streamExitCode = exitObj.exit_code;
            }
            break;
          }
          case "error": {
            const detail =
              typeof payload.message === "string"
                ? payload.message
                : typeof payload.error_message === "string"
                  ? payload.error_message
                  : typeof payload.error === "string"
                    ? payload.error
                    : "unknown stream error";
            throw new Error(`runStream error event: ${detail}`);
          }
        }
      }
      console.log(
        `Streamed run exit=${streamExitCode ?? "unknown"} stdout=${streamStdout.trim()} stderr=${streamStderr.trim()}`,
      );

      const updatedNet = await sb.updateNetwork({
        enabled: true,
        allowed_hosts: ["api.openai.com:443", "api.anthropic.com:443"],
        deny_connect: false,
        upstream_tls_mode: ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
      });
      console.log(
        `Hot-reloaded network: allowed_hosts=[${(updatedNet.network?.allowed_hosts ?? []).join(", ")}], deny_connect=${updatedNet.network?.deny_connect}`,
      );

      const reloaded = await sb.reloadSecrets({
        secrets: [openaiSecret, anthropicSecret],
      });
      console.log(`Hot-reloaded secrets (${reloaded.reloaded_secret_names.join(", ")})`);

      const rb = await sb.rollback();
      console.log(
        `Rolled back sandbox ${sb.id}: epoch=${rb.epoch_id}, rollback_us=${rb.rollback_us}, dirty_pages=${rb.dirty_pages_discarded}`,
      );

      const verifyClean = await sb.run([
        "/bin/sh",
        "-c",
        "test ! -e /tmp/agent-state.txt && test ! -e /tmp/agent-config.txt && echo clean-after-rollback",
      ]);
      console.log(
        `Post-rollback check exit=${verifyClean.exit_code} stdout=${verifyClean.stdout.trim()}`,
      );
    } finally {
      await sb.remove({ force: true });
    }
  } finally {
    rmSync(tempSecretDir, { recursive: true, force: true });
  }
}

async function runPoolRollouts(client: PumiceClient, opts: CliOptions): Promise<void> {
  const pool = new RolloutPool(client, opts.checkpointId, {
    size: opts.poolSize,
    name_prefix: "ts-pool",
  });

  await pool.start();
  try {
    const taskIds = Array.from({ length: opts.tasks }, (_, idx) => idx);
    const results = await pool.map(
      taskIds,
      async (sb: SandboxHandle, taskId: number) => {
        const res = await sb.run([
          "/bin/sh",
          "-c",
          `test ! -e /tmp/cand.txt && echo "cand-${taskId}" > /tmp/cand.txt && cat /tmp/cand.txt`,
        ]);
        if (res.exit_code !== 0) {
          throw new Error(`Candidate ${taskId} failed with exit=${res.exit_code}: ${res.stderr}`);
        }
        return { taskId, output: res.stdout.trim(), durationMs: res.duration_ms };
      },
      { rollbackBetween: true },
    );

    console.log(`RolloutPool evaluated ${results.length} tasks across ${opts.poolSize} siblings:`);
    for (const item of results) {
      console.log(`  task ${item.taskId}: output=${item.output} (${item.durationMs}ms)`);
    }
  } finally {
    await pool.close();
  }
}

async function main(): Promise<void> {
  const opts = parseCliArgs();
  const client = new PumiceClient({
    baseUrl: opts.baseUrl,
    authToken: opts.authToken || undefined,
  });

  try {
    await probeGatewayMetadata(client);

    const caps = await client.capabilities();
    console.log(
      `Connected to pumiced ${caps.daemon_version} (arch=${caps.host.host_arch}, kvm=${caps.kvm_available})`,
    );

    const existing = await client.listSandboxes();
    console.log(`Active sandboxes before run: ${existing.length}`);

    await runSingleAgentLifecycle(client, opts.checkpointId);
    await runPoolRollouts(client, opts);
  } finally {
    client.close();
  }
}

main().catch((err: unknown) => {
  if (err instanceof PumiceError) {
    console.error(`PumiceError [${err.code}, status=${err.httpStatus}]: ${err.message}`);
  } else if (err instanceof Error) {
    console.error(`Error: ${err.message}`);
  } else {
    console.error("Unknown error:", err);
  }
  process.exitCode = 1;
});
