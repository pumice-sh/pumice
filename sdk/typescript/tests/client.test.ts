import assert from "node:assert/strict";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { resolve } from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  type CacheBaseInfo,
  type CheckpointInfo,
  CommandExitStatus,
  CopyFormat,
  DiskCloneMethod,
  type DiskInfo,
  InvalidArgumentError,
  type NetworkConfig,
  PreconditionError,
  ProxyUpstreamTlsMode,
  type PtySessionInfo,
  PtySessionState,
  PumiceClient,
  PumiceError,
  PumiceTimeoutError,
  type RunStreamEvent,
  SandboxNotFoundError,
  SandboxState,
  type SandboxInfo,
  type SandboxNetworkInfo,
  type SecretPlaceholderConfig,
  UnauthorizedError,
  UnavailableError,
  type WorkspaceBranchInfo,
  WorkspaceDiffKind,
  WorkspaceDriftPolicy,
  WorkspaceGitMergeMode,
  buildCheckpointTree,
  decodeOutputBase64,
  isRunSuccess,
} from "../src/index.js";

interface RecordedRequest {
  method: string;
  pathname: string;
  query: URLSearchParams;
  headers: Record<string, string | string[] | undefined>;
  body: Record<string, unknown> | null;
}

class MockPumiceHttpServer {
  private server: Server;
  baseUrl = "";
  requiredToken: string | null = null;
  requests: RecordedRequest[] = [];

  private nextSandboxSeq = 0;
  private nextCheckpointSeq = 0;
  private nextCommitSeq = 0;

  sandboxes = new Map<string, SandboxInfo>();
  checkpoints = new Map<string, CheckpointInfo>();
  disks = new Map<string, DiskInfo>();
  caches = new Map<string, CacheBaseInfo>();
  branches = new Map<string, WorkspaceBranchInfo>();
  ptySessions = new Map<string, PtySessionInfo[]>();
  files = new Map<string, { data: Buffer; format: CopyFormat; mode: number }>();

  failForkAfter: number | null = null;
  forkAttempts = 0;
  failRollbackIds = new Set<string>();
  failRemoveWithoutForceIds = new Set<string>();
  responseDelayMs = 0;
  forceRawErrorResponse: { status: number; body: string } | null = null;
  maxUploadBytes: number | null = null;
  runStreamChunks: Array<Buffer | string> | null = null;
  runStreamChunkDelayMs = 0;
  streamAbortedCount = 0;
  omitCopyMetadataHeaders = false;

  constructor() {
    this.server = createServer((req, res) => {
      this.handle(req, res).catch(() => {
        if (!res.headersSent && !res.destroyed) {
          res.statusCode = 500;
          res.end();
        }
      });
    });
  }

  async start(): Promise<string> {
    await new Promise<void>((resolveStart) => {
      this.server.listen(0, "127.0.0.1", () => resolveStart());
    });
    const addr = this.server.address() as AddressInfo;
    this.baseUrl = `http://127.0.0.1:${addr.port}`;
    return this.baseUrl;
  }

  async stop(): Promise<void> {
    this.server.closeAllConnections();
    await new Promise<void>((resolveStop, rejectStop) => {
      this.server.close((err) => {
        if (err) rejectStop(err);
        else resolveStop();
      });
    });
  }

  private sendJson(res: ServerResponse, status: number, payload: unknown): void {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(body),
    });
    res.end(body);
  }

  private sendError(res: ServerResponse, status: number, code: string, message: string): void {
    this.sendJson(res, status, { error: { code, message } });
  }

  private async readRawBody(req: IncomingMessage): Promise<Buffer> {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  private parseJsonBody(
    rawBytes: Buffer,
    contentType: string | undefined,
  ): Record<string, unknown> | null {
    if (contentType?.includes("application/octet-stream")) {
      return null;
    }
    const raw = rawBytes.toString("utf8").trim();
    if (!raw) {
      return null;
    }
    return JSON.parse(raw) as Record<string, unknown>;
  }

  private buildNetworkInfo(
    net: NetworkConfig | null | undefined,
    idx: number,
  ): SandboxNetworkInfo | null {
    if (!net || net.enabled === false) {
      return null;
    }
    const placeholders: Record<string, string> = {};
    const secretNames: string[] = [];
    for (const s of net.secrets ?? []) {
      secretNames.push(s.name);
      placeholders[s.name] = s.placeholder ?? `pumice_ph_${idx}_${s.name}`;
    }
    return {
      enabled: true,
      proxy_url: `http://127.0.0.1:${31000 + idx}`,
      allowed_hosts: net.allowed_hosts ?? [],
      secret_names: secretNames,
      secret_placeholders: placeholders,
      deny_connect: net.deny_connect ?? false,
      upstream_tls_mode: net.upstream_tls_mode ?? ProxyUpstreamTlsMode.UNSPECIFIED,
      mitm_enabled: net.enable_mitm ?? false,
      mitm_ca_cert_pem: net.enable_mitm
        ? "-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n"
        : "",
      mitm_ca_guest_path:
        net.mitm_ca_guest_path ?? (net.enable_mitm ? "/etc/ssl/pumice-ca.pem" : ""),
      mitm_hosts: net.mitm_hosts ?? [],
    };
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (this.responseDelayMs > 0) {
      await new Promise<void>((resolveDelay) => {
        const timer = setTimeout(resolveDelay, this.responseDelayMs);
        req.once("close", () => {
          clearTimeout(timer);
          resolveDelay();
        });
      });
    }
    if (req.destroyed || res.destroyed) {
      return;
    }

    if (this.forceRawErrorResponse) {
      const { status, body } = this.forceRawErrorResponse;
      res.writeHead(status, { "Content-Type": "text/plain" });
      res.end(body);
      return;
    }

    const url = new URL(req.url ?? "/", this.baseUrl || "http://127.0.0.1");
    const method = req.method ?? "GET";
    const rawBody = await this.readRawBody(req);
    const body = this.parseJsonBody(rawBody, req.headers["content-type"]);

    this.requests.push({
      method,
      pathname: url.pathname,
      query: url.searchParams,
      headers: req.headers,
      body,
    });

    if (this.requiredToken !== null) {
      const auth = req.headers.authorization;
      if (auth !== `Bearer ${this.requiredToken}`) {
        this.sendError(res, 401, "UNAUTHENTICATED", "missing or invalid bearer token");
        return;
      }
    }

    const path = url.pathname;

    if (method === "GET" && path === "/v1/healthz") {
      this.sendJson(res, 200, { status: "ok" });
      return;
    }
    if (method === "GET" && path === "/openapi.json") {
      this.sendJson(res, 200, {
        openapi: "3.1.0",
        info: { title: "Pumice HTTP API", version: "0.4.0" },
      });
      return;
    }
    if (method === "GET" && path === "/v1/capabilities") {
      this.sendJson(res, 200, {
        kvm_available: true,
        kvm_device_path: "/dev/kvm",
        vmm_bin: "/usr/local/bin/pumice-vmm",
        assets_dir: "/var/lib/pumice/assets",
        assets_valid: true,
        daemon_version: "0.4.0",
        api_version: "v1",
        capability_flags: {
          warm_base_fork: true,
          in_place_rollback: true,
          virtio_console_shm: true,
          pure_ram_overlay: true,
          file_copy: true,
          mcp_server: true,
          user_space_network: true,
          interactive_pty: true,
          workspace_cow: true,
        },
        active_sandboxes: 0,
        stored_checkpoints: 0,
        spare_pool_warm: 2,
        rootfs_fs_mode: "auto",
        host: {
          host_arch: "x86_64",
          wire_protocol_version: 1,
          asset_version: "v1",
          assets_ready: true,
          kvm_error: null,
          assets_error: null,
          default_vcpu_count: 2,
          default_mem_size_mib: 512,
          default_command_timeout_ms: 60000,
          cgroup: {
            state: "degraded_read_only_or_restricted",
            cgroup_mount: "/sys/fs/cgroup",
            self_cgroup_path: "/user.slice",
            delegation_root: null,
            available_controllers: ["cpu", "memory"],
            delegated_controllers: [],
            cpu_enforced: false,
            memory_enforced: false,
            io_enforced: false,
            in_lxc_container: true,
            reason: "mock",
          },
        },
      });
      return;
    }

    if (method === "POST" && path === "/v1/sandboxes") {
      this.nextSandboxSeq += 1;
      const id = `sb-${this.nextSandboxSeq}`;
      const netCfg = body?.network as NetworkConfig | undefined;
      const wsCfg = body?.workspace as
        | { branch?: string; mount_path?: string; host_repo_path?: string }
        | undefined;
      const diskCfg = body?.disk as
        | { disk_id?: string; cache_key?: string; mount_path?: string; read_only?: boolean }
        | undefined;

      const sandbox: SandboxInfo = {
        id,
        name: (body?.name as string | undefined) ?? "",
        state: SandboxState.READY,
        parent_checkpoint_id: "",
        epoch_id: 0,
        vcpu_count: (body?.vcpu_count as number | undefined) ?? 2,
        mem_size_mib: (body?.mem_size_mib as number | undefined) ?? 512,
        created_at_unix_ms: 1700000000000 + this.nextSandboxSeq,
        labels: (body?.labels as Record<string, string> | undefined) ?? {},
        vmm_pid: 40000 + this.nextSandboxSeq,
        exit_reason: "",
        serial_log_tail: "",
        rollback_count: 0,
        last_rollback_us: 0,
        network: this.buildNetworkInfo(netCfg, this.nextSandboxSeq),
        workspace: wsCfg
          ? {
              branch: wsCfg.branch ?? "main",
              mount_path: wsCfg.mount_path ?? "/workspace",
              base_commit: "commit-1",
              head_commit: "commit-1",
              tree_id: "tree-1",
              host_repo_path: wsCfg.host_repo_path ?? "",
            }
          : null,
        disk: diskCfg
          ? {
              disk_id: diskCfg.disk_id ?? (diskCfg.cache_key ? `cache-${id}` : ""),
              mount_path: diskCfg.mount_path ?? "/mnt/persist",
              read_only: diskCfg.read_only ?? false,
              device_path: "/dev/vdb",
              ...(diskCfg.cache_key ? { cache_key: diskCfg.cache_key, ephemeral: true } : {}),
            }
          : null,
      };
      this.sandboxes.set(id, sandbox);
      this.sendJson(res, 201, { sandbox, boot_us: 12000 });
      return;
    }

    if (method === "GET" && path === "/v1/sandboxes") {
      const includeStopped = url.searchParams.get("include_stopped") === "true";
      const all = Array.from(this.sandboxes.values()).filter(
        (sb) => includeStopped || sb.state !== SandboxState.STOPPED,
      );
      this.sendJson(res, 200, { sandboxes: all });
      return;
    }

    const sbMatch = path.match(/^\/v1\/sandboxes\/([^/]+)$/);
    if (sbMatch) {
      const sbId = decodeURIComponent(sbMatch[1] ?? "");
      const sb = this.sandboxes.get(sbId);
      if (method === "GET") {
        if (!sb) {
          this.sendError(res, 404, "NOT_FOUND", `sandbox ${sbId} not found`);
          return;
        }
        this.sendJson(res, 200, { sandbox: sb });
        return;
      }
      if (method === "DELETE") {
        if (!sb) {
          this.sendError(res, 404, "NOT_FOUND", `sandbox ${sbId} not found`);
          return;
        }
        const force = url.searchParams.get("force") === "true";
        if (!force && this.failRemoveWithoutForceIds.has(sbId)) {
          this.sendError(res, 412, "FAILED_PRECONDITION", `sandbox ${sbId} is busy`);
          return;
        }
        this.sandboxes.delete(sbId);
        this.sendJson(res, 200, { removed: true, sandbox_id: sbId });
        return;
      }
    }

    const sbActionMatch = path.match(
      /^\/v1\/sandboxes\/([^/]+)\/(run|rollback|checkpoints|network|reload-secrets|pty-sessions)$/,
    );
    if (sbActionMatch) {
      const sbId = decodeURIComponent(sbActionMatch[1] ?? "");
      const action = sbActionMatch[2];
      const sb = this.sandboxes.get(sbId);
      if (!sb) {
        this.sendError(res, 404, "NOT_FOUND", `sandbox ${sbId} not found`);
        return;
      }

      if (action === "run" && method === "POST") {
        const argv = (body?.argv as string[] | undefined) ?? [];
        const stdout = `ran:${argv.join(" ")}`;
        const stderr = "";
        this.sendJson(res, 200, {
          exit_code: 0,
          signal: 0,
          status: CommandExitStatus.EXITED,
          stdout,
          stderr,
          stdout_b64: Buffer.from(stdout, "utf8").toString("base64"),
          stderr_b64: "",
          timed_out: false,
          cancelled: false,
          error_message: "",
          duration_ms: 4,
        });
        return;
      }

      if (action === "rollback" && method === "POST") {
        if (this.failRollbackIds.has(sbId)) {
          this.sendError(res, 503, "UNAVAILABLE", `vmm crashed on ${sbId}`);
          return;
        }
        const updated: SandboxInfo = {
          ...sb,
          epoch_id: sb.epoch_id + 1,
          rollback_count: sb.rollback_count + 1,
          last_rollback_us: 640,
        };
        this.sandboxes.set(sbId, updated);
        this.sendJson(res, 200, {
          sandbox: updated,
          epoch_id: updated.epoch_id,
          dirty_pages_discarded: 12,
          rollback_us: 640,
        });
        return;
      }

      if (action === "checkpoints" && method === "POST") {
        this.nextCheckpointSeq += 1;
        const cpId = `cp-${this.nextCheckpointSeq}`;
        const parentCp = sb.parent_checkpoint_id;
        const parentDepth =
          parentCp && this.checkpoints.has(parentCp)
            ? (this.checkpoints.get(parentCp)?.depth ?? 0) + 1
            : 0;
        const cp: CheckpointInfo = {
          id: cpId,
          name: (body?.name as string | undefined) ?? cpId,
          source_sandbox_id: sbId,
          vcpu_count: sb.vcpu_count,
          mem_size_mib: sb.mem_size_mib,
          memory_file_bytes: sb.mem_size_mib * 1024 * 1024,
          created_at_unix_ms: 1700000001000 + this.nextCheckpointSeq,
          ref_count: 0,
          labels: (body?.labels as Record<string, string> | undefined) ?? {},
          asset_version: "v1",
          parent_checkpoint_id: parentCp,
          depth: parentDepth,
          child_count: 0,
          descendant_ref_count: 0,
        };
        this.checkpoints.set(cpId, cp);
        this.sendJson(res, 201, { checkpoint: cp, capture_us: 8500 });
        return;
      }

      if (action === "network" && method === "PUT") {
        const netArg = body?.network as NetworkConfig | null | undefined;
        if (netArg?.allowed_hosts?.includes("*")) {
          this.sendError(res, 400, "INVALID_ARGUMENT", "wildcard '*' is disallowed");
          return;
        }
        const nextNetwork = netArg === null ? null : this.buildNetworkInfo(netArg, 1);
        const updated: SandboxInfo = { ...sb, network: nextNetwork };
        this.sandboxes.set(sbId, updated);
        this.sendJson(res, 200, { sandbox: updated, network: nextNetwork });
        return;
      }

      if (action === "reload-secrets" && method === "POST") {
        if (!sb.network?.enabled) {
          this.sendError(res, 412, "FAILED_PRECONDITION", "networking is disabled on sandbox");
          return;
        }
        const replacement = body?.secrets as SecretPlaceholderConfig[] | undefined;
        let nextNetwork = sb.network;
        let reloadedNames = sb.network.secret_names;
        if (replacement && replacement.length > 0) {
          const placeholders: Record<string, string> = {};
          const names: string[] = [];
          for (const item of replacement) {
            names.push(item.name);
            placeholders[item.name] = item.placeholder ?? `pumice_reloaded_${item.name}`;
          }
          nextNetwork = {
            ...sb.network,
            secret_names: names,
            secret_placeholders: placeholders,
          };
          reloadedNames = names;
        }
        const updated: SandboxInfo = { ...sb, network: nextNetwork };
        this.sandboxes.set(sbId, updated);
        this.sendJson(res, 200, {
          sandbox: updated,
          network: nextNetwork,
          reloaded_secret_names: reloadedNames,
        });
        return;
      }

      if (action === "pty-sessions" && method === "GET") {
        const sessions = this.ptySessions.get(sbId) ?? [];
        this.sendJson(res, 200, { sessions });
        return;
      }
    }

    const runStreamMatch = path.match(/^\/v1\/sandboxes\/([^/]+)\/run\/stream$/);
    if (runStreamMatch && method === "POST") {
      const sbId = decodeURIComponent(runStreamMatch[1] ?? "");
      const sb = this.sandboxes.get(sbId);
      if (!sb) {
        this.sendError(res, 404, "NOT_FOUND", `sandbox ${sbId} not found`);
        return;
      }
      res.writeHead(200, { "Content-Type": "application/x-ndjson" });
      let clientClosed = false;
      res.once("close", () => {
        if (!res.writableEnded) {
          clientClosed = true;
          this.streamAbortedCount += 1;
        }
      });

      const argv = (body?.argv as string[] | undefined) ?? [];
      const chunks: Array<Buffer | string> = this.runStreamChunks ?? [
        `${JSON.stringify({
          type: "stdout",
          data_b64: Buffer.from(`ran:${argv.join(" ")}`, "utf8").toString("base64"),
          data: `ran:${argv.join(" ")}`,
        })}\n`,
        `${JSON.stringify({
          type: "exit",
          exit_code: 0,
          signal: 0,
          status: CommandExitStatus.EXITED,
          timed_out: false,
          cancelled: false,
          error_message: "",
          duration_ms: 3,
        })}\n`,
      ];

      for (const chunk of chunks) {
        if (clientClosed || res.destroyed) {
          return;
        }
        res.write(chunk);
        if (this.runStreamChunkDelayMs > 0) {
          await new Promise((r) => setTimeout(r, this.runStreamChunkDelayMs));
        }
      }
      if (!clientClosed && !res.destroyed) {
        res.end();
      }
      return;
    }

    const filesMatch = path.match(/^\/v1\/sandboxes\/([^/]+)\/files$/);
    if (filesMatch) {
      const sbId = decodeURIComponent(filesMatch[1] ?? "");
      const sb = this.sandboxes.get(sbId);
      if (!sb) {
        this.sendError(res, 404, "NOT_FOUND", `sandbox ${sbId} not found`);
        return;
      }
      const guestPath = url.searchParams.get("path") ?? "";
      const key = `${sbId}:${guestPath}`;

      if (method === "PUT") {
        if (this.maxUploadBytes !== null && rawBody.byteLength > this.maxUploadBytes) {
          this.sendError(
            res,
            413,
            "invalid_argument",
            `upload ${rawBody.byteLength} bytes exceeds limit ${this.maxUploadBytes}`,
          );
          return;
        }
        const fmt = (url.searchParams.get("format") ?? CopyFormat.SINGLE_FILE) as CopyFormat;
        const rawMode = url.searchParams.get("mode");
        const mode = rawMode !== null ? Number.parseInt(rawMode, 10) : 0o644;
        this.files.set(key, { data: rawBody, format: fmt, mode });
        this.sendJson(res, 200, { bytes_written: rawBody.byteLength });
        return;
      }

      if (method === "GET") {
        const stored = this.files.get(key);
        if (!stored) {
          this.sendError(res, 404, "NOT_FOUND", `guest path ${guestPath} not found`);
          return;
        }
        const contentType =
          stored.format === CopyFormat.TAR_GZ
            ? "application/gzip"
            : stored.format === CopyFormat.TAR
              ? "application/x-tar"
              : "application/octet-stream";
        const headers: Record<string, string | number> = {
          "Content-Type": contentType,
          "Content-Length": stored.data.byteLength,
        };
        if (!this.omitCopyMetadataHeaders) {
          headers["X-Pumice-Copy-Format"] = stored.format;
          headers["X-Pumice-File-Mode"] = String(stored.mode);
          headers["X-Pumice-Total-Bytes"] = String(stored.data.byteLength);
        }
        res.writeHead(200, headers);
        res.end(stored.data);
        return;
      }
    }

    const ptyCloseMatch = path.match(/^\/v1\/sandboxes\/([^/]+)\/pty-sessions\/([^/]+)$/);
    if (ptyCloseMatch && method === "DELETE") {
      const sbId = decodeURIComponent(ptyCloseMatch[1] ?? "");
      const sessionId = decodeURIComponent(ptyCloseMatch[2] ?? "");
      const sessions = this.ptySessions.get(sbId) ?? [];
      const idx = sessions.findIndex((s) => s.session_id === sessionId);
      if (idx === -1) {
        this.sendError(res, 404, "NOT_FOUND", `pty session ${sessionId} not found`);
        return;
      }
      sessions.splice(idx, 1);
      this.ptySessions.set(sbId, sessions);
      this.sendJson(res, 200, { sandbox_id: sbId, session_id: sessionId, closed: true });
      return;
    }

    if (method === "GET" && path === "/v1/checkpoints") {
      const parentFilter = url.searchParams.get("parent_checkpoint_id");
      const all = Array.from(this.checkpoints.values()).filter(
        (cp) => !parentFilter || cp.parent_checkpoint_id === parentFilter,
      );
      this.sendJson(res, 200, { checkpoints: all });
      return;
    }

    const cpForkMatch = path.match(/^\/v1\/checkpoints\/([^/]+)\/fork$/);
    if (cpForkMatch && method === "POST") {
      const cpId = decodeURIComponent(cpForkMatch[1] ?? "");
      const cp = this.checkpoints.get(cpId);
      if (!cp) {
        this.sendError(res, 404, "NOT_FOUND", `checkpoint ${cpId} not found`);
        return;
      }
      this.forkAttempts += 1;
      if (this.failForkAfter !== null && this.forkAttempts >= this.failForkAfter) {
        this.sendError(res, 503, "UNAVAILABLE", "simulated fork failure");
        return;
      }
      this.nextSandboxSeq += 1;
      const id = `sb-${this.nextSandboxSeq}`;
      const sandbox: SandboxInfo = {
        id,
        name: (body?.name as string | undefined) ?? "",
        state: SandboxState.READY,
        parent_checkpoint_id: cpId,
        epoch_id: 0,
        vcpu_count: cp.vcpu_count,
        mem_size_mib: cp.mem_size_mib,
        created_at_unix_ms: 1700000002000 + this.nextSandboxSeq,
        labels: (body?.labels as Record<string, string> | undefined) ?? {},
        vmm_pid: 41000 + this.nextSandboxSeq,
        exit_reason: "",
        serial_log_tail: "",
        rollback_count: 0,
        last_rollback_us: 0,
        network: this.buildNetworkInfo(
          body?.network as NetworkConfig | undefined,
          this.nextSandboxSeq,
        ),
        workspace: null,
        disk: null,
      };
      this.sandboxes.set(id, sandbox);
      this.sendJson(res, 201, { sandbox, fork_us: 1450 });
      return;
    }

    const cpDeleteMatch = path.match(/^\/v1\/checkpoints\/([^/]+)$/);
    if (cpDeleteMatch && method === "DELETE") {
      const cpId = decodeURIComponent(cpDeleteMatch[1] ?? "");
      if (!this.checkpoints.has(cpId)) {
        this.sendError(res, 404, "NOT_FOUND", `checkpoint ${cpId} not found`);
        return;
      }
      const recursive = url.searchParams.get("recursive") === "true";
      const children = Array.from(this.checkpoints.values()).filter(
        (c) => c.parent_checkpoint_id === cpId,
      );
      if (children.length > 0 && !recursive) {
        this.sendError(
          res,
          412,
          "FAILED_PRECONDITION",
          "checkpoint has children; use recursive=true",
        );
        return;
      }
      const removedIds: string[] = [];
      const collect = (id: string): void => {
        for (const c of this.checkpoints.values()) {
          if (c.parent_checkpoint_id === id) {
            collect(c.id);
          }
        }
        this.checkpoints.delete(id);
        removedIds.push(id);
      };
      collect(cpId);
      this.sendJson(res, 200, { removed: true, removed_checkpoint_ids: removedIds });
      return;
    }

    if (method === "GET" && path === "/v1/disks") {
      this.sendJson(res, 200, { disks: Array.from(this.disks.values()) });
      return;
    }
    if (method === "POST" && path === "/v1/disks") {
      const id = body?.id as string;
      const disk: DiskInfo = {
        id,
        logical_bytes: body?.size_bytes as number,
        allocated_bytes: 4096,
        created_at_unix_ms: 1700000003000,
        label: (body?.label as string | undefined) ?? "",
        attached_sandbox_id: "",
        snapshots: [],
      };
      this.disks.set(id, disk);
      this.sendJson(res, 201, { disk });
      return;
    }

    const diskMatch = path.match(/^\/v1\/disks\/([^/]+)$/);
    if (diskMatch) {
      const diskId = decodeURIComponent(diskMatch[1] ?? "");
      const disk = this.disks.get(diskId);
      if (!disk) {
        this.sendError(res, 404, "NOT_FOUND", `disk ${diskId} not found`);
        return;
      }
      if (method === "GET") {
        this.sendJson(res, 200, { disk });
        return;
      }
      if (method === "DELETE") {
        this.disks.delete(diskId);
        this.sendJson(res, 200, { deleted: true });
        return;
      }
    }

    const diskActionMatch = path.match(/^\/v1\/disks\/([^/]+)\/(snapshot|clone|rollback)$/);
    if (diskActionMatch && method === "POST") {
      const diskId = decodeURIComponent(diskActionMatch[1] ?? "");
      const action = diskActionMatch[2];
      const disk = this.disks.get(diskId);
      if (!disk) {
        this.sendError(res, 404, "NOT_FOUND", `disk ${diskId} not found`);
        return;
      }
      if (action === "snapshot") {
        const snapId = body?.snapshot_id as string;
        const updated: DiskInfo = { ...disk, snapshots: [...disk.snapshots, snapId] };
        this.disks.set(diskId, updated);
        this.sendJson(res, 201, {
          disk: updated,
          snapshot_id: snapId,
          clone_method: DiskCloneMethod.REFLINK,
        });
        return;
      }
      if (action === "clone") {
        const newDiskId = body?.new_disk_id as string;
        const cloned: DiskInfo = {
          ...disk,
          id: newDiskId,
          snapshots: [],
        };
        this.disks.set(newDiskId, cloned);
        this.sendJson(res, 201, { disk: cloned, clone_method: DiskCloneMethod.REFLINK });
        return;
      }
      if (action === "rollback") {
        this.sendJson(res, 200, { disk, clone_method: DiskCloneMethod.REFLINK });
        return;
      }
    }

    if (method === "GET" && path === "/v1/caches") {
      this.sendJson(res, 200, { caches: Array.from(this.caches.values()) });
      return;
    }
    if (method === "POST" && path === "/v1/caches") {
      const sourceDiskId = body?.source_disk_id as string;
      const cacheKey = body?.cache_key as string;
      const disk = this.disks.get(sourceDiskId);
      if (!disk) {
        this.sendError(res, 404, "NOT_FOUND", `disk ${sourceDiskId} not found`);
        return;
      }
      const cache: CacheBaseInfo = {
        key: cacheKey,
        digest_sha256: "b".repeat(64),
        logical_bytes: disk.logical_bytes,
        allocated_bytes: disk.allocated_bytes,
        block_size: 4096,
      };
      this.caches.set(cacheKey, cache);
      this.sendJson(res, 201, { cache });
      return;
    }
    const cacheMatch = path.match(/^\/v1\/caches\/([^/]+)$/);
    if (cacheMatch && method === "DELETE") {
      const cacheKey = decodeURIComponent(cacheMatch[1] ?? "");
      if (!this.caches.delete(cacheKey)) {
        this.sendError(res, 404, "NOT_FOUND", `cache ${cacheKey} not found`);
        return;
      }
      this.sendJson(res, 200, { cache_key: cacheKey, deleted: true });
      return;
    }

    if (method === "GET" && path === "/v1/workspaces/branches") {
      this.sendJson(res, 200, { branches: Array.from(this.branches.values()) });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/snapshot") {
      this.nextCommitSeq += 1;
      const branchName = (body?.branch as string | undefined) || `snap-${this.nextCommitSeq}`;
      const commitId = `commit-${this.nextCommitSeq}`;
      const treeId = `tree-${this.nextCommitSeq}`;
      const branchInfo: WorkspaceBranchInfo = {
        name: branchName,
        head_commit_id: commitId,
        tree_id: treeId,
        message: (body?.message as string | undefined) ?? "",
        created_at_unix_ms: 1700000004000,
        metadata: {},
      };
      this.branches.set(branchName, branchInfo);
      this.sendJson(res, 200, {
        branch: branchName,
        commit: {
          commit_id: commitId,
          tree_id: treeId,
          parents: [],
          message: branchInfo.message,
          author: (body?.author as string | undefined) ?? "",
          created_at_unix_ms: 1700000004000,
          metadata: {},
        },
        file_count: 3,
        total_bytes: 128,
        new_blobs: 3,
        reused_blobs: 0,
        git_head_oid: "abc123",
        git_branch: "main",
        git_is_clean: true,
      });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/fork") {
      const source = this.branches.get(body?.source_branch as string);
      if (!source) {
        this.sendError(res, 404, "NOT_FOUND", "source branch not found");
        return;
      }
      const newName = body?.new_branch as string;
      const forked: WorkspaceBranchInfo = { ...source, name: newName };
      this.branches.set(newName, forked);
      this.sendJson(res, 200, { branch: forked });
      return;
    }
    const wsBranchDelMatch = path.match(/^\/v1\/workspaces\/branches\/(.+)$/);
    if (wsBranchDelMatch && method === "DELETE") {
      const branchName = decodeURIComponent(wsBranchDelMatch[1] ?? "");
      if (!this.branches.delete(branchName)) {
        this.sendError(res, 404, "NOT_FOUND", `branch ${branchName} not found`);
        return;
      }
      this.sendJson(res, 200, { deleted: true });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/diff") {
      this.sendJson(res, 200, {
        base_tree: "tree-1",
        target_tree: "tree-2",
        entries: [
          {
            path: "out.txt",
            kind: WorkspaceDiffKind.ADDED,
            old_kind: "",
            new_kind: "file",
            old_size: 0,
            new_size: 11,
          },
        ],
        stats: { added: 1, deleted: 0, modified: 0, bytes_added: 11, bytes_deleted: 0 },
        unified_patch: body?.include_patch ? "+++ b/out.txt\n+from-guest\n" : "",
      });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/sync-to") {
      this.sendJson(res, 200, {
        branch: body?.branch as string,
        commit_id: "commit-1",
        tree_id: "tree-1",
        guest_path: (body?.guest_path as string | undefined) ?? "/workspace",
        incremental: !body?.full_sync,
        written_entries: 1,
        deleted_entries: 0,
        unchanged_entries: 2,
        bytes_transferred: 42,
      });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/sync-from") {
      this.nextCommitSeq += 1;
      const commitId = `commit-${this.nextCommitSeq}`;
      this.sendJson(res, 200, {
        branch: body?.branch as string,
        commit: {
          commit_id: commitId,
          tree_id: `tree-${this.nextCommitSeq}`,
          parents: ["commit-1"],
          message: (body?.message as string | undefined) ?? "",
          author: (body?.author as string | undefined) ?? "",
          created_at_unix_ms: 1700000005000,
          metadata: {},
        },
        parent_commit_id: "commit-1",
        file_count: 4,
        total_bytes: 139,
        new_blobs: 1,
        reused_blobs: 3,
        diff_from_parent: { added: 1, deleted: 0, modified: 0, bytes_added: 11, bytes_deleted: 0 },
      });
      return;
    }
    if (method === "POST" && path === "/v1/workspaces/merge-back") {
      this.sendJson(res, 200, {
        applied: !(body?.dry_run as boolean | undefined),
        dry_run: (body?.dry_run as boolean | undefined) ?? false,
        base_tree: "tree-1",
        target_tree: "tree-2",
        stats: { added: 1, deleted: 0, modified: 0, bytes_added: 11, bytes_deleted: 0 },
        unified_patch: "+++ b/out.txt\n+from-guest\n",
        conflicting_drift: [],
        non_conflicting_drift: [],
        git_branch: (body?.git_branch as string | undefined) ?? "",
        git_commit_oid: "deadbeef",
      });
      return;
    }

    this.sendError(res, 404, "NOT_FOUND", `unhandled route ${method} ${path}`);
  }
}

describe("@pumice-sh/sdk PumiceClient", () => {
  const servers: MockPumiceHttpServer[] = [];

  async function startServer(): Promise<MockPumiceHttpServer> {
    const srv = new MockPumiceHttpServer();
    await srv.start();
    servers.push(srv);
    return srv;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      const srv = servers.pop();
      if (srv) {
        await srv.stop();
      }
    }
  });

  it("handles healthz, openapi, capabilities, bearer auth, and env defaults", async () => {
    const srv = await startServer();
    srv.requiredToken = "secret-bearer-123";

    const unauthClient = new PumiceClient({ baseUrl: srv.baseUrl });
    await assert.rejects(
      () => unauthClient.healthz(),
      (err: unknown) => {
        assert.ok(err instanceof PumiceError);
        assert.ok(err instanceof UnauthorizedError);
        assert.equal(err.code, "UNAUTHENTICATED");
        assert.equal(err.httpStatus, 401);
        assert.equal(err.message, "missing or invalid bearer token");
        return true;
      },
    );

    const prevUrl = process.env.PUMICE_HTTP_URL;
    const prevTok = process.env.PUMICE_HTTP_AUTH_TOKEN;
    process.env.PUMICE_HTTP_URL = `${srv.baseUrl}/`;
    process.env.PUMICE_HTTP_AUTH_TOKEN = "secret-bearer-123";
    try {
      await using client = new PumiceClient();
      assert.equal(client.baseUrl, srv.baseUrl);
      const health = await client.healthz();
      assert.equal(health.status, "ok");

      const spec = await client.openapi();
      assert.equal(spec.openapi, "3.1.0");

      const caps = await client.capabilities();
      assert.equal(caps.kvm_available, true);
      assert.equal(caps.host.host_arch, "x86_64");
      assert.equal(caps.capability_flags.in_place_rollback, true);

      const lastReq = srv.requests.at(-1);
      assert.equal(lastReq?.headers.authorization, "Bearer secret-bearer-123");
    } finally {
      if (prevUrl === undefined) delete process.env.PUMICE_HTTP_URL;
      else process.env.PUMICE_HTTP_URL = prevUrl;
      if (prevTok === undefined) delete process.env.PUMICE_HTTP_AUTH_TOKEN;
      else process.env.PUMICE_HTTP_AUTH_TOKEN = prevTok;
    }
  });

  it("maps error envelopes, non-JSON responses, timeouts, and unreachable hosts", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl, timeoutMs: 250 });

    await assert.rejects(
      () => client.getSandbox("missing-sb"),
      (err: unknown) => {
        assert.ok(err instanceof SandboxNotFoundError);
        assert.ok(err instanceof PumiceError);
        assert.equal(err.code, "NOT_FOUND");
        assert.equal(err.httpStatus, 404);
        assert.match(err.message, /missing-sb/);
        return true;
      },
    );

    srv.forceRawErrorResponse = { status: 502, body: "Bad Gateway Upstream" };
    await assert.rejects(
      () => client.healthz(),
      (err: unknown) => {
        assert.ok(err instanceof UnavailableError);
        assert.equal(err.code, "UNAVAILABLE");
        assert.equal(err.httpStatus, 502);
        assert.equal(err.message, "Bad Gateway Upstream");
        return true;
      },
    );
    srv.forceRawErrorResponse = null;

    srv.responseDelayMs = 150;
    await assert.rejects(
      () => client.healthz({ timeoutMs: 20 }),
      (err: unknown) => {
        assert.ok(err instanceof PumiceTimeoutError);
        assert.ok(err instanceof PumiceError);
        assert.equal(err.code, "DEADLINE_EXCEEDED");
        return true;
      },
    );
    srv.responseDelayMs = 0;

    await srv.stop();
    servers.pop();
    await assert.rejects(
      () => client.healthz(),
      (err: unknown) => {
        assert.ok(err instanceof UnavailableError);
        assert.equal(err.code, "UNAVAILABLE");
        return true;
      },
    );
  });

  it("exercises full sandbox, run, checkpoint tree, fork, rollback, and asyncDispose lifecycle", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    srv.sandboxes.set("sb-stopped", {
      id: "sb-stopped",
      name: "old",
      state: SandboxState.STOPPED,
      parent_checkpoint_id: "",
      epoch_id: 0,
      vcpu_count: 1,
      mem_size_mib: 256,
      created_at_unix_ms: 1,
      labels: {},
      vmm_pid: 0,
      exit_reason: "stopped",
      serial_log_tail: "",
      rollback_count: 0,
      last_rollback_us: 0,
    });

    assert.equal((await client.listSandboxes()).length, 0);
    assert.equal((await client.listSandboxes({ include_stopped: true })).length, 1);

    let disposedId = "";
    {
      await using sb = await client.createSandbox({
        name: "base-vm",
        vcpu_count: 2,
        mem_size_mib: 512,
        labels: { tier: "test" },
      });
      disposedId = sb.id;
      assert.equal(sb.bootUs, 12000);
      assert.equal(sb.info.name, "base-vm");

      const refreshed = await sb.refresh();
      assert.equal(refreshed.id, sb.id);

      const runRes = await sb.run(["/bin/echo", "hello"], { cwd: "/tmp", timeout_ms: 5000 });
      assert.equal(isRunSuccess(runRes), true);
      assert.equal(runRes.stdout, "ran:/bin/echo hello");
      assert.equal(
        Buffer.from(decodeOutputBase64(runRes.stdout_b64)).toString("utf8"),
        "ran:/bin/echo hello",
      );

      const cp0 = await sb.checkpoint({ name: "c0", labels: { stage: "base" } });
      assert.equal(cp0.capture_us, 8500);

      await using fork1 = await client.forkSandbox(cp0.checkpoint.id, { name: "f1" });
      assert.equal(fork1.forkUs, 1450);
      const cp1 = await fork1.checkpoint({ name: "c1" });
      assert.equal(cp1.checkpoint.parent_checkpoint_id, cp0.checkpoint.id);

      const rb = await fork1.rollback();
      assert.equal(rb.epoch_id, 1);
      assert.equal(rb.dirty_pages_discarded, 12);
      assert.equal(fork1.info.epoch_id, 1);

      const tree = await client.checkpointTree();
      assert.equal(tree.length, 1);
      assert.equal(tree[0]?.checkpoint.id, cp0.checkpoint.id);
      assert.equal(tree[0]?.children[0]?.checkpoint.id, cp1.checkpoint.id);

      await assert.rejects(
        () => client.removeCheckpoint(cp0.checkpoint.id),
        (err: unknown) => err instanceof PreconditionError,
      );

      const rmCp = await client.removeCheckpoint(cp0.checkpoint.id, {
        force: true,
        recursive: true,
      });
      assert.equal(rmCp.removed, true);
      assert.deepEqual(rmCp.removed_checkpoint_ids, [cp1.checkpoint.id, cp0.checkpoint.id]);
    }

    assert.equal(srv.sandboxes.has(disposedId), false);
    const deleteReq = srv.requests.find(
      (r) => r.method === "DELETE" && r.pathname === `/v1/sandboxes/${disposedId}`,
    );
    assert.equal(deleteReq?.query.get("force"), "true");
  });

  it("retries SandboxHandle.remove after non-forced PreconditionError and handles 404 idempotently", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });
    const sb = await client.createSandbox({ name: "retry-rm" });
    srv.failRemoveWithoutForceIds.add(sb.id);

    await assert.rejects(() => sb.remove({ force: false }), PreconditionError);
    assert.equal(srv.sandboxes.has(sb.id), true);

    assert.equal(await sb.remove({ force: true }), true);
    assert.equal(srv.sandboxes.has(sb.id), false);
    assert.equal(await sb.remove({ force: true }), true);

    const ghost = await client.createSandbox({ name: "ghost" });
    srv.sandboxes.delete(ghost.id);
    assert.equal(await ghost.remove({ force: true }), false);
  });

  it("enforces client-side zero-trust validation matching sdk/python", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    await assert.rejects(
      () =>
        client.createSandbox({
          secret_placeholders: [
            {
              name: "OPENAI_API_KEY",
              allowed_hosts: ["api.openai.com"],
              host_env_var: "HOST_OPENAI_KEY",
              secret_value: "sk-plaintext-leak",
            } as unknown as SecretPlaceholderConfig,
          ],
        }),
      (err: unknown) => {
        assert.ok(err instanceof InvalidArgumentError);
        assert.match(err.message, /secret_value/);
        return true;
      },
    );

    await assert.rejects(
      () =>
        client.createSandbox({
          secret_placeholders: [
            {
              name: "OPENAI_API_KEY",
              allowed_hosts: ["api.openai.com"],
              host_env_var: "HOST_KEY=sk-inline-leak",
            },
          ],
        }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () =>
        client.createSandbox({
          secret_placeholders: [
            {
              name: "OPENAI_API_KEY",
              allowed_hosts: ["api.openai.com"],
              host_env_var: "sk-proj-raw-token",
            },
          ],
        }),
      InvalidArgumentError,
    );

    for (const reserved of ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "NO_PROXY"]) {
      await assert.rejects(
        () =>
          client.createSandbox({
            secret_placeholders: [
              {
                name: reserved,
                allowed_hosts: ["api.openai.com"],
                host_env_var: "HOST_VAR",
              },
            ],
          }),
        (err: unknown) => err instanceof InvalidArgumentError && /reserved proxy/.test(err.message),
      );
    }

    await assert.rejects(
      () =>
        client.createSandbox({
          network: { enabled: true, allowed_hosts: ["api.openai.com:443"] },
          env: { HTTPS_PROXY: "http://evil:9999" },
        }),
      InvalidArgumentError,
    );

    await assert.rejects(
      () =>
        client.createSandbox({
          env: { OPENAI_API_KEY: "sk-must-reject" },
          secret_placeholders: [
            {
              name: "OPENAI_API_KEY",
              allowed_hosts: ["api.openai.com"],
              host_env_var: "HOST_OPENAI",
            },
          ],
        }),
      /conflicts with declared secret/,
    );

    await assert.rejects(
      () =>
        client.createSandbox({
          network: { enabled: false, allowed_hosts: ["example.com"] },
        }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () =>
        client.createSandbox({
          secret_placeholders: [
            {
              name: "K",
              allowed_hosts: "example.com" as unknown as string[],
              host_env_var: "HOST_K",
            },
          ],
        }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () =>
        client.createSandbox({
          secret_placeholders: [
            {
              name: "K",
              allowed_hosts: ["example.com"],
              host_env_var: "A",
              host_file_path: "/tmp/a",
            },
          ],
        }),
      InvalidArgumentError,
    );

    assert.equal(srv.requests.length, 0);

    await using sb = await client.createSandbox({
      secret_placeholders: [
        {
          name: "OPENAI_API_KEY",
          allowed_hosts: ["api.openai.com"],
          host_file_path: "./relative-key.txt",
        },
      ],
      workspace: {
        host_repo_path: "./relative-repo",
        branch: "main",
      },
    });
    assert.equal(sb.secretPlaceholders.OPENAI_API_KEY?.startsWith("pumice_ph_"), true);
    const createReq = srv.requests.find(
      (r) => r.method === "POST" && r.pathname === "/v1/sandboxes",
    );
    const sentNet = createReq?.body?.network as NetworkConfig | undefined;
    assert.equal(sentNet?.secrets?.[0]?.host_file_path, resolve("./relative-key.txt"));
    const sentWs = createReq?.body?.workspace as { host_repo_path?: string } | undefined;
    assert.equal(sentWs?.host_repo_path, resolve("./relative-repo"));

    await assert.rejects(
      () => sb.run(["/bin/echo"], { env: { OPENAI_API_KEY: "sk-leak" } }),
      /conflicts with declared secret/,
    );
  });

  it("supports hot-reload (updateNetwork, reloadSecrets) and PTY session list/close", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    await using sb = await client.createSandbox({
      name: "hot-reload",
      network: { enabled: true, allowed_hosts: ["api.openai.com:443"] },
      secret_placeholders: [
        {
          name: "OPENAI_API_KEY",
          allowed_hosts: ["api.openai.com"],
          host_env_var: "HOST_OPENAI_KEY",
        },
      ],
    });

    const updated = await sb.updateNetwork(
      { enabled: true, allowed_hosts: ["api.openai.com:443", "api.anthropic.com:443"] },
      {
        secret_placeholders: [
          {
            name: "OPENAI_API_KEY",
            allowed_hosts: ["api.openai.com"],
            host_env_var: "HOST_OPENAI_KEY",
          },
        ],
      },
    );
    assert.deepEqual(updated.network?.allowed_hosts, [
      "api.openai.com:443",
      "api.anthropic.com:443",
    ]);

    const reloadedInPlace = await sb.reloadSecrets();
    assert.deepEqual(reloadedInPlace.reloaded_secret_names, ["OPENAI_API_KEY"]);

    const replaced = await sb.reloadSecrets({
      secrets: [
        {
          name: "ANTHROPIC_API_KEY",
          allowed_hosts: ["api.anthropic.com"],
          host_env_var: "HOST_ANT_KEY",
        },
      ],
    });
    assert.deepEqual(replaced.reloaded_secret_names, ["ANTHROPIC_API_KEY"]);
    assert.equal("ANTHROPIC_API_KEY" in sb.secretPlaceholders, true);

    await assert.rejects(
      () => sb.updateNetwork({ enabled: true, allowed_hosts: ["*"] }),
      InvalidArgumentError,
    );

    const disabled = await sb.updateNetwork(null);
    assert.equal(disabled.network, null);
    assert.deepEqual(sb.secretPlaceholders, {});
    await assert.rejects(() => sb.reloadSecrets(), PreconditionError);

    srv.ptySessions.set(sb.id, [
      {
        session_id: "dev",
        sandbox_id: sb.id,
        state: PtySessionState.DETACHED,
        argv: ["/bin/sh"],
        cols: 120,
        rows: 40,
        term: "xterm-256color",
        created_at_unix_ms: 1000,
        last_attached_unix_ms: 2000,
        buffered_bytes: 256,
        detach_on_disconnect: true,
        exit: null,
      },
    ]);
    const sessions = await sb.listPtySessions();
    assert.equal(sessions.length, 1);
    assert.equal(sessions[0]?.session_id, "dev");

    const closed = await sb.closePtySession("dev", { signal: 9 });
    assert.equal(closed.closed, true);
    assert.equal(closed.session_id, "dev");
    const closeReq = srv.requests.at(-1);
    assert.equal(closeReq?.query.get("signal"), "9");
    assert.deepEqual(await sb.listPtySessions(), []);
  });

  it("handles RolloutPool concurrent execution, forkBatch partial failure cleanup, and rollback faults", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    await using base = await client.createSandbox({ name: "pool-base" });
    const cp = await base.checkpoint({ name: "c0" });

    srv.failForkAfter = 3;
    srv.forkAttempts = 0;
    await assert.rejects(
      () => client.forkBatch(cp.checkpoint.id, 4, { name_prefix: "partial" }),
      UnavailableError,
    );
    srv.failForkAfter = null;
    assert.deepEqual(Array.from(srv.sandboxes.keys()), [base.id]);

    {
      await using pool = client.rolloutPool(cp.checkpoint.id, { size: 3 });
      const items = [0, 1, 2, 3, 4, 5, 6];
      const out = await pool.map(items, async (sb, item) => {
        const r = await sb.run(["/bin/echo", String(item)]);
        return `${item}:${r.stdout}:${sb.info.epoch_id}`;
      });
      assert.equal(out.length, items.length);
      for (const [idx, val] of out.entries()) {
        assert.match(val, new RegExp(`^${idx}:ran:/bin/echo ${idx}:`));
      }
      assert.equal(pool.sandboxes.length, 3);
    }
    assert.deepEqual(Array.from(srv.sandboxes.keys()), [base.id]);

    const pool2 = client.rolloutPool(cp.checkpoint.id, { size: 2 });
    await pool2.start();
    const badSb = pool2.sandboxes[0];
    assert.ok(badSb);
    srv.failRollbackIds.add(badSb.id);

    await assert.rejects(() => pool2.map([1, 2, 3, 4], async (_sb, x) => x), UnavailableError);
    assert.equal(srv.sandboxes.has(badSb.id), false);
    assert.equal(pool2.sandboxes.length, 1);

    const remainingSb = pool2.sandboxes[0];
    assert.ok(remainingSb);
    srv.failRollbackIds.add(remainingSb.id);
    await assert.rejects(
      () =>
        pool2.map([1], async () => {
          throw new Error("task boom");
        }),
      /task boom/,
    );
    assert.equal(pool2.sandboxes.length, 0);

    await pool2.close();
    await assert.rejects(() => pool2.start(), /closed/);
    await assert.rejects(() => pool2.map([1], async (_sb, x) => x), /closed/);
  });

  it("supports persistent CoW disks and host-side CAS workspace lifecycle", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    const disk = await client.createDisk({
      id: "build-cache",
      size_bytes: 64 * 1024 * 1024,
      label: "cache",
    });
    assert.equal(disk.id, "build-cache");
    assert.equal((await client.listDisks()).length, 1);
    assert.equal((await client.getDisk("build-cache")).label, "cache");

    const snap = await client.snapshotDisk("build-cache", "v1");
    assert.equal(snap.clone_method, DiskCloneMethod.REFLINK);
    assert.equal(snap.disk.id, "build-cache");
    assert.equal(snap.snapshot_id, "v1");

    const cloned = await client.cloneDisk("build-cache", "build-cache-2", {
      source_snapshot_id: "v1",
    });
    assert.equal(cloned.disk.id, "build-cache-2");

    const rolled = await client.rollbackDisk("build-cache", "v1");
    assert.equal(rolled.disk.id, "build-cache");

    const del1 = await client.deleteDisk("build-cache");
    assert.equal(del1.deleted, true);
    await client.deleteDisk("build-cache-2");
    assert.deepEqual(await client.listDisks(), []);

    await client.createDisk({
      id: "cache-seed",
      size_bytes: 32 * 1024 * 1024,
    });
    const cache = await client.promoteCache("cache-seed", "ts-deps");
    assert.equal(cache.key, "ts-deps");
    assert.equal((await client.listCaches()).length, 1);

    await using cacheSb = await client.createSandbox({
      disk: { cache_key: "ts-deps", mount_path: "/deps", read_only: true },
    });
    assert.equal(cacheSb.info.disk?.cache_key, "ts-deps");
    assert.equal(cacheSb.info.disk?.ephemeral, true);
    assert.equal(cacheSb.info.disk?.mount_path, "/deps");
    assert.equal(cacheSb.info.disk?.read_only, true);

    await assert.rejects(() => client.createSandbox({ disk: {} }), InvalidArgumentError);
    await assert.rejects(
      () => client.createSandbox({ disk: { disk_id: "cache-seed", cache_key: "ts-deps" } }),
      InvalidArgumentError,
    );

    const delCache = await client.deleteCache("ts-deps");
    assert.equal(delCache.cache_key, "ts-deps");
    assert.equal(delCache.deleted, true);
    assert.deepEqual(await client.listCaches(), []);
    await client.deleteDisk("cache-seed");

    const wsSnap = await client.snapshotWorkspace({
      host_path: "./repo-dir",
      branch: "main",
      message: "init",
      author: "tester",
      git_repo: true,
    });
    assert.equal(wsSnap.branch, "main");
    assert.equal(wsSnap.file_count, 3);

    const forkedBranch = await client.forkWorkspaceBranch("main", "pumice/agent-fix");
    assert.equal(forkedBranch.name, "pumice/agent-fix");
    assert.equal((await client.listWorkspaceBranches()).length, 2);

    await using sb = await client.createSandbox({
      workspace: { branch: "pumice/agent-fix", mount_path: "/workspace" },
    });
    const pushed = await sb.workspacePush("pumice/agent-fix", { guest_path: "/workspace" });
    assert.equal(pushed.written_entries, 1);
    const pulled = await sb.workspacePull("pumice/agent-fix", {
      guest_path: "/workspace",
      message: "guest edit",
    });
    assert.equal(pulled.file_count, 4);

    const diff = await client.diffWorkspace({
      base_ref: "main",
      target_ref: "pumice/agent-fix",
      include_patch: true,
      context_lines: 3,
    });
    assert.equal(diff.stats.added, 1);
    assert.match(diff.unified_patch, /out\.txt/);

    const merged = await client.mergeBackWorkspace({
      base_ref: "main",
      target_ref: "pumice/agent-fix",
      host_dir: "./repo-dir",
      drift_policy: WorkspaceDriftPolicy.FAIL_ON_CONFLICT,
      git_mode: WorkspaceGitMergeMode.NEW_BRANCH,
      git_branch: "pumice/out",
    });
    assert.equal(merged.applied, true);
    assert.equal(merged.git_branch, "pumice/out");

    const delBranch = await client.deleteWorkspaceBranch("pumice/agent-fix");
    assert.equal(delBranch.deleted, true);
  });

  it("builds deterministic cycle-safe checkpoint trees", () => {
    const mk = (id: string, parent: string, ts: number): CheckpointInfo => ({
      id,
      name: id,
      source_sandbox_id: "sb-1",
      vcpu_count: 1,
      mem_size_mib: 256,
      memory_file_bytes: 1,
      created_at_unix_ms: ts,
      ref_count: 0,
      labels: {},
      asset_version: "v1",
      parent_checkpoint_id: parent,
      depth: 0,
      child_count: 0,
      descendant_ref_count: 0,
    });

    const forest = buildCheckpointTree([
      mk("cp-self", "cp-self", 10),
      mk("cp-a", "cp-b", 20),
      mk("cp-b", "cp-a", 30),
    ]);
    const collected: string[] = [];
    const walk = (nodes: ReturnType<typeof buildCheckpointTree>): void => {
      for (const n of nodes) {
        collected.push(n.checkpoint.id);
        walk(n.children);
      }
    };
    walk(forest);
    assert.deepEqual(collected.sort(), ["cp-a", "cp-b", "cp-self"]);
  });

  it("validates client constructor, abort signal, and argument edge cases", async () => {
    const srv = await startServer();
    assert.throws(
      () => new PumiceClient({ baseUrl: "ftp://127.0.0.1:8080" }),
      InvalidArgumentError,
    );
    assert.throws(() => new PumiceClient({ baseUrl: "   " }), InvalidArgumentError);
    assert.throws(() => new PumiceClient({ timeoutMs: 0 }), InvalidArgumentError);

    const client = new PumiceClient({ baseUrl: srv.baseUrl });
    assert.throws(() => client.rolloutPool("cp-1", { size: 0 }), InvalidArgumentError);
    await assert.rejects(() => client.forkBatch("cp-1", -1), InvalidArgumentError);
    assert.deepEqual(await client.forkBatch("cp-1", 0), []);
    await assert.rejects(() => client.runCommand("sb-1", { argv: [] }), InvalidArgumentError);
    await assert.rejects(
      () => client.createDisk({ id: "d1", size_bytes: 0 }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () => client.closePtySession("sb-1", "s1", { signal: -1 }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () => client.diffWorkspace({ base_ref: "a", target_ref: "b", context_lines: -1 }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () =>
        client.mergeBackWorkspace({
          base_ref: "a",
          target_ref: "b",
          host_dir: "./repo",
          git_mode: WorkspaceGitMergeMode.NEW_BRANCH,
        }),
      InvalidArgumentError,
    );

    srv.responseDelayMs = 150;
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 15);
    await assert.rejects(
      () => client.healthz({ signal: ac.signal }),
      (err: unknown) => err instanceof PumiceError && err.code === "CANCELLED",
    );
    srv.responseDelayMs = 0;

    await using emptyPool = client.rolloutPool("cp-empty", { size: 2 });
    assert.deepEqual(await emptyPool.map([], async (_sb, x) => x), []);
    assert.deepEqual(emptyPool.sandboxes, []);
  });

  it("enforces labels filtering, timeoutMs: 0 validation, streaming timeout, custom abort reason, and RolloutPool concurrent close", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });

    assert.throws(
      () => new PumiceClient({ baseUrl: `${srv.baseUrl}?bad=1` }),
      InvalidArgumentError,
    );
    const blankTokenClient = new PumiceClient({ baseUrl: srv.baseUrl, authToken: "   " });
    await blankTokenClient.healthz();
    assert.equal(srv.requests.at(-1)?.headers.authorization, undefined);

    await assert.rejects(() => client.healthz({ timeoutMs: 0 }), InvalidArgumentError);
    await assert.rejects(() => client.healthz({ timeoutMs: Number.NaN }), InvalidArgumentError);

    const reqCountBefore = srv.requests.length;
    const preAborted = new AbortController();
    preAborted.abort(new Error("pre-cancelled"));
    await assert.rejects(
      () => client.healthz({ signal: preAborted.signal }),
      (err: unknown) => err instanceof PumiceError && err.code === "CANCELLED",
    );
    assert.equal(srv.requests.length, reqCountBefore);

    srv.responseDelayMs = 150;
    const customAc = new AbortController();
    setTimeout(() => customAc.abort(new Error("custom stop")), 15);
    await assert.rejects(
      () => client.healthz({ signal: customAc.signal }),
      (err: unknown) => err instanceof PumiceError && err.code === "CANCELLED",
    );
    srv.responseDelayMs = 0;

    const slowBodyClient = new PumiceClient({
      baseUrl: srv.baseUrl,
      fetch: async (_input, init) =>
        ({
          ok: true,
          status: 200,
          text: async () =>
            await new Promise<string>((_resolve, reject) => {
              const sig = init?.signal;
              if (sig?.aborted) {
                reject(sig.reason);
                return;
              }
              sig?.addEventListener("abort", () => reject(sig.reason), { once: true });
            }),
        }) as Response,
    });
    await assert.rejects(
      () => slowBodyClient.healthz({ timeoutMs: 20 }),
      (err: unknown) => err instanceof PumiceTimeoutError && err.code === "DEADLINE_EXCEEDED",
    );

    await using sbA = await client.createSandbox({
      name: "labeled-a",
      labels: { env: "prod", team: "alpha" },
    });
    await using sbB = await client.createSandbox({
      name: "labeled-b",
      labels: { env: "staging", team: "alpha" },
    });
    const prodSandboxes = await client.listSandboxes({ labels: { env: "prod", team: "alpha" } });
    assert.deepEqual(
      prodSandboxes.map((s) => s.id),
      [sbA.id],
    );
    assert.equal((await client.listSandboxes({ labels: { team: "alpha" } })).length, 2);

    const cpA = await sbA.checkpoint({ name: "cp-a", labels: { stage: "c0", tier: "gold" } });
    const cpB = await sbB.checkpoint({ name: "cp-b", labels: { stage: "c0", tier: "silver" } });
    const goldCps = await client.listCheckpoints({ labels: { tier: "gold" } });
    assert.deepEqual(
      goldCps.map((c) => c.id),
      [cpA.checkpoint.id],
    );

    srv.responseDelayMs = 60;
    const inflightStartPool = client.rolloutPool(cpA.checkpoint.id, { size: 2 });
    const startPromise = inflightStartPool.start();
    await new Promise((r) => setTimeout(r, 15));
    await Promise.all([inflightStartPool.close(), inflightStartPool.close()]);
    await assert.rejects(() => startPromise, /closed/);
    srv.responseDelayMs = 0;
    assert.deepEqual(inflightStartPool.sandboxes, []);
    assert.equal(
      Array.from(srv.sandboxes.keys()).filter((id) => id !== sbA.id && id !== sbB.id).length,
      0,
    );

    const mapPool = client.rolloutPool(cpA.checkpoint.id, { size: 2 });
    await mapPool.start();
    let releaseTask!: () => void;
    const gate = new Promise<void>((r) => {
      releaseTask = r;
    });
    let resolveEntered!: () => void;
    const taskEntered = new Promise<void>((r) => {
      resolveEntered = r;
    });
    const mapPromise = mapPool.map([1], async () => {
      resolveEntered();
      await gate;
      return 42;
    });
    await taskEntered;
    const closePromise = mapPool.close();
    releaseTask();
    const [mapResult] = await Promise.all([mapPromise, closePromise]);
    assert.deepEqual(mapResult, [42]);
    assert.deepEqual(mapPool.sandboxes, []);
    assert.equal(
      Array.from(srv.sandboxes.keys()).filter((id) => id !== sbA.id && id !== sbB.id).length,
      0,
    );

    await client.removeCheckpoint(cpB.checkpoint.id, { force: true });
    await client.removeCheckpoint(cpA.checkpoint.id, { force: true });
  });

  it("streams NDJSON across arbitrary chunk boundaries, handles early break cancellation, and yields mid-stream errors", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });
    await using sb = await client.createSandbox({
      name: "stream-vm",
      network: { enabled: true, allowed_hosts: ["api.openai.com:443"] },
      secret_placeholders: [
        {
          name: "OPENAI_API_KEY",
          allowed_hosts: ["api.openai.com"],
          host_env_var: "HOST_OPENAI_KEY",
        },
      ],
    });

    const emojiText = "hello 🚀 stream";
    const line1 = JSON.stringify({
      type: "stdout",
      data_b64: Buffer.from(emojiText, "utf8").toString("base64"),
      data: emojiText,
    });
    const line2 = JSON.stringify({
      type: "stderr",
      data_b64: Buffer.from("warn!\n", "utf8").toString("base64"),
      data: "warn!\n",
    });
    const line3 = JSON.stringify({
      type: "exit",
      exit_code: 0,
      signal: 0,
      status: CommandExitStatus.EXITED,
      timed_out: false,
      cancelled: false,
      error_message: "",
      duration_ms: 17,
    });
    const fullBytes = Buffer.from(`${line1}\n\n${line2}\n${line3}`, "utf8");
    const emojiSplitIdx = fullBytes.indexOf(Buffer.from("🚀", "utf8")) + 2;
    srv.runStreamChunks = [
      fullBytes.subarray(0, 12),
      fullBytes.subarray(12, emojiSplitIdx),
      fullBytes.subarray(emojiSplitIdx, fullBytes.length - 10),
      fullBytes.subarray(fullBytes.length - 10),
    ];

    const events: RunStreamEvent[] = [];
    for await (const ev of sb.runStream(["/bin/sh", "-c", "echo hi"])) {
      events.push(ev);
    }
    assert.deepEqual(events, [
      {
        type: "stdout",
        data_b64: Buffer.from(emojiText, "utf8").toString("base64"),
        data: emojiText,
      },
      {
        type: "stderr",
        data_b64: Buffer.from("warn!\n", "utf8").toString("base64"),
        data: "warn!\n",
      },
      {
        type: "exit",
        exit_code: 0,
        signal: 0,
        status: CommandExitStatus.EXITED,
        timed_out: false,
        cancelled: false,
        error_message: "",
        duration_ms: 17,
      },
    ]);

    srv.runStreamChunks = [
      `${JSON.stringify({ type: "stdout", data_b64: "b2s=", data: "ok" })}\n`,
      `${JSON.stringify({ type: "error", code: "INTERNAL", message: "virtio console died" })}\n`,
    ];
    const errEvents: RunStreamEvent[] = [];
    for await (const ev of client.runCommandStream(sb.id, { argv: ["/bin/true"] })) {
      errEvents.push(ev);
    }
    assert.deepEqual(errEvents, [
      { type: "stdout", data_b64: "b2s=", data: "ok" },
      { type: "error", code: "INTERNAL", message: "virtio console died" },
    ]);
    srv.runStreamChunks = null;

    let readerCancelled = false;
    const spyClient = new PumiceClient({
      baseUrl: srv.baseUrl,
      fetch: async () => {
        const encoder = new TextEncoder();
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(
              encoder.encode(
                `${JSON.stringify({ type: "stdout", data_b64: "MQ==", data: "1" })}\n`,
              ),
            );
            controller.enqueue(
              encoder.encode(
                `${JSON.stringify({ type: "stdout", data_b64: "Mg==", data: "2" })}\n`,
              ),
            );
          },
          cancel() {
            readerCancelled = true;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "application/x-ndjson" },
        });
      },
    });
    const seen: RunStreamEvent[] = [];
    for await (const ev of spyClient.runCommandStream(sb.id, { argv: ["/bin/echo"] })) {
      seen.push(ev);
      break;
    }
    assert.equal(seen.length, 1);
    assert.equal(readerCancelled, true);

    let slowStreamCancelled = false;
    const hangingClient = new PumiceClient({
      baseUrl: srv.baseUrl,
      fetch: async () => {
        const stream = new ReadableStream<Uint8Array>({
          cancel() {
            slowStreamCancelled = true;
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "Content-Type": "application/x-ndjson" },
        });
      },
    });
    const ac = new AbortController();
    setTimeout(() => ac.abort(new Error("stop stream")), 15);
    await assert.rejects(
      async () => {
        for await (const _ev of hangingClient.runCommandStream(
          sb.id,
          { argv: ["/bin/sleep", "10"] },
          { signal: ac.signal },
        )) {
        }
      },
      (err: unknown) => err instanceof PumiceError && err.code === "CANCELLED",
    );
    assert.equal(slowStreamCancelled, true);

    await assert.rejects(
      async () => {
        for await (const _ev of hangingClient.runCommandStream(
          sb.id,
          { argv: ["/bin/sleep", "10"] },
          { timeoutMs: 20 },
        )) {
        }
      },
      (err: unknown) => err instanceof PumiceTimeoutError && err.code === "DEADLINE_EXCEEDED",
    );

    await assert.rejects(async () => {
      for await (const _ev of sb.runStream(["/bin/echo"], {
        env: { OPENAI_API_KEY: "sk-leak" },
      })) {
      }
    }, InvalidArgumentError);

    await assert.rejects(async () => {
      for await (const _ev of client.runCommandStream(sb.id, { argv: [] })) {
      }
    }, InvalidArgumentError);

    srv.runStreamChunks = [`{"type":"unknown_event"}\n`];
    await assert.rejects(
      async () => {
        for await (const _ev of client.runCommandStream(sb.id, { argv: ["/bin/true"] })) {
        }
      },
      (err: unknown) => err instanceof PumiceError && err.code === "INTERNAL",
    );

    srv.runStreamChunks = [`{not-json\n`];
    await assert.rejects(
      async () => {
        for await (const _ev of client.runCommandStream(sb.id, { argv: ["/bin/true"] })) {
        }
      },
      (err: unknown) => err instanceof PumiceError && err.code === "INTERNAL",
    );
    srv.runStreamChunks = null;

    await assert.rejects(
      async () => {
        for await (const _ev of client.runCommandStream("missing-sb", { argv: ["/bin/echo"] })) {
        }
      },
      (err: unknown) => err instanceof SandboxNotFoundError && err.httpStatus === 404,
    );
  });

  it("supports file and tar_gz archive copy roundtrips, metadata headers, validation, and 404/413 errors", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });
    await using sb = await client.createSandbox({ name: "copy-vm" });

    const binaryPayload = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42]);
    const putBin = await sb.copyInBytes(binaryPayload, "/tmp/data.bin", { mode: 0o750 });
    assert.equal(putBin.bytes_written, binaryPayload.byteLength);
    const putReq = srv.requests.at(-1);
    assert.equal(putReq?.query.get("path"), "/tmp/data.bin");
    assert.equal(putReq?.query.get("format"), CopyFormat.SINGLE_FILE);
    assert.equal(putReq?.query.get("mode"), String(0o750));

    const gotBin = await sb.copyOutBytes("/tmp/data.bin");
    assert.deepEqual(gotBin, binaryPayload);

    const putText = await client.copyToSandbox(sb.id, "/tmp/hello.txt", "hello pumice\n");
    assert.equal(putText.bytes_written, 13);
    const metaOut = await client.copyFromSandbox(sb.id, "/tmp/hello.txt");
    assert.equal(metaOut.format, CopyFormat.SINGLE_FILE);
    assert.equal(metaOut.mode, 0o644);
    assert.equal(metaOut.total_bytes, 13);
    assert.equal(new TextDecoder().decode(metaOut.data), "hello pumice\n");

    const fakeTarGz = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb, 0xcc]);
    const putArchive = await sb.copyInArchive(fakeTarGz, "/workspace");
    assert.equal(putArchive.bytes_written, fakeTarGz.byteLength);
    assert.equal(srv.requests.at(-1)?.query.get("format"), CopyFormat.TAR_GZ);

    const outArchive = await sb.copyOutArchive("/workspace");
    assert.deepEqual(outArchive, fakeTarGz);

    srv.omitCopyMetadataHeaders = true;
    const fallbackMeta = await client.copyFromSandbox(sb.id, "/workspace");
    assert.equal(fallbackMeta.format, CopyFormat.TAR_GZ);
    assert.equal(fallbackMeta.mode, 0);
    assert.equal(fallbackMeta.total_bytes, fakeTarGz.byteLength);
    srv.omitCopyMetadataHeaders = false;

    const fakeTar = new Uint8Array([0x75, 0x73, 0x74, 0x61, 0x72]);
    await sb.copyInArchive(fakeTar, "/tmp/dir", CopyFormat.TAR);
    assert.deepEqual(await sb.copyOutArchive("/tmp/dir", CopyFormat.TAR), fakeTar);

    const reqsBefore = srv.requests.length;
    await assert.rejects(() => sb.copyInBytes("x", ""), InvalidArgumentError);
    await assert.rejects(() => sb.copyInBytes("x", "relative/path"), InvalidArgumentError);
    await assert.rejects(() => sb.copyInBytes("x", "/tmp/../etc/passwd"), InvalidArgumentError);
    await assert.rejects(() => sb.copyInBytes("x", "/tmp/\0bad"), InvalidArgumentError);
    await assert.rejects(() => sb.copyInBytes("x", "/tmp/x", { mode: -1 }), InvalidArgumentError);
    await assert.rejects(
      () => sb.copyInBytes("x", "/tmp/x", { mode: 0x1_0000_0000 }),
      InvalidArgumentError,
    );
    await assert.rejects(
      () => sb.copyInArchive(fakeTar, "/tmp", CopyFormat.SINGLE_FILE as unknown as "tar"),
      InvalidArgumentError,
    );
    assert.equal(srv.requests.length, reqsBefore);

    await assert.rejects(
      () => client.copyFromSandbox(sb.id, "/tmp/does-not-exist"),
      (err: unknown) => err instanceof SandboxNotFoundError && err.httpStatus === 404,
    );
    await assert.rejects(
      () => client.copyToSandbox("missing-sb", "/tmp/a", "hi"),
      (err: unknown) => err instanceof SandboxNotFoundError && err.httpStatus === 404,
    );

    srv.maxUploadBytes = 4;
    await assert.rejects(
      () => sb.copyInBytes("12345", "/tmp/too-big"),
      (err: unknown) => err instanceof InvalidArgumentError && err.httpStatus === 413,
    );
    srv.maxUploadBytes = null;

    srv.forceRawErrorResponse = { status: 413, body: "Payload Too Large" };
    await assert.rejects(
      () => sb.copyInBytes("12345", "/tmp/too-big-raw"),
      (err: unknown) =>
        err instanceof PumiceError && err.code === "PAYLOAD_TOO_LARGE" && err.httpStatus === 413,
    );
    srv.forceRawErrorResponse = null;

    const emptyPut = await sb.copyInBytes("", "/tmp/empty.txt", { mode: 0 });
    assert.equal(emptyPut.bytes_written, 0);
    const emptyMeta = await client.copyFromSandbox(sb.id, "/tmp/empty.txt");
    assert.deepEqual(emptyMeta.data, new Uint8Array(0));
    assert.equal(emptyMeta.mode, 0);
    assert.equal(emptyMeta.total_bytes, 0);

    const backing = new Uint8Array([9, 10, 20, 30, 99]);
    const slice = backing.subarray(1, 4);
    const slicePut = await sb.copyInBytes(slice, "/tmp/slice.bin");
    assert.equal(slicePut.bytes_written, 3);
    assert.deepEqual(await sb.copyOutBytes("/tmp/slice.bin"), new Uint8Array([10, 20, 30]));
  });

  it("handles data_b64-only NDJSON events, derived exit flags, real-TCP early break, and header parsing edge cases", async () => {
    const srv = await startServer();
    const client = new PumiceClient({ baseUrl: srv.baseUrl });
    await using sb = await client.createSandbox({ name: "edge-vm" });

    srv.runStreamChunks = [
      `${JSON.stringify({ type: "stdout", data_b64: Buffer.from("b64-only", "utf8").toString("base64") })}\n`,
      `${JSON.stringify({ type: "exit", exit_code: -1, signal: 9, status: CommandExitStatus.TIMED_OUT, duration_ms: 50 })}\n`,
    ];
    const events: RunStreamEvent[] = [];
    for await (const ev of sb.runStream(["/bin/true"])) {
      events.push(ev);
    }
    assert.deepEqual(events, [
      {
        type: "stdout",
        data_b64: Buffer.from("b64-only", "utf8").toString("base64"),
        data: "b64-only",
      },
      {
        type: "exit",
        exit_code: -1,
        signal: 9,
        status: CommandExitStatus.TIMED_OUT,
        timed_out: true,
        cancelled: false,
        error_message: "",
        duration_ms: 50,
      },
    ]);

    srv.runStreamChunks = [
      `${JSON.stringify({ type: "stdout", data_b64: "MQ==" })}\n`,
      `${JSON.stringify({ type: "stdout", data_b64: "Mg==" })}\n`,
      `${JSON.stringify({ type: "stdout", data_b64: "Mw==" })}\n`,
    ];
    srv.runStreamChunkDelayMs = 40;
    const partial: RunStreamEvent[] = [];
    for await (const ev of sb.runStream(["/bin/sh", "-c", "seq 1 3"])) {
      partial.push(ev);
      break;
    }
    assert.equal(partial.length, 1);
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(srv.streamAbortedCount >= 1);
    srv.runStreamChunks = null;
    srv.runStreamChunkDelayMs = 0;

    const headerClient = new PumiceClient({
      baseUrl: srv.baseUrl,
      fetch: async () =>
        new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: {
            "X-Pumice-Copy-Format": "single_file",
            "X-Pumice-File-Mode": "0644",
            "X-Pumice-Total-Bytes": "123abc",
          },
        }),
    });
    const parsed = await headerClient.copyFromSandbox(sb.id, "/tmp/x");
    assert.equal(parsed.mode, 0o644);
    assert.equal(parsed.total_bytes, 3);
  });
});
