import * as checkpoints from "./checkpoints.js";
import { InvalidArgumentError } from "./errors.js";
import {
  parseCopyFormatHeader,
  parseFileModeHeader,
  parseRunStreamEvent,
  parseTotalBytesHeader,
} from "./helpers.js";
import { type FetchLike, HttpTransport, type RequestOptions } from "./http.js";
import { RolloutPool } from "./pool.js";
import * as resources from "./resources.js";
import type { SandboxHandle } from "./sandbox.js";
import * as sandboxOps from "./sandbox_ops.js";
import {
  type CacheBaseInfo,
  type Capabilities,
  type CheckpointInfo,
  type CheckpointNode,
  type ClosePtySessionResult,
  CopyFormat,
  type CopyFromSandboxResult,
  type CopyToSandboxResult,
  type CreateCheckpointRequest,
  type CreateCheckpointResult,
  type CreateDiskRequest,
  type CreateSandboxRequest,
  type DeleteCacheBaseResult,
  type DeleteDiskResult,
  type DeleteWorkspaceBranchResult,
  type DiffWorkspaceRequest,
  type DiskCloneResult,
  type DiskInfo,
  type DiskRollbackResult,
  type DiskSnapshotResult,
  type ForkBatchOptions,
  type ForkSandboxRequest,
  type HealthzResponse,
  type ListCheckpointsOptions,
  type ListSandboxesOptions,
  type MergeBackWorkspaceRequest,
  type NetworkConfig,
  type PtySessionInfo,
  type ReloadSecretsRequest,
  type ReloadSecretsResult,
  type RemoveCheckpointOptions,
  type RemoveCheckpointResult,
  type RollbackResult,
  type RolloutPoolOptions,
  type RunCommandRequest,
  type RunCommandResult,
  type RunStreamEvent,
  type SandboxInfo,
  type SecretPlaceholderConfig,
  type SnapshotWorkspaceRequest,
  type SyncWorkspaceFromSandboxRequest,
  type SyncWorkspaceToSandboxRequest,
  type UpdateSandboxNetworkResult,
  type WorkspaceBranchInfo,
  type WorkspaceDiffResult,
  type WorkspaceMergeBackResult,
  type WorkspaceSnapshotResult,
  type WorkspaceSyncFromResult,
  type WorkspaceSyncToResult,
  buildCheckpointTree,
} from "./types.js";
import {
  assertNonEmptyGuestPath,
  assertNonEmptyIdentifier,
  validateCopyFormat,
  validateFileMode,
  validateNonNegativeInteger,
} from "./validation.js";

export type { FetchLike, RequestOptions } from "./http.js";
export { RolloutPool } from "./pool.js";
export { SandboxHandle } from "./sandbox.js";

export interface PumiceClientOptions {
  baseUrl?: string;
  authToken?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
}

export interface ClosePtySessionOptions extends Omit<RequestOptions, "signal"> {
  signal?: number;
  abortSignal?: AbortSignal;
}

export interface CopyToSandboxOptions extends RequestOptions {
  format?: CopyFormat;
  mode?: number;
}

export interface CopyFromSandboxOptions extends RequestOptions {
  format?: CopyFormat;
}

export class PumiceClient implements AsyncDisposable {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly http: HttpTransport;

  constructor(options: PumiceClientOptions = {}) {
    this.http = new HttpTransport(options);
    this.baseUrl = this.http.baseUrl;
    this.timeoutMs = this.http.timeoutMs;
  }

  close(): void {}

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }

  async healthz(options?: RequestOptions): Promise<HealthzResponse> {
    return await this.http.requestJson<HealthzResponse>("GET", "/v1/healthz", {
      requestOptions: options,
    });
  }

  async openapi(options?: RequestOptions): Promise<Record<string, unknown>> {
    return await this.http.requestJson<Record<string, unknown>>("GET", "/openapi.json", {
      requestOptions: options,
    });
  }

  async capabilities(options?: RequestOptions): Promise<Capabilities> {
    return await this.http.requestJson<Capabilities>("GET", "/v1/capabilities", {
      requestOptions: options,
    });
  }

  async createSandbox(
    request: CreateSandboxRequest = {},
    options?: RequestOptions,
  ): Promise<SandboxHandle> {
    return await sandboxOps.createSandboxOp(this, this.http, request, options);
  }

  async listSandboxes(options: ListSandboxesOptions & RequestOptions = {}): Promise<SandboxInfo[]> {
    return await sandboxOps.listSandboxesOp(this.http, options);
  }

  async getSandbox(sandboxId: string, options?: RequestOptions): Promise<SandboxInfo> {
    return await sandboxOps.getSandboxOp(this.http, sandboxId, options);
  }

  async removeSandbox(
    sandboxId: string,
    options: { force?: boolean } & RequestOptions = {},
  ): Promise<boolean> {
    return await sandboxOps.removeSandboxOp(this.http, sandboxId, options);
  }

  private buildRunPayload(request: RunCommandRequest): {
    payload: Record<string, unknown>;
    minTimeoutMs: number;
  } {
    if (!request || !Array.isArray(request.argv) || request.argv.length === 0) {
      throw new InvalidArgumentError("argv must not be empty", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    const payload: Record<string, unknown> = { argv: request.argv };
    if (request.env !== undefined) payload.env = request.env;
    if (request.cwd !== undefined) payload.cwd = request.cwd;
    if (request.timeout_ms !== undefined) {
      payload.timeout_ms = validateNonNegativeInteger(request.timeout_ms, "timeout_ms");
    }
    const minTimeoutMs =
      request.timeout_ms !== undefined && request.timeout_ms > 0 ? request.timeout_ms + 10_000 : 0;
    return { payload, minTimeoutMs };
  }

  async runCommand(
    sandboxId: string,
    request: RunCommandRequest,
    options?: RequestOptions,
  ): Promise<RunCommandResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const { payload, minTimeoutMs } = this.buildRunPayload(request);
    return await this.http.requestJson<RunCommandResult>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/run`,
      { body: payload, requestOptions: options, minTimeoutMs },
    );
  }

  async *runCommandStream(
    sandboxId: string,
    request: RunCommandRequest,
    options?: RequestOptions,
  ): AsyncGenerator<RunStreamEvent> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const { payload, minTimeoutMs } = this.buildRunPayload(request);
    const stream = this.http.streamNdjson<unknown>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/run/stream`,
      { body: payload, requestOptions: options, minTimeoutMs },
    );
    for await (const raw of stream) {
      yield parseRunStreamEvent(raw);
    }
  }

  async copyToSandbox(
    sandboxId: string,
    guestPath: string,
    data: Uint8Array | string,
    options: CopyToSandboxOptions = {},
  ): Promise<CopyToSandboxResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const validPath = assertNonEmptyGuestPath(guestPath, "guest_path");
    const format =
      options.format !== undefined ? validateCopyFormat(options.format) : CopyFormat.SINGLE_FILE;
    const mode = options.mode !== undefined ? validateFileMode(options.mode) : undefined;

    let bytes: Uint8Array;
    if (typeof data === "string") {
      bytes = new TextEncoder().encode(data);
    } else if (data instanceof Uint8Array) {
      bytes = data;
    } else {
      throw new InvalidArgumentError("data must be a Uint8Array or string", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }

    const res = await this.http.requestBinaryUploadJson<
      CopyToSandboxResult & { bytes_transferred?: number }
    >("PUT", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/files`, bytes, {
      query: { path: validPath, format, ...(mode !== undefined ? { mode } : {}) },
      requestOptions: options,
    });
    if (typeof res.bytes_written !== "number" && typeof res.bytes_transferred === "number") {
      return {
        bytes_written: res.bytes_transferred,
        ...(res.files_transferred !== undefined
          ? { files_transferred: res.files_transferred }
          : {}),
      };
    }
    return res;
  }

  async copyFromSandbox(
    sandboxId: string,
    guestPath: string,
    options: CopyFromSandboxOptions = {},
  ): Promise<CopyFromSandboxResult> {
    assertNonEmptyIdentifier(sandboxId, "sandbox_id");
    const validPath = assertNonEmptyGuestPath(guestPath, "guest_path");
    const format = options.format !== undefined ? validateCopyFormat(options.format) : undefined;

    const res = await this.http.requestBinary(
      "GET",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/files`,
      {
        query: { path: validPath, ...(format !== undefined ? { format } : {}) },
        requestOptions: options,
      },
    );
    return {
      data: res.data,
      format: parseCopyFormatHeader(res.headers, format ?? CopyFormat.SINGLE_FILE),
      mode: parseFileModeHeader(res.headers),
      total_bytes: parseTotalBytesHeader(res.headers, res.data.byteLength),
    };
  }

  async rollbackSandbox(sandboxId: string, options?: RequestOptions): Promise<RollbackResult> {
    return await sandboxOps.rollbackSandboxOp(this.http, sandboxId, options);
  }

  async createCheckpoint(
    sandboxId: string,
    request?: CreateCheckpointRequest,
    options?: RequestOptions,
  ): Promise<CreateCheckpointResult> {
    return await sandboxOps.createCheckpointOp(this.http, sandboxId, request, options);
  }

  async updateSandboxNetwork(
    sandboxId: string,
    network: NetworkConfig | null,
    options: { secret_placeholders?: SecretPlaceholderConfig[] } & RequestOptions = {},
  ): Promise<UpdateSandboxNetworkResult> {
    return await checkpoints.updateSandboxNetworkOp(this.http, sandboxId, network, options);
  }

  async reloadSecrets(
    sandboxId: string,
    request?: ReloadSecretsRequest,
    options?: RequestOptions,
  ): Promise<ReloadSecretsResult> {
    return await checkpoints.reloadSecretsOp(this.http, sandboxId, request, options);
  }

  async listPtySessions(sandboxId: string, options?: RequestOptions): Promise<PtySessionInfo[]> {
    return await checkpoints.listPtySessionsOp(this.http, sandboxId, options);
  }

  async closePtySession(
    sandboxId: string,
    sessionId: string,
    options?: ClosePtySessionOptions,
  ): Promise<ClosePtySessionResult> {
    return await checkpoints.closePtySessionOp(this.http, sandboxId, sessionId, options);
  }

  async listCheckpoints(
    options?: ListCheckpointsOptions & RequestOptions,
  ): Promise<CheckpointInfo[]> {
    return await checkpoints.listCheckpointsOp(this.http, options);
  }

  async checkpointTree(
    options: ListCheckpointsOptions & RequestOptions = {},
  ): Promise<CheckpointNode[]> {
    return buildCheckpointTree(await this.listCheckpoints(options));
  }

  async forkSandbox(
    checkpointId: string,
    request?: ForkSandboxRequest,
    options?: RequestOptions,
  ): Promise<SandboxHandle> {
    return await checkpoints.forkSandboxOp(this, this.http, checkpointId, request, options);
  }

  async forkBatch(
    checkpointId: string,
    count: number,
    options?: ForkBatchOptions & RequestOptions,
  ): Promise<SandboxHandle[]> {
    return await checkpoints.forkBatchOp(this, this.http, checkpointId, count, options);
  }

  rolloutPool(checkpointId: string, options: RolloutPoolOptions): RolloutPool {
    return new RolloutPool(this, checkpointId, options);
  }

  async removeCheckpoint(
    checkpointId: string,
    options?: RemoveCheckpointOptions & RequestOptions,
  ): Promise<RemoveCheckpointResult> {
    return await checkpoints.removeCheckpointOp(this.http, checkpointId, options);
  }

  async listDisks(options?: RequestOptions): Promise<DiskInfo[]> {
    return await resources.listDisks(this.http, options);
  }
  async createDisk(request: CreateDiskRequest, options?: RequestOptions): Promise<DiskInfo> {
    return await resources.createDisk(this.http, request, options);
  }
  async getDisk(diskId: string, options?: RequestOptions): Promise<DiskInfo> {
    return await resources.getDisk(this.http, diskId, options);
  }
  async deleteDisk(diskId: string, options?: RequestOptions): Promise<DeleteDiskResult> {
    return await resources.deleteDisk(this.http, diskId, options);
  }
  async snapshotDisk(
    diskId: string,
    snapshotId: string,
    options?: RequestOptions,
  ): Promise<DiskSnapshotResult> {
    return await resources.snapshotDisk(this.http, diskId, snapshotId, options);
  }
  async cloneDisk(
    sourceDiskId: string,
    newDiskId: string,
    options?: { source_snapshot_id?: string } & RequestOptions,
  ): Promise<DiskCloneResult> {
    return await resources.cloneDisk(this.http, sourceDiskId, newDiskId, options);
  }
  async rollbackDisk(
    diskId: string,
    snapshotId: string,
    options?: RequestOptions,
  ): Promise<DiskRollbackResult> {
    return await resources.rollbackDisk(this.http, diskId, snapshotId, options);
  }

  async listCaches(options?: RequestOptions): Promise<CacheBaseInfo[]> {
    return await resources.listCaches(this.http, options);
  }
  async promoteCache(
    sourceDiskId: string,
    cacheKey: string,
    options?: RequestOptions,
  ): Promise<CacheBaseInfo> {
    return await resources.promoteCache(this.http, sourceDiskId, cacheKey, options);
  }
  async deleteCache(cacheKey: string, options?: RequestOptions): Promise<DeleteCacheBaseResult> {
    return await resources.deleteCache(this.http, cacheKey, options);
  }

  async listWorkspaceBranches(options?: RequestOptions): Promise<WorkspaceBranchInfo[]> {
    return await resources.listWorkspaceBranches(this.http, options);
  }
  async snapshotWorkspace(
    request: SnapshotWorkspaceRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceSnapshotResult> {
    return await resources.snapshotWorkspace(this.http, request, options);
  }
  async forkWorkspaceBranch(
    sourceBranch: string,
    newBranch: string,
    options?: RequestOptions,
  ): Promise<WorkspaceBranchInfo> {
    return await resources.forkWorkspaceBranch(this.http, sourceBranch, newBranch, options);
  }
  async deleteWorkspaceBranch(
    branch: string,
    options?: RequestOptions,
  ): Promise<DeleteWorkspaceBranchResult> {
    return await resources.deleteWorkspaceBranch(this.http, branch, options);
  }
  async diffWorkspace(
    request: DiffWorkspaceRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceDiffResult> {
    return await resources.diffWorkspace(this.http, request, options);
  }
  async syncWorkspaceToSandbox(
    request: SyncWorkspaceToSandboxRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceSyncToResult> {
    return await resources.syncWorkspaceToSandbox(this.http, request, options);
  }
  async syncWorkspaceFromSandbox(
    request: SyncWorkspaceFromSandboxRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceSyncFromResult> {
    return await resources.syncWorkspaceFromSandbox(this.http, request, options);
  }
  async mergeBackWorkspace(
    request: MergeBackWorkspaceRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceMergeBackResult> {
    return await resources.mergeBackWorkspace(this.http, request, options);
  }
}
