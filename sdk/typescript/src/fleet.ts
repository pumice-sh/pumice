import { type CopyFromSandboxOptions, type CopyToSandboxOptions, PumiceClient } from "./client.js";
import { InvalidArgumentError, PreconditionError, SandboxNotFoundError } from "./errors.js";
import { type FetchLike, HttpTransport, type RequestOptions } from "./http.js";
import type {
  CopyFromSandboxResult,
  CopyToSandboxResult,
  RollbackResult,
  RunCommandRequest,
  RunCommandResult,
  RunStreamEvent,
  SandboxInfo,
  SyncWorkspaceFromSandboxRequest,
  SyncWorkspaceToSandboxRequest,
  WorkspaceSyncFromResult,
  WorkspaceSyncToResult,
} from "./types.js";
import type {
  CreateLeaseRequest,
  CreateOidcPolicyRequest,
  DeleteHostResult,
  DeleteOidcPolicyResult,
  DirectLeaseAccess,
  EnrollHostRequest,
  FleetStatus,
  HostStateChangeResult,
  HostSummary,
  HubApiTokenSummary,
  HubHealthzResponse,
  LeaseRecord,
  LeaseResponse,
  MintHubApiTokenRequest,
  MintedHubApiToken,
  OidcPolicy,
  ReleaseLeaseResult,
  RevokeHubApiTokenResult,
  WarmFleetRequest,
  WarmFleetResponse,
} from "./types_fleet.js";
import { assertNonEmptyIdentifier } from "./validation.js";

export const DEFAULT_HUB_BASE_URL = "http://127.0.0.1:8444";

export interface FleetClientOptions {
  baseUrl?: string;
  authToken?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
}

export interface LeaseConnectOptions {
  preferDirect?: boolean;
  timeoutMs?: number;
}

function readHubEnv(name: string): string | undefined {
  const value = globalThis.process?.env?.[name];
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function resolveProxyUrl(hubBaseUrl: string, rawProxyUrl: string | null): string | null {
  if (!rawProxyUrl) {
    return null;
  }
  const trimmed = rawProxyUrl.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    return trimmed.replace(/\/+$/, "");
  }
  const cleanPath = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return `${hubBaseUrl}${cleanPath}`.replace(/\/+$/, "");
}

function randomIdempotencyKey(): string {
  const randomUuid = globalThis.crypto?.randomUUID;
  if (typeof randomUuid === "function") {
    return randomUuid.call(globalThis.crypto);
  }
  return `lease-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

export class LeaseHandle implements AsyncDisposable {
  readonly fleet: FleetClient;
  readonly lease: LeaseRecord;
  readonly proxyUrl: string | null;
  readonly direct: DirectLeaseAccess | null;
  private readonly hubAuthToken: string | undefined;
  private readonly timeoutMs: number;
  private readonly fetchFn: FetchLike;
  private cachedSandboxClient: PumiceClient | null = null;
  private releasePromise: Promise<ReleaseLeaseResult> | null = null;
  private isReleased = false;

  constructor(
    fleet: FleetClient,
    response: LeaseResponse,
    opts: { hubAuthToken?: string; timeoutMs: number; fetch: FetchLike },
  ) {
    this.fleet = fleet;
    this.lease = response.lease;
    this.proxyUrl = resolveProxyUrl(fleet.baseUrl, response.proxy_url);
    this.direct = response.direct;
    this.hubAuthToken = opts.hubAuthToken;
    this.timeoutMs = opts.timeoutMs;
    this.fetchFn = opts.fetch;
  }

  get leaseId(): string {
    return this.lease.lease_id;
  }

  get sandboxId(): string {
    if (!this.lease.sandbox_id || this.lease.sandbox_id.trim().length === 0) {
      throw new PreconditionError(`Lease ${this.lease.lease_id} does not have a sandbox_id`, {
        code: "FAILED_PRECONDITION",
        httpStatus: 0,
      });
    }
    return this.lease.sandbox_id;
  }

  get hostId(): string | null {
    return this.lease.host_id;
  }

  get released(): boolean {
    return this.isReleased;
  }

  connectSandbox(options: LeaseConnectOptions = {}): PumiceClient {
    const preferDirect = options.preferDirect !== false;
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;

    if (preferDirect && this.direct) {
      return new PumiceClient({
        baseUrl: this.direct.endpoint_url,
        authToken: this.direct.lease_token,
        timeoutMs,
        fetch: this.fetchFn,
      });
    }
    if (this.proxyUrl) {
      return new PumiceClient({
        baseUrl: this.proxyUrl,
        authToken: this.hubAuthToken ?? "",
        timeoutMs,
        fetch: this.fetchFn,
      });
    }
    throw new PreconditionError(
      `Lease ${this.lease.lease_id} does not expose a direct or proxy endpoint`,
      { code: "FAILED_PRECONDITION", httpStatus: 0 },
    );
  }

  get sandboxClient(): PumiceClient {
    if (!this.cachedSandboxClient) {
      this.cachedSandboxClient = this.connectSandbox();
    }
    return this.cachedSandboxClient;
  }

  async getSandbox(options?: RequestOptions): Promise<SandboxInfo> {
    return await this.sandboxClient.getSandbox(this.sandboxId, options);
  }

  async run(request: RunCommandRequest, options?: RequestOptions): Promise<RunCommandResult> {
    return await this.sandboxClient.runCommand(this.sandboxId, request, options);
  }

  async *runStream(
    request: RunCommandRequest,
    options?: RequestOptions,
  ): AsyncGenerator<RunStreamEvent> {
    yield* this.sandboxClient.runCommandStream(this.sandboxId, request, options);
  }

  async rollback(options?: RequestOptions): Promise<RollbackResult> {
    return await this.sandboxClient.rollbackSandbox(this.sandboxId, options);
  }

  async copyTo(
    guestPath: string,
    data: Uint8Array | string,
    options?: CopyToSandboxOptions,
  ): Promise<CopyToSandboxResult> {
    return await this.sandboxClient.copyToSandbox(this.sandboxId, guestPath, data, options);
  }

  async copyFrom(
    guestPath: string,
    options?: CopyFromSandboxOptions,
  ): Promise<CopyFromSandboxResult> {
    return await this.sandboxClient.copyFromSandbox(this.sandboxId, guestPath, options);
  }

  async syncWorkspaceTo(
    request: SyncWorkspaceToSandboxRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceSyncToResult> {
    return await this.sandboxClient.syncWorkspaceToSandbox(request, options);
  }

  async syncWorkspaceFrom(
    request: SyncWorkspaceFromSandboxRequest,
    options?: RequestOptions,
  ): Promise<WorkspaceSyncFromResult> {
    return await this.sandboxClient.syncWorkspaceFromSandbox(request, options);
  }

  async release(options?: RequestOptions): Promise<ReleaseLeaseResult> {
    if (this.releasePromise) {
      return await this.releasePromise;
    }
    this.releasePromise = (async () => {
      const result = await this.fleet.releaseLease(this.leaseId, options);
      this.isReleased = true;
      return result;
    })();
    try {
      return await this.releasePromise;
    } catch (err) {
      if (!this.isReleased) {
        this.releasePromise = null;
      }
      throw err;
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    if (this.isReleased) {
      return;
    }
    try {
      await this.release();
    } catch (err) {
      if (err instanceof SandboxNotFoundError) {
        this.isReleased = true;
        return;
      }
      throw err;
    }
  }
}

export class FleetClient implements AsyncDisposable {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly http: HttpTransport;
  private readonly authToken: string | undefined;
  private readonly fetchFn: FetchLike;

  constructor(options: FleetClientOptions = {}) {
    const resolvedBaseUrl = options.baseUrl ?? readHubEnv("PUMICE_HUB_URL") ?? DEFAULT_HUB_BASE_URL;
    const resolvedToken =
      options.authToken !== undefined ? options.authToken.trim() : readHubEnv("PUMICE_HUB_TOKEN");
    this.authToken = resolvedToken && resolvedToken.length > 0 ? resolvedToken : undefined;
    this.http = new HttpTransport({
      baseUrl: resolvedBaseUrl,
      authToken: this.authToken ?? "",
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
      ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    });
    this.baseUrl = this.http.baseUrl;
    this.timeoutMs = this.http.timeoutMs;
    this.fetchFn = options.fetch ?? globalThis.fetch;
  }

  close(): void {}

  async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }

  async healthz(options?: RequestOptions): Promise<HubHealthzResponse> {
    return await this.http.requestJson<HubHealthzResponse>("GET", "/v1/healthz", {
      requestOptions: options,
    });
  }

  async status(options?: RequestOptions): Promise<FleetStatus> {
    return await this.http.requestJson<FleetStatus>("GET", "/v1/fleet/status", {
      requestOptions: options,
    });
  }

  async listHosts(options?: RequestOptions): Promise<HostSummary[]> {
    const resp = await this.http.requestJson<{ hosts: HostSummary[] }>("GET", "/v1/fleet/hosts", {
      requestOptions: options,
    });
    return resp.hosts ?? [];
  }

  async getHost(hostId: string, options?: RequestOptions): Promise<HostSummary> {
    assertNonEmptyIdentifier(hostId, "host_id");
    return await this.http.requestJson<HostSummary>(
      "GET",
      `/v1/fleet/hosts/${encodeURIComponent(hostId)}`,
      { requestOptions: options },
    );
  }

  async enrollHost(request: EnrollHostRequest, options?: RequestOptions): Promise<HostSummary> {
    assertNonEmptyIdentifier(request?.host_id, "host_id");
    return await this.http.requestJson<HostSummary>("POST", "/v1/fleet/hosts", {
      body: request,
      requestOptions: options,
    });
  }

  async drainHost(hostId: string, options?: RequestOptions): Promise<HostStateChangeResult> {
    assertNonEmptyIdentifier(hostId, "host_id");
    return await this.http.requestJson<HostStateChangeResult>(
      "POST",
      `/v1/fleet/hosts/${encodeURIComponent(hostId)}/drain`,
      { requestOptions: options },
    );
  }

  async undrainHost(hostId: string, options?: RequestOptions): Promise<HostStateChangeResult> {
    assertNonEmptyIdentifier(hostId, "host_id");
    return await this.http.requestJson<HostStateChangeResult>(
      "POST",
      `/v1/fleet/hosts/${encodeURIComponent(hostId)}/undrain`,
      { requestOptions: options },
    );
  }

  async deleteHost(hostId: string, options?: RequestOptions): Promise<DeleteHostResult> {
    assertNonEmptyIdentifier(hostId, "host_id");
    return await this.http.requestJson<DeleteHostResult>(
      "DELETE",
      `/v1/fleet/hosts/${encodeURIComponent(hostId)}`,
      { requestOptions: options },
    );
  }

  async warmFleet(request: WarmFleetRequest, options?: RequestOptions): Promise<WarmFleetResponse> {
    if (!request?.spec) {
      throw new InvalidArgumentError("warmFleet request.spec is required", {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      });
    }
    return await this.http.requestJson<WarmFleetResponse>("POST", "/v1/fleet/warm", {
      body: request,
      requestOptions: options,
    });
  }

  async createLease(
    request: CreateLeaseRequest = {},
    options?: RequestOptions,
  ): Promise<LeaseHandle> {
    const payload: CreateLeaseRequest & { idempotency_key: string } = {
      ...request,
      idempotency_key: request.idempotency_key?.trim() || randomIdempotencyKey(),
    };
    const resp = await this.http.requestJson<LeaseResponse>("POST", "/v1/fleet/leases", {
      body: payload,
      requestOptions: options,
    });
    return new LeaseHandle(this, resp, {
      hubAuthToken: this.authToken,
      timeoutMs: this.timeoutMs,
      fetch: this.fetchFn,
    });
  }

  async listLeases(options?: RequestOptions): Promise<LeaseRecord[]> {
    const resp = await this.http.requestJson<{ leases: LeaseRecord[] }>("GET", "/v1/fleet/leases", {
      requestOptions: options,
    });
    return resp.leases ?? [];
  }

  async getLease(leaseId: string, options?: RequestOptions): Promise<LeaseRecord> {
    assertNonEmptyIdentifier(leaseId, "lease_id");
    return await this.http.requestJson<LeaseRecord>(
      "GET",
      `/v1/fleet/leases/${encodeURIComponent(leaseId)}`,
      { requestOptions: options },
    );
  }

  async releaseLease(leaseId: string, options?: RequestOptions): Promise<ReleaseLeaseResult> {
    assertNonEmptyIdentifier(leaseId, "lease_id");
    return await this.http.requestJson<ReleaseLeaseResult>(
      "DELETE",
      `/v1/fleet/leases/${encodeURIComponent(leaseId)}`,
      { requestOptions: options },
    );
  }

  async createOidcPolicy(
    request: CreateOidcPolicyRequest,
    options?: RequestOptions,
  ): Promise<OidcPolicy> {
    assertNonEmptyIdentifier(request?.name, "name");
    return await this.http.requestJson<OidcPolicy>("POST", "/v1/fleet/oidc-policies", {
      body: request,
      requestOptions: options,
    });
  }

  async listOidcPolicies(options?: RequestOptions): Promise<OidcPolicy[]> {
    const resp = await this.http.requestJson<{ policies: OidcPolicy[] }>(
      "GET",
      "/v1/fleet/oidc-policies",
      { requestOptions: options },
    );
    return resp.policies ?? [];
  }

  async deleteOidcPolicy(
    policyId: string,
    options?: RequestOptions,
  ): Promise<DeleteOidcPolicyResult> {
    assertNonEmptyIdentifier(policyId, "policy_id");
    return await this.http.requestJson<DeleteOidcPolicyResult>(
      "DELETE",
      `/v1/fleet/oidc-policies/${encodeURIComponent(policyId)}`,
      { requestOptions: options },
    );
  }

  async mintApiToken(
    request: MintHubApiTokenRequest,
    options?: RequestOptions,
  ): Promise<MintedHubApiToken> {
    assertNonEmptyIdentifier(request?.name, "name");
    return await this.http.requestJson<MintedHubApiToken>("POST", "/v1/fleet/api-tokens", {
      body: request,
      requestOptions: options,
    });
  }

  async listApiTokens(options?: RequestOptions): Promise<HubApiTokenSummary[]> {
    const resp = await this.http.requestJson<{ tokens: HubApiTokenSummary[] }>(
      "GET",
      "/v1/fleet/api-tokens",
      { requestOptions: options },
    );
    return resp.tokens ?? [];
  }

  async revokeApiToken(
    tokenId: string,
    options?: RequestOptions,
  ): Promise<RevokeHubApiTokenResult> {
    assertNonEmptyIdentifier(tokenId, "token_id");
    return await this.http.requestJson<RevokeHubApiTokenResult>(
      "DELETE",
      `/v1/fleet/api-tokens/${encodeURIComponent(tokenId)}`,
      { requestOptions: options },
    );
  }
}
