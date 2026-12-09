import {
  InvalidArgumentError,
  PumiceError,
  PumiceTimeoutError,
  UnavailableError,
  parseHttpError,
} from "./errors.js";

export const DEFAULT_BASE_URL = "http://127.0.0.1:8080";
export const DEFAULT_TIMEOUT_MS = 60_000;

export type FetchLike = typeof globalThis.fetch;

export interface RequestOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface HttpTransportOptions {
  baseUrl?: string;
  authToken?: string;
  timeoutMs?: number;
  fetch?: FetchLike;
}

export interface HttpRequestOptions {
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  requestOptions?: RequestOptions;
  minTimeoutMs?: number;
}

export interface BinaryResponse {
  data: Uint8Array;
  headers: Headers;
  status: number;
}

interface AbortContext {
  baseTimeout: number;
  userSignal: AbortSignal | undefined;
  timeoutSignal: AbortSignal;
  signal: AbortSignal;
}

function readEnv(name: string): string | undefined {
  const env = globalThis.process?.env;
  if (!env) {
    return undefined;
  }
  const value = env[name];
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function normalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0) {
    throw new InvalidArgumentError("baseUrl must not be empty", {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch (cause) {
    throw new InvalidArgumentError(`Invalid baseUrl: ${trimmed}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
      cause,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InvalidArgumentError(`baseUrl must use http: or https:, got ${parsed.protocol}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  if (parsed.search.length > 0 || parsed.hash.length > 0) {
    throw new InvalidArgumentError(
      `baseUrl must not include query parameters or fragments: ${trimmed}`,
      {
        code: "INVALID_ARGUMENT",
        httpStatus: 0,
      },
    );
  }
  return parsed.toString().replace(/\/+$/, "");
}

function validateTimeoutMs(timeoutMs: number | undefined, fallback: number): number {
  if (timeoutMs === undefined) {
    return fallback;
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new InvalidArgumentError(`timeoutMs must be > 0, got ${timeoutMs}`, {
      code: "INVALID_ARGUMENT",
      httpStatus: 0,
    });
  }
  return timeoutMs;
}

function toFetchBodyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  return new Uint8Array(bytes);
}

export class HttpTransport {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly authToken: string | undefined;
  private readonly fetchFn: FetchLike;

  constructor(options: HttpTransportOptions = {}) {
    this.baseUrl = normalizeBaseUrl(
      options.baseUrl ?? readEnv("PUMICE_HTTP_URL") ?? DEFAULT_BASE_URL,
    );
    const rawToken =
      options.authToken !== undefined
        ? options.authToken.trim()
        : readEnv("PUMICE_HTTP_AUTH_TOKEN");
    this.authToken = rawToken && rawToken.length > 0 ? rawToken : undefined;
    this.timeoutMs = validateTimeoutMs(options.timeoutMs, DEFAULT_TIMEOUT_MS);
    this.fetchFn = options.fetch ?? globalThis.fetch;
    if (typeof this.fetchFn !== "function") {
      throw new Error(
        "globalThis.fetch is unavailable; provide options.fetch or use Node 22+ / Bun",
      );
    }
  }

  private buildUrl(
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
  ): URL {
    const url = new URL(`${this.baseUrl}${path}`);
    if (query) {
      for (const [key, val] of Object.entries(query)) {
        if (val !== undefined) {
          url.searchParams.set(key, String(val));
        }
      }
    }
    return url;
  }

  private buildHeaders(extra: Record<string, string>): Record<string, string> {
    const headers: Record<string, string> = { ...extra };
    if (this.authToken && this.authToken.length > 0) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }
    return headers;
  }

  private prepareAbort(
    method: string,
    path: string,
    requestOptions?: RequestOptions,
    minTimeoutMs?: number,
  ): AbortContext {
    const baseTimeout =
      requestOptions?.timeoutMs !== undefined
        ? validateTimeoutMs(requestOptions.timeoutMs, this.timeoutMs)
        : Math.max(this.timeoutMs, minTimeoutMs ?? 0);

    const userSignal = requestOptions?.signal;
    if (userSignal?.aborted) {
      throw new PumiceError(`Request aborted: ${method} ${path}`, {
        code: "CANCELLED",
        httpStatus: 0,
        cause: userSignal.reason,
      });
    }

    const timeoutSignal = AbortSignal.timeout(baseTimeout);
    const signal = userSignal ? AbortSignal.any([userSignal, timeoutSignal]) : timeoutSignal;
    return { baseTimeout, userSignal, timeoutSignal, signal };
  }

  private throwIfAborted(method: string, path: string, ctx: AbortContext): void {
    if (ctx.timeoutSignal.aborted) {
      throw new PumiceTimeoutError(
        `Request timed out after ${ctx.baseTimeout}ms: ${method} ${path}`,
        { code: "DEADLINE_EXCEEDED", httpStatus: 408, cause: ctx.timeoutSignal.reason },
      );
    }
    if (ctx.userSignal?.aborted) {
      throw new PumiceError(`Request aborted: ${method} ${path}`, {
        code: "CANCELLED",
        httpStatus: 0,
        cause: ctx.userSignal.reason,
      });
    }
  }

  private mapFetchError(err: unknown, method: string, path: string, ctx: AbortContext): never {
    if (err instanceof PumiceError) {
      throw err;
    }
    if (ctx.timeoutSignal.aborted || (err instanceof Error && err.name === "TimeoutError")) {
      throw new PumiceTimeoutError(
        `Request timed out after ${ctx.baseTimeout}ms: ${method} ${path}`,
        { code: "DEADLINE_EXCEEDED", httpStatus: 408, cause: err },
      );
    }
    if (ctx.userSignal?.aborted || (err instanceof Error && err.name === "AbortError")) {
      throw new PumiceError(`Request aborted: ${method} ${path}`, {
        code: "CANCELLED",
        httpStatus: 0,
        cause: err,
      });
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new UnavailableError(`Failed to reach Pumice HTTP server at ${this.baseUrl}: ${detail}`, {
      code: "UNAVAILABLE",
      httpStatus: 503,
      cause: err,
    });
  }

  private parseJsonText<T>(method: string, path: string, status: number, text: string): T {
    if (text.trim().length === 0) {
      return undefined as T;
    }
    try {
      return JSON.parse(text) as T;
    } catch (cause) {
      throw new PumiceError(`Invalid JSON response from Pumice HTTP server (${method} ${path})`, {
        code: "INTERNAL",
        httpStatus: status,
        cause,
      });
    }
  }

  async requestJson<T>(method: string, path: string, options: HttpRequestOptions = {}): Promise<T> {
    const url = this.buildUrl(path, options.query);
    const headers = this.buildHeaders({ Accept: "application/json" });
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }
    const ctx = this.prepareAbort(method, path, options.requestOptions, options.minTimeoutMs);

    let response: Response;
    let responseText: string;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        signal: ctx.signal,
      });
      responseText = await response.text();
    } catch (err) {
      this.mapFetchError(err, method, path, ctx);
    }

    if (!response.ok) {
      throw parseHttpError(response.status, responseText);
    }
    return this.parseJsonText<T>(method, path, response.status, responseText);
  }

  async requestBinaryUploadJson<T>(
    method: string,
    path: string,
    body: Uint8Array,
    options: Omit<HttpRequestOptions, "body"> = {},
  ): Promise<T> {
    const url = this.buildUrl(path, options.query);
    const headers = this.buildHeaders({
      Accept: "application/json",
      "Content-Type": "application/octet-stream",
    });
    const ctx = this.prepareAbort(method, path, options.requestOptions, options.minTimeoutMs);

    let response: Response;
    let responseText: string;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        body: toFetchBodyBytes(body),
        signal: ctx.signal,
      });
      responseText = await response.text();
    } catch (err) {
      this.mapFetchError(err, method, path, ctx);
    }

    if (!response.ok) {
      throw parseHttpError(response.status, responseText);
    }
    return this.parseJsonText<T>(method, path, response.status, responseText);
  }

  async requestBinary(
    method: string,
    path: string,
    options: Omit<HttpRequestOptions, "body"> = {},
  ): Promise<BinaryResponse> {
    const url = this.buildUrl(path, options.query);
    const headers = this.buildHeaders({ Accept: "application/octet-stream, application/json" });
    const ctx = this.prepareAbort(method, path, options.requestOptions, options.minTimeoutMs);

    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        signal: ctx.signal,
      });
      if (!response.ok) {
        const errorText = await response.text();
        throw parseHttpError(response.status, errorText);
      }
      const buffer = await response.arrayBuffer();
      return {
        data: new Uint8Array(buffer),
        headers: response.headers,
        status: response.status,
      };
    } catch (err) {
      this.mapFetchError(err, method, path, ctx);
    }
  }

  async *streamNdjson<T>(
    method: string,
    path: string,
    options: HttpRequestOptions = {},
  ): AsyncGenerator<T> {
    const url = this.buildUrl(path, options.query);
    const headers = this.buildHeaders({ Accept: "application/x-ndjson, application/json" });
    let bodyStr: string | undefined;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(options.body);
    }
    const ctx = this.prepareAbort(method, path, options.requestOptions, options.minTimeoutMs);

    let response: Response;
    try {
      response = await this.fetchFn(url, {
        method,
        headers,
        ...(bodyStr !== undefined ? { body: bodyStr } : {}),
        signal: ctx.signal,
      });
      if (!response.ok) {
        const errorText = await response.text();
        throw parseHttpError(response.status, errorText);
      }
    } catch (err) {
      this.mapFetchError(err, method, path, ctx);
    }

    if (!response.body) {
      throw new PumiceError(`Missing response body for stream: ${method} ${path}`, {
        code: "INTERNAL",
        httpStatus: response.status,
      });
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let streamDone = false;
    const onAbort = (): void => {
      void reader.cancel(ctx.signal.reason).catch(() => undefined);
    };
    ctx.signal.addEventListener("abort", onAbort, { once: true });

    try {
      while (true) {
        this.throwIfAborted(method, path, ctx);
        let chunk: Awaited<ReturnType<typeof reader.read>>;
        try {
          chunk = await reader.read();
        } catch (err) {
          this.mapFetchError(err, method, path, ctx);
        }
        this.throwIfAborted(method, path, ctx);

        if (chunk.done) {
          streamDone = true;
          break;
        }
        if (chunk.value && chunk.value.byteLength > 0) {
          buffer += decoder.decode(chunk.value, { stream: true });
          let newlineIdx = buffer.indexOf("\n");
          while (newlineIdx !== -1) {
            const line = buffer.slice(0, newlineIdx).trim();
            buffer = buffer.slice(newlineIdx + 1);
            if (line.length > 0) {
              yield this.parseJsonText<T>(method, path, response.status, line);
            }
            newlineIdx = buffer.indexOf("\n");
          }
        }
      }

      buffer += decoder.decode();
      const trailing = buffer.trim();
      if (trailing.length > 0) {
        yield this.parseJsonText<T>(method, path, response.status, trailing);
      }
    } finally {
      ctx.signal.removeEventListener("abort", onAbort);
      if (!streamDone) {
        await reader.cancel().catch(() => undefined);
      }
      try {
        reader.releaseLock();
      } catch {}
    }
  }
}
