export interface PumiceErrorOptions {
  code?: string;
  httpStatus?: number;
  cause?: unknown;
}

export class PumiceError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(message: string, options: PumiceErrorOptions = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
    this.code = options.code ?? "UNKNOWN";
    this.httpStatus = options.httpStatus ?? 0;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class SandboxNotFoundError extends PumiceError {}

export class PreconditionError extends PumiceError {}

export class InvalidArgumentError extends PumiceError {}

export class PumiceTimeoutError extends PumiceError {}

export class UnavailableError extends PumiceError {}

export class UnauthorizedError extends PumiceError {}

interface ErrorEnvelope {
  error?: {
    code?: unknown;
    message?: unknown;
  };
}

export function defaultCodeForHttpStatus(status: number): string {
  switch (status) {
    case 400:
    case 422:
      return "INVALID_ARGUMENT";
    case 401:
      return "UNAUTHENTICATED";
    case 403:
      return "PERMISSION_DENIED";
    case 404:
      return "NOT_FOUND";
    case 408:
    case 504:
      return "DEADLINE_EXCEEDED";
    case 409:
    case 412:
      return "FAILED_PRECONDITION";
    case 413:
      return "PAYLOAD_TOO_LARGE";
    case 429:
      return "RESOURCE_EXHAUSTED";
    case 501:
      return "UNIMPLEMENTED";
    case 502:
    case 503:
      return "UNAVAILABLE";
    default:
      return status >= 500 ? "INTERNAL" : "HTTP_ERROR";
  }
}

export function createPumiceError(message: string, options: PumiceErrorOptions = {}): PumiceError {
  const code = options.code ?? "UNKNOWN";
  const httpStatus = options.httpStatus ?? 0;
  const upper = code.toUpperCase();

  if (upper === "NOT_FOUND" || upper === "SANDBOX_NOT_FOUND" || httpStatus === 404) {
    return new SandboxNotFoundError(message, { code, httpStatus, cause: options.cause });
  }
  if (
    upper === "FAILED_PRECONDITION" ||
    upper === "PRECONDITION_FAILED" ||
    httpStatus === 409 ||
    httpStatus === 412
  ) {
    return new PreconditionError(message, { code, httpStatus, cause: options.cause });
  }
  if (
    upper === "INVALID_ARGUMENT" ||
    upper === "BAD_REQUEST" ||
    httpStatus === 400 ||
    httpStatus === 422
  ) {
    return new InvalidArgumentError(message, { code, httpStatus, cause: options.cause });
  }
  if (
    upper === "DEADLINE_EXCEEDED" ||
    upper === "TIMEOUT" ||
    upper === "REQUEST_TIMEOUT" ||
    httpStatus === 408 ||
    httpStatus === 504
  ) {
    return new PumiceTimeoutError(message, { code, httpStatus, cause: options.cause });
  }
  if (
    upper === "UNAVAILABLE" ||
    upper === "SERVICE_UNAVAILABLE" ||
    httpStatus === 502 ||
    httpStatus === 503
  ) {
    return new UnavailableError(message, { code, httpStatus, cause: options.cause });
  }
  if (
    upper === "UNAUTHENTICATED" ||
    upper === "UNAUTHORIZED" ||
    upper === "PERMISSION_DENIED" ||
    httpStatus === 401 ||
    httpStatus === 403
  ) {
    return new UnauthorizedError(message, { code, httpStatus, cause: options.cause });
  }
  return new PumiceError(message, { code, httpStatus, cause: options.cause });
}

export function parseHttpError(httpStatus: number, bodyText: string, cause?: unknown): PumiceError {
  let code = defaultCodeForHttpStatus(httpStatus);
  let message = bodyText.trim() || `HTTP ${httpStatus}`;

  if (bodyText.trim().length > 0) {
    try {
      const parsed = JSON.parse(bodyText) as ErrorEnvelope;
      if (
        parsed &&
        typeof parsed === "object" &&
        parsed.error &&
        typeof parsed.error === "object"
      ) {
        if (typeof parsed.error.code === "string" && parsed.error.code.length > 0) {
          code = parsed.error.code;
        }
        if (typeof parsed.error.message === "string" && parsed.error.message.length > 0) {
          message = parsed.error.message;
        }
      }
    } catch {}
  }

  return createPumiceError(message, { code, httpStatus, cause });
}
