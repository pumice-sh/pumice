import { PumiceError } from "./errors.js";
import {
  type CheckpointInfo,
  type CheckpointNode,
  CommandExitStatus,
  CopyFormat,
  type RunCommandResult,
  type RunStreamEvent,
} from "./types.js";

function compareCheckpointOrder(a: CheckpointInfo, b: CheckpointInfo): number {
  if (a.created_at_unix_ms !== b.created_at_unix_ms) {
    return a.created_at_unix_ms - b.created_at_unix_ms;
  }
  if (a.id < b.id) {
    return -1;
  }
  if (a.id > b.id) {
    return 1;
  }
  return 0;
}

export function buildCheckpointTree(checkpoints: readonly CheckpointInfo[]): CheckpointNode[] {
  const byId = new Map<string, CheckpointInfo>();
  for (const cp of checkpoints) {
    byId.set(cp.id, cp);
  }

  const childrenMap = new Map<string, CheckpointInfo[]>();
  const roots: CheckpointInfo[] = [];

  for (const cp of checkpoints) {
    if (
      cp.parent_checkpoint_id &&
      cp.parent_checkpoint_id !== cp.id &&
      byId.has(cp.parent_checkpoint_id)
    ) {
      const siblings = childrenMap.get(cp.parent_checkpoint_id);
      if (siblings) {
        siblings.push(cp);
      } else {
        childrenMap.set(cp.parent_checkpoint_id, [cp]);
      }
    } else {
      roots.push(cp);
    }
  }

  roots.sort(compareCheckpointOrder);
  for (const kids of childrenMap.values()) {
    kids.sort(compareCheckpointOrder);
  }

  const visited = new Set<string>();

  const build = (cp: CheckpointInfo): CheckpointNode => {
    visited.add(cp.id);
    const kids = childrenMap.get(cp.id) ?? [];
    const builtChildren: CheckpointNode[] = [];
    for (const kid of kids) {
      if (!visited.has(kid.id)) {
        builtChildren.push(build(kid));
      }
    }
    return { checkpoint: cp, children: builtChildren };
  };

  const forest: CheckpointNode[] = [];
  for (const root of roots) {
    if (!visited.has(root.id)) {
      forest.push(build(root));
    }
  }

  const remaining = checkpoints.filter((cp) => !visited.has(cp.id)).sort(compareCheckpointOrder);
  for (const cp of remaining) {
    if (!visited.has(cp.id)) {
      forest.push(build(cp));
    }
  }

  return forest;
}

export function decodeOutputBase64(b64: string): Uint8Array {
  if (!b64) {
    return new Uint8Array(0);
  }
  return Uint8Array.from(Buffer.from(b64, "base64"));
}

export function isRunSuccess(result: RunCommandResult): boolean {
  return (
    result.status === CommandExitStatus.EXITED &&
    result.exit_code === 0 &&
    !result.timed_out &&
    !result.cancelled
  );
}

export function matchesLabels(
  actual: Record<string, string> | undefined,
  expected: Record<string, string> | undefined,
): boolean {
  if (!expected) {
    return true;
  }
  const entries = Object.entries(expected);
  if (entries.length === 0) {
    return true;
  }
  if (!actual) {
    return false;
  }
  return entries.every(([key, value]) => Object.hasOwn(actual, key) && actual[key] === value);
}

const utf8Decoder = new TextDecoder();

export function parseRunStreamEvent(raw: unknown): RunStreamEvent {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new PumiceError("Invalid NDJSON stream event: expected JSON object", {
      code: "INTERNAL",
      httpStatus: 200,
    });
  }
  const obj = raw as Record<string, unknown>;
  if (obj.type === "stdout" || obj.type === "stderr") {
    let dataB64 = typeof obj.data_b64 === "string" ? obj.data_b64 : undefined;
    let data = typeof obj.data === "string" ? obj.data : undefined;
    if (data === undefined && dataB64 !== undefined) {
      data = utf8Decoder.decode(decodeOutputBase64(dataB64));
    } else if (dataB64 === undefined && data !== undefined) {
      dataB64 = Buffer.from(data, "utf8").toString("base64");
    }
    return {
      type: obj.type,
      data_b64: dataB64 ?? "",
      data: data ?? "",
    };
  }
  if (obj.type === "exit") {
    const status =
      typeof obj.status === "string"
        ? (obj.status as CommandExitStatus)
        : CommandExitStatus.UNSPECIFIED;
    return {
      type: "exit",
      exit_code: typeof obj.exit_code === "number" ? obj.exit_code : 0,
      signal: typeof obj.signal === "number" ? obj.signal : 0,
      status,
      timed_out:
        typeof obj.timed_out === "boolean" ? obj.timed_out : status === CommandExitStatus.TIMED_OUT,
      cancelled:
        typeof obj.cancelled === "boolean" ? obj.cancelled : status === CommandExitStatus.CANCELLED,
      error_message: typeof obj.error_message === "string" ? obj.error_message : "",
      duration_ms: typeof obj.duration_ms === "number" ? obj.duration_ms : 0,
    };
  }
  if (obj.type === "error") {
    return {
      type: "error",
      code: typeof obj.code === "string" ? obj.code : "INTERNAL",
      message: typeof obj.message === "string" ? obj.message : "unknown stream error",
    };
  }
  throw new PumiceError(`Unknown NDJSON stream event type: ${String(obj.type)}`, {
    code: "INTERNAL",
    httpStatus: 200,
  });
}

export function parseCopyFormatHeader(headers: Headers, fallback: CopyFormat): CopyFormat {
  const headerVal = (headers.get("x-pumice-copy-format") ?? headers.get("x-pumice-format") ?? "")
    .trim()
    .toLowerCase();
  if (
    headerVal === CopyFormat.SINGLE_FILE ||
    headerVal === CopyFormat.TAR ||
    headerVal === CopyFormat.TAR_GZ
  ) {
    return headerVal;
  }
  const contentType = (headers.get("content-type") ?? "").toLowerCase();
  if (contentType.includes("gzip")) {
    return CopyFormat.TAR_GZ;
  }
  if (contentType.includes("tar")) {
    return CopyFormat.TAR;
  }
  return fallback;
}

export function parseFileModeHeader(headers: Headers): number {
  const raw = (headers.get("x-pumice-file-mode") ?? headers.get("x-pumice-mode") ?? "").trim();
  if (raw.length === 0) {
    return 0;
  }
  let parsed = Number.NaN;
  if (/^0[oO][0-7]+$/.test(raw)) {
    parsed = Number.parseInt(raw.slice(2), 8);
  } else if (/^0[0-7]+$/.test(raw)) {
    parsed = Number.parseInt(raw, 8);
  } else if (/^\d+$/.test(raw)) {
    parsed = Number.parseInt(raw, 10);
  }
  return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= 0xffff_ffff ? parsed : 0;
}

export function parseTotalBytesHeader(headers: Headers, actualLength: number): number {
  const raw = (headers.get("x-pumice-total-bytes") ?? headers.get("content-length") ?? "").trim();
  if (!/^\d+$/.test(raw)) {
    return actualLength;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : actualLength;
}
