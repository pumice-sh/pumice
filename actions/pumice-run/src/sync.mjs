import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const defaultExecFile = promisify(execFile);

const HIGH_RISK_EXACT = new Set([
  ".git",
  ".env",
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".bashrc",
  ".bash_profile",
  ".profile",
  ".zshrc",
  "makefile",
  "gnumakefile",
]);

export function classifyHighRiskPaths(paths) {
  const warnings = [];
  for (const raw of paths) {
    const norm = raw.replace(/^\.\//, "").replace(/^\/+/, "");
    if (!norm) continue;
    const lower = norm.toLowerCase();
    const parts = lower.split("/");
    const base = parts.at(-1) ?? "";

    let reason = null;
    if (parts[0] === ".git" || norm === ".git") {
      reason = "touches .git directory";
    } else if (lower.startsWith(".github/workflows/")) {
      reason = "modifies GitHub Actions workflow";
    } else if (lower.startsWith(".cargo/config")) {
      reason = "modifies Cargo build/runner configuration";
    } else if (parts[0] === ".ssh" || lower.startsWith(".yarnrc")) {
      reason = "modifies credentials or package manager rc";
    } else if (HIGH_RISK_EXACT.has(base) || base.startsWith(".env.")) {
      reason = "modifies shell/env/build auto-exec surface";
    }

    if (reason) {
      warnings.push({ path: norm, reason });
    }
  }
  return warnings;
}

export function parseUnifiedDiffPaths(diffText) {
  const found = new Set();
  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith("+++ b/") || line.startsWith("--- a/")) {
      const p = line.slice(6).trim();
      if (p && p !== "/dev/null") {
        found.add(p);
      }
    }
  }
  return [...found];
}

export async function resolveSyncMode({
  syncMode = "auto",
  pumiceBin = "pumice",
  execFileImpl = defaultExecFile,
}) {
  const norm = syncMode.trim().toLowerCase();
  if (norm === "cas" || norm === "tar" || norm === "none") {
    return norm;
  }
  if (norm !== "auto") {
    throw new Error(`Unsupported sync-mode \`${syncMode}\` (expected auto, cas, tar, none)`);
  }
  try {
    await execFileImpl(pumiceBin, ["--version"], { timeout: 5000 });
    return "cas";
  } catch {
    return "tar";
  }
}

export async function syncWorkspaceToSandbox({
  mode,
  client,
  proxyPath,
  sandboxId,
  bearer,
  pumiceBin,
  workingDirectory,
  guestWorkdir,
  workspaceBranch,
  exportPatch,
  execFileImpl = defaultExecFile,
}) {
  const absDir = resolve(workingDirectory);
  if (mode === "none") {
    return;
  }

  if (mode === "cas") {
    await execFileImpl(
      pumiceBin,
      [
        "--json",
        "workspace",
        "push",
        absDir,
        "--remote",
        `${client.baseUrl}${proxyPath}`,
        "--branch",
        workspaceBranch,
      ],
      {
        env: { ...process.env, PUMICE_REMOTE_TOKEN: bearer },
        maxBuffer: 16 * 1024 * 1024,
      },
    );
  }

  const tmpDir = await mkdtemp(join(tmpdir(), "pumice-run-tar-"));
  const tarPath = join(tmpDir, "workspace.tar.gz");
  try {
    await execFileImpl("tar", ["--exclude=.git", "-czf", tarPath, "-C", absDir, "."], {
      maxBuffer: 4 * 1024 * 1024,
    });
    const tarBytes = await readFile(tarPath);
    await client.uploadTarGz(proxyPath, sandboxId, guestWorkdir, tarBytes);
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }

  if (exportPatch) {
    const initScript = [
      `mkdir -p "${guestWorkdir}"`,
      `if command -v git >/dev/null 2>&1; then`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git init -q`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git config user.email pumice@local`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git config user.name pumice`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git add -A`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git commit -qm base --allow-empty`,
      `fi`,
    ].join("\n");
    await client.runCommand(proxyPath, sandboxId, {
      argv: ["/bin/sh", "-euc", initScript],
      cwd: guestWorkdir,
      timeoutMs: 60_000,
    });
  }
}

export async function exportGuardedPatch({
  mode,
  client,
  proxyPath,
  sandboxId,
  bearer,
  pumiceBin,
  workingDirectory,
  guestWorkdir,
  workspaceBranch,
  patchFile,
  allowHighRiskPatch,
  execFileImpl = defaultExecFile,
}) {
  let diffText = "";
  let warnings = [];

  if (mode === "cas") {
    const absDir = resolve(workingDirectory);
    const { stdout } = await execFileImpl(
      pumiceBin,
      [
        "--json",
        "workspace",
        "merge-back",
        "--remote",
        `${client.baseUrl}${proxyPath}`,
        "--target",
        workspaceBranch,
        "--host-dir",
        absDir,
        "--dry-run",
      ],
      {
        env: { ...process.env, PUMICE_REMOTE_TOKEN: bearer },
        maxBuffer: 16 * 1024 * 1024,
      },
    );
    const report = JSON.parse(stdout || "{}");
    diffText = typeof report.unified_patch === "string" ? report.unified_patch : "";
    warnings = Array.isArray(report.security_warnings) ? report.security_warnings : [];
  } else {
    const diffScript = [
      `if [ -d /tmp/.pumice-base-git ] && command -v git >/dev/null 2>&1; then`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git add -N . >/dev/null 2>&1 || true`,
      `  GIT_DIR=/tmp/.pumice-base-git GIT_WORK_TREE="${guestWorkdir}" git diff --binary`,
      `fi`,
    ].join("\n");
    const res = await client.runCommand(proxyPath, sandboxId, {
      argv: ["/bin/sh", "-euc", diffScript],
      cwd: guestWorkdir,
      timeoutMs: 60_000,
    });
    diffText = typeof res?.stdout === "string" ? res.stdout : "";
    const paths = parseUnifiedDiffPaths(diffText);
    warnings = classifyHighRiskPaths(paths);
  }

  if (warnings.length > 0 && !allowHighRiskPatch) {
    const summary = warnings.map((w) => `${w.path} (${w.reason})`).join(", ");
    throw new Error(
      `merge_guard blocked exported patch touching high-risk paths: ${summary}. Set allow-high-risk-patch=true to override.`,
    );
  }

  if (diffText.trim().length > 0) {
    await writeFile(patchFile, diffText, "utf8");
    return { writtenPatchFile: patchFile, warnings };
  }
  return { writtenPatchFile: "", warnings };
}
