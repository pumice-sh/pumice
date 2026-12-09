function joinUrl(baseUrl, path) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${cleanBase}${cleanPath}`;
}

async function parseErrorMessage(res) {
  const raw = await res.text();
  try {
    const parsed = JSON.parse(raw);
    if (parsed?.error?.message) {
      return `${parsed.error.code ?? "error"}: ${parsed.error.message}`;
    }
  } catch {}
  return raw || res.statusText || "request failed";
}

export function createHubClient({ hubUrl, bearer, fetchImpl = fetch }) {
  const baseUrl = hubUrl.trim().replace(/\/+$/, "");
  if (!baseUrl) {
    throw new Error("hub-url must not be empty");
  }
  if (!bearer || !bearer.trim()) {
    throw new Error("hub bearer token must not be empty");
  }

  async function requestJson(method, path, body) {
    const init = {
      method,
      headers: {
        Authorization: `Bearer ${bearer}`,
        Accept: "application/json",
      },
    };
    if (body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }

    const res = await fetchImpl(joinUrl(baseUrl, path), init);
    if (!res.ok) {
      const msg = await parseErrorMessage(res);
      const err = new Error(`${method} ${path} failed (HTTP ${res.status}): ${msg}`);
      err.status = res.status;
      throw err;
    }
    return res.json();
  }

  return {
    baseUrl,

    createLease(payload) {
      return requestJson("POST", "/v1/fleet/leases", payload);
    },

    async releaseLease(leaseId) {
      const res = await fetchImpl(
        joinUrl(baseUrl, `/v1/fleet/leases/${encodeURIComponent(leaseId)}`),
        {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${bearer}`,
            Accept: "application/json",
          },
        },
      );
      if (!res.ok && res.status !== 404) {
        const msg = await parseErrorMessage(res);
        const err = new Error(`DELETE lease ${leaseId} failed (HTTP ${res.status}): ${msg}`);
        err.status = res.status;
        throw err;
      }
      if (res.status === 404) {
        return { released: true, state: "EXPIRED" };
      }
      return res.json();
    },

    async uploadTarGz(proxyPath, sandboxId, guestPath, tarBytes) {
      const url = joinUrl(
        baseUrl,
        `${proxyPath}/v1/sandboxes/${encodeURIComponent(sandboxId)}/files?path=${encodeURIComponent(guestPath)}&format=tar_gz`,
      );
      const res = await fetchImpl(url, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bearer}`,
          Accept: "application/json",
          "Content-Type": "application/gzip",
        },
        body: tarBytes,
      });
      if (!res.ok) {
        const msg = await parseErrorMessage(res);
        const err = new Error(`PUT workspace tar.gz failed (HTTP ${res.status}): ${msg}`);
        err.status = res.status;
        throw err;
      }
      return res.json();
    },

    async uploadSingleFile(proxyPath, sandboxId, guestPath, contentBytes, mode = "0644") {
      const url = joinUrl(
        baseUrl,
        `${proxyPath}/v1/sandboxes/${encodeURIComponent(sandboxId)}/files?path=${encodeURIComponent(guestPath)}&format=single_file&mode=${encodeURIComponent(mode)}`,
      );
      const res = await fetchImpl(url, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${bearer}`,
          Accept: "application/json",
          "Content-Type": "application/octet-stream",
        },
        body: contentBytes,
      });
      if (!res.ok) {
        const msg = await parseErrorMessage(res);
        const err = new Error(`PUT single file ${guestPath} failed (HTTP ${res.status}): ${msg}`);
        err.status = res.status;
        throw err;
      }
      return res.json();
    },

    getSandbox(proxyPath, sandboxId) {
      const path = joinUrl(proxyPath, `/v1/sandboxes/${encodeURIComponent(sandboxId)}`);
      return requestJson("GET", path);
    },

    runCommand(proxyPath, sandboxId, { argv, cwd, timeoutMs }) {
      const path = joinUrl(proxyPath, `/v1/sandboxes/${encodeURIComponent(sandboxId)}/run`);
      return requestJson("POST", path, { argv, cwd, timeout_ms: timeoutMs });
    },

    rollbackSandbox(proxyPath, sandboxId) {
      const path = joinUrl(proxyPath, `/v1/sandboxes/${encodeURIComponent(sandboxId)}/rollback`);
      return requestJson("POST", path, {});
    },
  };
}
