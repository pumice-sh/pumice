export async function resolveHubBearer({
  hubToken = "",
  oidcAudience = "pumice-hub",
  env = process.env,
  fetchImpl = fetch,
  stdout = process.stdout,
}) {
  const staticTok = hubToken.trim();
  if (staticTok.length > 0) {
    stdout.write(`::add-mask::${staticTok}\n`);
    return { bearer: staticTok, kind: "static_token" };
  }

  const reqUrl = (env.ACTIONS_ID_TOKEN_REQUEST_URL ?? "").trim();
  const reqToken = (env.ACTIONS_ID_TOKEN_REQUEST_TOKEN ?? "").trim();
  if (!reqUrl || !reqToken) {
    throw new Error(
      "Missing hub-token input and GitHub OIDC env vars (ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN). Ensure workflow has `permissions: id-token: write`.",
    );
  }

  const url = new URL(reqUrl);
  if (oidcAudience.trim().length > 0) {
    url.searchParams.set("audience", oidcAudience.trim());
  }

  const res = await fetchImpl(url.toString(), {
    method: "GET",
    headers: {
      Authorization: `Bearer ${reqToken}`,
      Accept: "application/json",
    },
  });

  if (!res.ok) {
    const text = await res.text();
    throw new Error(`GitHub OIDC token exchange failed (HTTP ${res.status}): ${text}`);
  }

  const payload = await res.json();
  const jwt = typeof payload?.value === "string" ? payload.value.trim() : "";
  if (!jwt) {
    throw new Error("GitHub OIDC response did not contain a valid `value` token");
  }

  stdout.write(`::add-mask::${jwt}\n`);
  return { bearer: jwt, kind: "oidc" };
}
