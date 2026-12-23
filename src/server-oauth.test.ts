import { isJsonString, isObjectValue, type WireInput } from "./json-value.js";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { loadConfig } from "./config.js";
import { SqliteOAuthStore } from "./oauth-store.js";
import { createServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";

const realDateNow = Date.now;

interface RegisteredClientResponse {
  client_id: string;
  client_id_issued_at?: number;
  client_secret?: string;
  client_secret_expires_at?: number;
  token_endpoint_auth_method?: string;
}

interface OAuthErrorResponse {
  error?: string;
  error_description?: string;
}

interface HttpRequestLogEntry {
  event: string;
  method?: string;
  path?: string;
  status?: number;
  oauthError?: string;
  oauthErrorDescription?: string;
}

async function startTestServer(
  t: TestContext,
  overrides: Parameters<typeof writeTestDevspaceConfig>[1] = {},
) {
  const root = await mkdtemp(join(tmpdir(), "devspace-http-oauth-"));

  const config = loadConfig(writeTestDevspaceConfig(join(root, "config"), {
    server: { publicBaseUrl: "https://agent.example.com", ...overrides.server },
    storage: { stateDir: join(root, "state"), ...overrides.storage },
    workspaces: { allowedRoots: [root], ...overrides.workspaces },
    oauth: overrides.oauth,
    logging: overrides.logging ?? { level: "silent" },
  }));

  const running = createServer(config);
  const listener = running.app.listen(0, "127.0.0.1");

  t.after(async () => {
    Date.now = realDateNow;
    await running.close();
    listener.closeAllConnections();
    await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
    await rm(root, { recursive: true, force: true });
  });

  await once(listener, "listening");
  const address = listener.address();
  assert.ok(address && !isJsonString(address));

  return {
    root,
    config,
    baseUrl: `http://127.0.0.1:${address.port}`,
  };
}

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("base64url");
}

test("HTTP MCP enforces canonical and exact alias bearer resources", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-http-oauth-"));
  const canonical = "https://agent.example.com/mcp";
  const alias = "https://tunnel.example.com/v1/mcp/tunnel_123";

  const config = loadConfig(writeTestDevspaceConfig(join(root, "config"), {
    server: { publicBaseUrl: "https://agent.example.com" },
    storage: { stateDir: join(root, "state") },
    workspaces: { allowedRoots: [root] },
    oauth: { allowedResourceUrls: [alias] },
    logging: { level: "silent" },
  }));

  const store = new SqliteOAuthStore(config.stateDir);

  const client = store.registerClient({
    redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
  }, config.oauth.allowedRedirectHosts);

  const cases = [
    { resource: canonical, accepted: true },
    { resource: alias, accepted: true },
    { resource: `${alias}/child`, accepted: false },
    { resource: `${alias}?other=1`, accepted: false },
    { resource: "https://tunnel.example.com/v1/mcp/other", accepted: false },
  ];

  for (const { resource } of cases) {
    store.saveAccessToken(hashToken(resource), {
      clientId: client.client_id, scopes: ["devspace"],
      expiresAt: Math.floor(Date.now() / 1000) + 3600, resource,
    });
  }

  store.close();
  const running = createServer(config);
  const listener = running.app.listen(0, "127.0.0.1");
  t.after(async () => {
    await running.close();
    listener.closeAllConnections();
    await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
    await rm(root, { recursive: true, force: true });
  });
  await once(listener, "listening");
  const address = listener.address();
  assert.ok(address && !isJsonString(address));

  for (const { resource, accepted } of cases) {
    const response: Response = await fetch(`http://127.0.0.1:${address.port}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${resource}`,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "resource-test", version: "1.0.0" } },
      }),
      signal: AbortSignal.timeout(5000),
    });

    const body = await response.text();
    assert.equal(response.status, accepted ? 200 : 401, `${resource}: ${body}`);

    if (accepted) assert.match(body, /"serverInfo"/);
  }
});

test("POST /register defaults confidential client secrets to never expire and keeps public clients secretless", async (t) => {
  const baseSec = Math.floor(realDateNow() / 1000);
  t.after(() => { Date.now = realDateNow; });
  Date.now = () => baseSec * 1000;

  const { config, baseUrl } = await startTestServer(t);
  assert.equal(config.oauth.clientSecretExpirySeconds, 0);

  const confidentialRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Confidential MCP Host",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "client_secret_post",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(confidentialRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const confidential = await confidentialRes.json() as RegisteredClientResponse;
  assert.ok(confidential.client_id);
  assert.ok(confidential.client_secret && confidential.client_secret.length > 0);
  assert.equal(confidential.client_secret_expires_at, 0);

  const basicConfidentialRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Basic Confidential MCP Host",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "client_secret_basic",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(basicConfidentialRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const basicConfidential = await basicConfidentialRes.json() as RegisteredClientResponse;
  assert.ok(basicConfidential.client_id);
  assert.ok(basicConfidential.client_secret && basicConfidential.client_secret.length > 0);
  assert.equal(basicConfidential.client_secret_expires_at, 0);

  const publicRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Public MCP Host",
      redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
      token_endpoint_auth_method: "none",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(publicRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const publicClient = await publicRes.json() as RegisteredClientResponse;
  assert.ok(publicClient.client_id);
  assert.equal(publicClient.client_secret, undefined);
  assert.equal(publicClient.client_secret_expires_at, undefined);

  const store = new SqliteOAuthStore(config.stateDir);

  try {
    const persistedConfidential = store.getClient(confidential.client_id);
    assert.equal(persistedConfidential?.client_secret, confidential.client_secret);
    assert.equal(persistedConfidential?.client_secret_expires_at, 0);

    const persistedBasicConfidential = store.getClient(basicConfidential.client_id);
    assert.equal(persistedBasicConfidential?.client_secret, basicConfidential.client_secret);
    assert.equal(persistedBasicConfidential?.client_secret_expires_at, 0);

    const persistedPublic = store.getClient(publicClient.client_id);
    assert.equal(persistedPublic?.client_secret, undefined);
    assert.equal(persistedPublic?.client_secret_expires_at, undefined);

    store.saveRefreshToken(hashToken("long-lived-refresh-token"), {
      clientId: confidential.client_id,
      scopes: ["devspace"],
      expiresAt: baseSec + 90 * 24 * 60 * 60,
      resource: "https://agent.example.com/mcp",
    });
  } finally {
    store.close();
  }

  // Advance beyond the SDK's 30-day default secret lifetime.
  Date.now = () => (baseSec + 35 * 24 * 60 * 60) * 1000;

  const tokenRes = await fetch(`${baseUrl}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      client_id: confidential.client_id,
      client_secret: confidential.client_secret,
      refresh_token: "long-lived-refresh-token",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(tokenRes.status, 200, await tokenRes.clone().text());
  // SAFETY: Token endpoint returns OAuth token JSON on 200.
  const tokens = await tokenRes.json() as { access_token?: string; refresh_token?: string };
  assert.ok(tokens.access_token);
  assert.ok(tokens.refresh_token);

  const revokeRes = await fetch(`${baseUrl}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: confidential.client_id,
      client_secret: confidential.client_secret,
      token: tokens.access_token,
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(revokeRes.status, 200, await revokeRes.text());

  const basicRevokeRes = await fetch(`${baseUrl}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: basicConfidential.client_id,
      client_secret: basicConfidential.client_secret,
      token: "non-existent-token",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(basicRevokeRes.status, 200, await basicRevokeRes.text());
});

test("createServer rejects invalid programmatic oauth.clientSecretExpirySeconds values", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-http-oauth-invalid-expiry-"));
  t.after(() => rm(root, { recursive: true, force: true }));

  const config = loadConfig(writeTestDevspaceConfig(join(root, "config"), {
    server: { publicBaseUrl: "https://agent.example.com" },
    storage: { stateDir: join(root, "state") },
    workspaces: { allowedRoots: [root] },
    logging: { level: "silent" },
  }));

  for (const invalidExpiry of [-1, Number.NaN, 1.5, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(
      () => createServer({
        ...config,
        oauth: {
          ...config.oauth,
          clientSecretExpirySeconds: invalidExpiry,
        },
      }),
      RangeError,
    );
  }
});

test("POST /register applies positive clientSecretExpirySeconds and rejects expired secrets", async (t) => {
  const baseSec = Math.floor(realDateNow() / 1000);
  t.after(() => { Date.now = realDateNow; });
  Date.now = () => baseSec * 1000;

  const { config, baseUrl } = await startTestServer(t, {
    oauth: { clientSecretExpirySeconds: 60 },
  });

  const registerRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Expiring Confidential Host",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "client_secret_post",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(registerRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const registered = await registerRes.json() as RegisteredClientResponse;
  assert.ok(registered.client_secret);
  assert.equal(registered.client_id_issued_at, baseSec);
  assert.equal(registered.client_secret_expires_at, baseSec + 60);

  const store = new SqliteOAuthStore(config.stateDir);

  try {
    assert.equal(store.getClient(registered.client_id)?.client_secret_expires_at, baseSec + 60);
  } finally {
    store.close();
  }

  // Still valid before expiration.
  Date.now = () => (baseSec + 30) * 1000;

  const activeRevokeRes = await fetch(`${baseUrl}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: registered.client_id,
      client_secret: registered.client_secret,
      token: "non-existent-token",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(activeRevokeRes.status, 200);

  // Expired after 60s.
  Date.now = () => (baseSec + 61) * 1000;
  const clientSecret = registered.client_secret;

  for (const endpoint of ["/token", "/revoke"] as const) {
    const body: URLSearchParams = endpoint === "/token"
      ? new URLSearchParams({
          grant_type: "refresh_token",
          client_id: registered.client_id,
          client_secret: clientSecret,
          refresh_token: "unused-refresh-token",
        })
      : new URLSearchParams({
          client_id: registered.client_id,
          client_secret: clientSecret,
          token: "unused-token",
        });

    const expiredRes: Response = await fetch(`${baseUrl}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(5000),
    });

    assert.equal(expiredRes.status, 400);
    // SAFETY: OAuth error response is JSON with error and error_description.
    const errorBody = await expiredRes.json() as OAuthErrorResponse;
    assert.equal(errorBody.error, "invalid_client");
    assert.equal(errorBody.error_description, "Client secret has expired");
  }
});

test("http_request logs sanitized OAuth failure details for 401/403 and OAuth errors without leaking secrets", async (t) => {
  const baseSec = Math.floor(realDateNow() / 1000);
  t.after(() => { Date.now = realDateNow; });
  Date.now = () => baseSec * 1000;

  const capturedLines: string[] = [];
  const originalLog = console.log;
  const originalWarn = console.warn;
  const originalError = console.error;

  const capture = (...args: WireInput[]) => {
    capturedLines.push(args.map(String).join(" "));
  };

  console.log = capture;
  console.warn = capture;
  console.error = capture;
  t.after(() => {
    console.log = originalLog;
    console.warn = originalWarn;
    console.error = originalError;
  });

  const { config, baseUrl } = await startTestServer(t, {
    oauth: { clientSecretExpirySeconds: 60 },
    logging: { level: "info", format: "json", requests: true },
  });

  const invalidBearerProbe = "ds_secret_probe_token_1234567890abcdef";
  const expiredBearerProbe = "ds_expired_probe_token_1234567890abcdef";
  const badHeaderProbe = "ds_header_probe_token_1234567890abcdef";
  const insufficientScopeProbe = "ds_scope_probe_token_1234567890abcdef";
  const wrongResourceProbe = "ds_resource_probe_token_1234567890abcdef";
  const badRefreshProbe = "ds_refresh_probe_token_1234567890abcdef";
  const wrongOwnerProbe = "ds_owner_probe_secret_1234567890abcdef";

  // Register one confidential client (expiring in 60s) and one public client.
  const confidentialRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Log Test Confidential",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "client_secret_post",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(confidentialRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const confidential = await confidentialRes.json() as RegisteredClientResponse;
  assert.ok(confidential.client_secret);

  const publicRes = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Log Test Public",
      redirect_uris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      token_endpoint_auth_method: "none",
    }),
    signal: AbortSignal.timeout(5000),
  });

  assert.equal(publicRes.status, 201);
  // SAFETY: Response JSON matches RFC 7591 client registration payload.
  const publicClient = await publicRes.json() as RegisteredClientResponse;

  // Seed access tokens directly before advancing clock so expired token stays in SQLite.
  const store = new SqliteOAuthStore(config.stateDir);

  try {
    store.saveAccessToken(hashToken(expiredBearerProbe), {
      clientId: publicClient.client_id,
      scopes: ["devspace"],
      expiresAt: baseSec + 30,
      resource: "https://agent.example.com/mcp",
    });
    store.saveAccessToken(hashToken(insufficientScopeProbe), {
      clientId: publicClient.client_id,
      scopes: ["other"],
      expiresAt: baseSec + 3600,
      resource: "https://agent.example.com/mcp",
    });
    store.saveAccessToken(hashToken(wrongResourceProbe), {
      clientId: publicClient.client_id,
      scopes: ["devspace"],
      expiresAt: baseSec + 3600,
      resource: "https://disallowed.example.com/mcp",
    });
  } finally {
    store.close();
  }

  // Advance past both expiredBearerProbe (30s) and confidential client_secret (60s).
  Date.now = () => (baseSec + 120) * 1000;

  const parseHttpLogs = (): HttpRequestLogEntry[] => {
    const entries: HttpRequestLogEntry[] = [];

    for (const line of capturedLines) {
      try {
        // SAFETY: JSON log lines emitted by logger.ts are objects with an event field.
        const parsed = JSON.parse(line) as HttpRequestLogEntry;

        if (isObjectValue(parsed) && parsed.event === "http_request") {
          entries.push(parsed);
        }
      } catch {
        // Ignore any non-JSON console lines.
      }
    }

    return entries;
  };

  const latestHttpLog = async (request: () => Promise<Response>, expectedStatus: number) => {
    const beforeCount = parseHttpLogs().length;
    const response = await request();
    await response.text();
    assert.equal(response.status, expectedStatus);
    const afterLogs = parseHttpLogs();
    assert.equal(afterLogs.length, beforeCount + 1, "expected exactly one http_request log per request");

    return afterLogs.at(-1)!;
  };

  const healthLog = await latestHttpLog(
    () => fetch(`${baseUrl}/healthz`, { signal: AbortSignal.timeout(5000) }),
    200,
  );

  assert.equal(healthLog.oauthError, undefined);
  assert.equal(healthLog.oauthErrorDescription, undefined);

  const missingHeaderLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(missingHeaderLog.oauthError, "invalid_token");
  assert.equal(missingHeaderLog.oauthErrorDescription, "Missing Authorization header");

  const malformedHeaderLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${badHeaderProbe}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(malformedHeaderLog.oauthError, "invalid_token");
  assert.match(malformedHeaderLog.oauthErrorDescription ?? "", /Invalid Authorization header format/);

  const invalidTokenLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${invalidBearerProbe}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(invalidTokenLog.oauthError, "invalid_token");
  assert.equal(invalidTokenLog.oauthErrorDescription, "Invalid access token");

  const expiredTokenLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${expiredBearerProbe}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(expiredTokenLog.oauthError, "invalid_token");
  assert.equal(expiredTokenLog.oauthErrorDescription, "Token has expired");

  const insufficientScopeLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${insufficientScopeProbe}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    403,
  );

  assert.equal(insufficientScopeLog.oauthError, "insufficient_scope");
  assert.equal(insufficientScopeLog.oauthErrorDescription, "Insufficient scope");

  const wrongResourceLog = await latestHttpLog(
    () => fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${wrongResourceProbe}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(wrongResourceLog.oauthError, "invalid_oauth_resource");
  assert.equal(wrongResourceLog.oauthErrorDescription, "Access token resource is not allowed");

  const expiredClientSecretLog = await latestHttpLog(
    () => fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: confidential.client_id,
        client_secret: confidential.client_secret!,
        refresh_token: badRefreshProbe,
      }),
      signal: AbortSignal.timeout(5000),
    }),
    400,
  );

  assert.equal(expiredClientSecretLog.oauthError, "invalid_client");
  assert.equal(expiredClientSecretLog.oauthErrorDescription, "Client secret has expired");

  const invalidGrantLog = await latestHttpLog(
    () => fetch(`${baseUrl}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: publicClient.client_id,
        refresh_token: badRefreshProbe,
      }),
      signal: AbortSignal.timeout(5000),
    }),
    400,
  );

  assert.equal(invalidGrantLog.oauthError, "invalid_grant");
  assert.equal(invalidGrantLog.oauthErrorDescription, "Invalid refresh token");

  const uppercaseTokenLog = await latestHttpLog(
    () => fetch(`${baseUrl}/TOKEN`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: publicClient.client_id,
        refresh_token: badRefreshProbe,
      }),
      signal: AbortSignal.timeout(5000),
    }),
    400,
  );

  assert.equal(uppercaseTokenLog.oauthError, "invalid_grant");
  assert.equal(uppercaseTokenLog.oauthErrorDescription, "Invalid refresh token");

  const authorizeHtml401Log = await latestHttpLog(
    () => fetch(`${baseUrl}/authorize`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        response_type: "code",
        client_id: publicClient.client_id,
        redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
        code_challenge: "challenge-value",
        code_challenge_method: "S256",
        scope: "devspace",
        resource: "https://agent.example.com/mcp",
        owner_token: wrongOwnerProbe,
      }),
      signal: AbortSignal.timeout(5000),
    }),
    401,
  );

  assert.equal(authorizeHtml401Log.oauthError, "access_denied");
  assert.equal(authorizeHtml401Log.oauthErrorDescription, "The Owner password was not accepted.");

  const badRegisterLog = await latestHttpLog(
    () => fetch(`${baseUrl}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        redirect_uris: ["https://evil.example.com/callback"],
      }),
      signal: AbortSignal.timeout(5000),
    }),
    400,
  );

  assert.equal(badRegisterLog.oauthError, "invalid_request");
  assert.equal(
    badRegisterLog.oauthErrorDescription,
    "Client redirect_uri is not allowed for this DevSpace server",
  );

  const nonJson403Log = await latestHttpLog(
    () => fetch(`${baseUrl}/web/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Origin: "https://evil.example.com",
      },
      body: new URLSearchParams({ owner_token: wrongOwnerProbe }),
      signal: AbortSignal.timeout(5000),
    }),
    403,
  );

  assert.equal(nonJson403Log.oauthErrorDescription, "Cross-origin login is not allowed.");

  // Ensure none of the probe secrets or real credentials ever appeared in any log line.
  const allLogs = capturedLines.join("\n");

  for (const secret of [
    invalidBearerProbe,
    expiredBearerProbe,
    badHeaderProbe,
    insufficientScopeProbe,
    wrongResourceProbe,
    badRefreshProbe,
    wrongOwnerProbe,
    confidential.client_secret,
    config.oauth.ownerToken,
  ]) {
    assert.equal(allLogs.includes(secret), false, `log output leaked secret value`);
  }
});
