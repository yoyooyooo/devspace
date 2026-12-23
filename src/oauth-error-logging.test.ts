import assert from "node:assert/strict";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import test from "node:test";
import express from "express";
import {
  attachOAuthErrorObserver,
  extractErrorFromJsonBody,
  extractErrorFromSendBody,
  extractErrorFromWwwAuthenticate,
  isOAuthEndpointPath,
  sanitizeOAuthErrorDescription,
  shouldLogOAuthError,
  type OAuthErrorLogFields,
} from "./oauth-error-logging.js";

test("shouldLogOAuthError matches 401/403 everywhere and >=400 on OAuth endpoints", () => {
  assert.equal(isOAuthEndpointPath("/register"), true);
  assert.equal(isOAuthEndpointPath("/register/"), true);
  assert.equal(isOAuthEndpointPath("/authorize"), true);
  assert.equal(isOAuthEndpointPath("/token"), true);
  assert.equal(isOAuthEndpointPath("/revoke"), true);
  assert.equal(isOAuthEndpointPath("/mcp"), false);

  assert.equal(shouldLogOAuthError("/mcp", 401), true);
  assert.equal(shouldLogOAuthError("/mcp", 403), true);
  assert.equal(shouldLogOAuthError("/mcp", 400), false);
  assert.equal(shouldLogOAuthError("/mcp", 200), false);
  assert.equal(shouldLogOAuthError("/token", 400), true);
  assert.equal(shouldLogOAuthError("/register", 429), true);
  assert.equal(shouldLogOAuthError("/revoke", 500), true);
  assert.equal(shouldLogOAuthError("/token", 200), false);
  assert.equal(shouldLogOAuthError("/authorize", 302), false);
});

test("extractErrorFromWwwAuthenticate parses quoted, unquoted, escaped, and array headers", () => {
  assert.deepEqual(
    extractErrorFromWwwAuthenticate(
      'Bearer error="invalid_token", error_description="Invalid Authorization header format, expected \'Bearer TOKEN\'", scope="devspace"',
    ),
    {
      error: "invalid_token",
      description: "Invalid Authorization header format, expected 'Bearer TOKEN'",
    },
  );

  assert.deepEqual(
    extractErrorFromWwwAuthenticate(
      'Bearer error=insufficient_scope,error_description="Scope \\"admin\\" required"',
    ),
    {
      error: "insufficient_scope",
      description: 'Scope "admin" required',
    },
  );

  assert.deepEqual(
    extractErrorFromWwwAuthenticate([
      'Basic realm="devspace"',
      'Bearer error="invalid_token", error_description="Token has expired"',
    ]),
    {
      error: "invalid_token",
      description: "Token has expired",
    },
  );

  assert.equal(extractErrorFromWwwAuthenticate('Bearer realm="devspace"'), undefined);
});

test("extractErrorFromJsonBody and extractErrorFromSendBody handle OAuth, JSON-RPC, plain text, and HTML", () => {
  assert.deepEqual(
    extractErrorFromJsonBody({ error: "invalid_client", error_description: "Client secret has expired" }),
    { error: "invalid_client", description: "Client secret has expired" },
  );

  assert.deepEqual(
    extractErrorFromJsonBody({ jsonrpc: "2.0", error: { code: -32001, message: "Unauthorized" }, id: null }),
    { error: "jsonrpc_-32001", description: "Unauthorized" },
  );

  assert.deepEqual(
    extractErrorFromJsonBody({ error: "Sign in to view workspaces." }),
    { description: "Sign in to view workspaces." },
  );

  assert.deepEqual(
    extractErrorFromSendBody(
      Buffer.from('{"error":"invalid_grant","error_description":"Invalid refresh token"}'),
      "application/json; charset=utf-8",
    ),
    { error: "invalid_grant", description: "Invalid refresh token" },
  );

  assert.deepEqual(
    extractErrorFromSendBody("Cross-origin login is not allowed.", "text/plain; charset=utf-8"),
    { description: "Cross-origin login is not allowed." },
  );

  assert.equal(
    extractErrorFromSendBody("<!doctype html><html><body>Unauthorized</body></html>", "text/html; charset=utf-8"),
    undefined,
  );
});

test("sanitizeOAuthErrorDescription strips control chars, redacts secrets, keeps safe messages, and bounds length", () => {
  assert.equal(
    sanitizeOAuthErrorDescription("Invalid Authorization header format, expected 'Bearer TOKEN'"),
    "Invalid Authorization header format, expected 'Bearer TOKEN'",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Missing Authorization header\r\n{\"injected\":true}\t"),
    'Missing Authorization header {"injected":true}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Bearer ds_secret_probe_token_1234567890abcdef for /mcp"),
    "Rejected Bearer [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Authorization: Basic dXNlcjpwYXNz failed"),
    "Authorization: [REDACTED] failed",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Invalid client_secret=supersecret123&code=abc987"),
    "Invalid client_secret=[REDACTED]&code=[REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Token ds_secret_probe_token_1234567890abcdef rejected"),
    "Token [REDACTED] rejected",
  );

  assert.equal(
    sanitizeOAuthErrorDescription(
      "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c invalid",
    ),
    "JWT [REDACTED] invalid",
  );

  // Standard snake_case and PascalCase OAuth identifiers are preserved.
  assert.equal(
    sanitizeOAuthErrorDescription("InvalidClientMetadataError on token_endpoint_auth_method and client_secret_expires_at"),
    "InvalidClientMetadataError on token_endpoint_auth_method and client_secret_expires_at",
  );

  // Secrets straddling the 160-char boundary must be redacted before truncation.
  const prefix = "Validation failed: ".padEnd(145, "a");
  const probe = "ds_secret_probe_token_1234567890abcdef";
  const sanitized = sanitizeOAuthErrorDescription(`${prefix} ${probe} trailing`);
  assert.ok(sanitized);
  assert.ok(sanitized.length <= 160, `expected <= 160 chars, got ${sanitized.length}`);
  assert.ok(!sanitized.includes("ds_secret_probe"), sanitized);
  assert.ok(!sanitized.includes(probe), sanitized);
  assert.match(sanitized, /\[REDACTED\]|\.\.\.$/);
});

test("attachOAuthErrorObserver preserves Express chaining, res.locals, streaming, and WWW-Authenticate fallbacks", async (t) => {
  const app = express();
  const observed: Array<{ path: string; fields: OAuthErrorLogFields | undefined; localTag: string }> = [];

  app.use((req, res, next) => {
    res.locals.tag = "preserved";
    const resolveError = attachOAuthErrorObserver(res, req.path);

    res.on("finish", () => {
      observed.push({
        path: req.path,
        fields: resolveError(),
        // SAFETY: res.locals.tag was set to a string immediately above.
        localTag: res.locals.tag as string,
      });
    });

    next();
  });

  app.get("/chain-json", (_req, res) => {
    const returned = res.status(401).json({
      error: "invalid_token",
      error_description: "Token has expired",
    });

    assert.equal(returned, res);
  });

  app.get("/www-auth-only", (_req, res) => {
    res
      .set(
        "WWW-Authenticate",
        'Bearer error="invalid_token", error_description="Bearer ds_secret_probe_token_1234567890abcdef rejected"',
      )
      .status(401)
      .end();
  });

  app.get("/empty-401", (_req, res) => {
    res.status(401).end();
  });

  app.get("/stream-200", (_req, res) => {
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    res.write("data: ok\n\n");
    res.end();
  });

  const server = app.listen(0, "127.0.0.1");
  t.after(() => new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));
  await once(server, "listening");
  // SAFETY: Listening TCP server address is an AddressInfo object.
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  for (const path of ["/chain-json", "/www-auth-only", "/empty-401", "/stream-200"]) {
    const response = await fetch(`${baseUrl}${path}`, { signal: AbortSignal.timeout(5000) });
    await response.text();
  }

  assert.deepEqual(observed, [
    {
      path: "/chain-json",
      fields: { oauthError: "invalid_token", oauthErrorDescription: "Token has expired" },
      localTag: "preserved",
    },
    {
      path: "/www-auth-only",
      fields: { oauthError: "invalid_token", oauthErrorDescription: "Bearer [REDACTED] rejected" },
      localTag: "preserved",
    },
    {
      path: "/empty-401",
      fields: { oauthErrorDescription: "Unauthorized" },
      localTag: "preserved",
    },
    {
      path: "/stream-200",
      fields: undefined,
      localTag: "preserved",
    },
  ]);
});
