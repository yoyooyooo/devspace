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
  assert.equal(isOAuthEndpointPath("/Register"), true);
  assert.equal(isOAuthEndpointPath("/authorize"), true);
  assert.equal(isOAuthEndpointPath("/Authorize/"), true);
  assert.equal(isOAuthEndpointPath("/token"), true);
  assert.equal(isOAuthEndpointPath("/TOKEN"), true);
  assert.equal(isOAuthEndpointPath("/revoke"), true);
  assert.equal(isOAuthEndpointPath("/Revoke"), true);
  assert.equal(isOAuthEndpointPath("/token///"), true);
  assert.equal(isOAuthEndpointPath("/"), false);
  assert.equal(isOAuthEndpointPath("///"), false);
  assert.equal(isOAuthEndpointPath("/mcp"), false);
  assert.equal(isOAuthEndpointPath("/MCP"), false);

  const slashPath = `${"/".repeat(100_000)}a`;
  const slashStartedAt = performance.now();
  assert.equal(isOAuthEndpointPath(slashPath), false);
  const slashElapsedMs = performance.now() - slashStartedAt;
  assert.ok(
    slashElapsedMs < 50,
    `expected linear-time OAuth path check (<50ms), took ${slashElapsedMs.toFixed(2)}ms`,
  );

  assert.equal(isOAuthEndpointPath(`/token${"/".repeat(100_000)}`), true);

  assert.equal(shouldLogOAuthError("/mcp", 401), true);
  assert.equal(shouldLogOAuthError("/mcp", 403), true);
  assert.equal(shouldLogOAuthError("/mcp", 400), false);
  assert.equal(shouldLogOAuthError("/mcp", 200), false);
  assert.equal(shouldLogOAuthError("/token", 400), true);
  assert.equal(shouldLogOAuthError("/TOKEN", 400), true);
  assert.equal(shouldLogOAuthError("/register", 429), true);
  assert.equal(shouldLogOAuthError("/Register", 429), true);
  assert.equal(shouldLogOAuthError("/revoke", 500), true);
  assert.equal(shouldLogOAuthError("/Revoke", 500), true);
  assert.equal(shouldLogOAuthError("/Authorize", 400), true);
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

  // Valid JSON without error/message fields must not fall back to raw body logging.
  assert.equal(
    extractErrorFromSendBody('{"ok":false,"detail":"opaque","client_secret":"s1"}', "application/json; charset=utf-8"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody('{"ok":false,"detail":"opaque"}'),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody('["opaque"]', "application/problem+json"),
    undefined,
  );

  // Malformed or oversized truncated JSON bodies must not leak raw prefixes.
  assert.equal(
    extractErrorFromSendBody('{"broken":', "application/problem+json"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody('{"client_secret":"short123'),
    undefined,
  );

  // Oversized Buffers are skipped uniformly across content types (matching oversized strings).
  const oversizedJsonBuffer = Buffer.from(
    JSON.stringify({ ok: false, padding: "x".repeat(3000) }),
    "utf8",
  );

  assert.equal(
    extractErrorFromSendBody(oversizedJsonBuffer, "application/json"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody(oversizedJsonBuffer, "application/problem+json"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody(oversizedJsonBuffer),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody(Buffer.from("x".repeat(2049), "utf8"), "text/plain; charset=utf-8"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody(Buffer.from("x".repeat(2049), "utf8")),
    undefined,
  );
  assert.deepEqual(
    extractErrorFromSendBody(Buffer.from("x".repeat(2048), "utf8"), "text/plain; charset=utf-8"),
    { description: "x".repeat(2048) },
  );

  // Oversized string responses are skipped to cap CPU and avoid truncation hazards.
  assert.equal(
    extractErrorFromSendBody("x".repeat(8193), "text/plain; charset=utf-8"),
    undefined,
  );
  assert.equal(
    extractErrorFromSendBody(
      JSON.stringify({ error: "invalid_request", error_description: "x".repeat(8200) }),
      "application/json",
    ),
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
    sanitizeOAuthErrorDescription("Authorization: Basic authentication failed"),
    "Authorization: [REDACTED] failed",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"authorization\\":\\"Bearer short_tok_123\\",\\"ok\\":false}'),
    '{\\"authorization\\":\\"[REDACTED]\\",\\"ok\\":false}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"authorization\\":\\"Bearer abc\\\\def123\\",\\"ok\\":false}'),
    '{\\"authorization\\":\\"[REDACTED]\\",\\"ok\\":false}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Authorization: Bearer "short_tok_123" failed'),
    "Authorization: [REDACTED] failed",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Rejected Bearer "short_tok_123" for /mcp'),
    "Rejected Bearer [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Rejected Bearer \\"short_tok_123\\" for /mcp'),
    "Rejected Bearer [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Rejected Bearer "unclosed_tok_123'),
    "Rejected Bearer [REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Bearer \\short_secret for /mcp"),
    "Rejected Bearer [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Bearer abc\\def123 for /mcp"),
    "Rejected Bearer [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"error\\":\\"Rejected Bearer abc\\\\def123\\"}'),
    '{\\"error\\":\\"Rejected Bearer [REDACTED]\\"}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Basic dXNlcjpwYXNz for /mcp"),
    "Rejected Basic [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"error\\":\\"Rejected Basic dXNlcjpzZWNyZXQ=\\"}'),
    '{\\"error\\":\\"Rejected Basic [REDACTED]\\"}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Basic YWRtaW46cGFzcw== for /mcp"),
    "Rejected Basic [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Basic "short_tok"'),
    "Basic [REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Basic idToken="short_tok_123"'),
    "Basic idToken=[REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Rejected Basic "dXNlcjpwYXNz" for /mcp'),
    "Rejected Basic [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Basic \\short_secret for /mcp"),
    "Rejected Basic [REDACTED] for /mcp",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Rejected Basic abc\\def123 for /mcp"),
    "Rejected Basic [REDACTED] for /mcp",
  );

  // Ordinary English prose after standalone "Basic" and WWW-Authenticate params are preserved.
  assert.equal(
    sanitizeOAuthErrorDescription("Basic authentication is not supported"),
    "Basic authentication is not supported",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Basic auth failed"),
    "Basic auth failed",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Basic credentials required"),
    "Basic credentials required",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Basic scheme header error in Basic mode"),
    "Basic scheme header error in Basic mode",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('Basic realm="devspace"'),
    'Basic realm="devspace"',
  );

  assert.equal(
    sanitizeOAuthErrorDescription("Invalid client_secret=supersecret123&code=abc987"),
    "Invalid client_secret=[REDACTED]&code=[REDACTED]",
  );

  // Escaped quotes, unclosed quotes, and camelCase / short secret keys are redacted.
  assert.equal(
    sanitizeOAuthErrorDescription('{\\"password\\":\\"shortdummy\\"}'),
    '{\\"password\\":[REDACTED]}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"client_secret\\":\\"short_sec_123\\",\\"error\\":\\"invalid_client\\"}'),
    '{\\"client_secret\\":[REDACTED],\\"error\\":\\"invalid_client\\"}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"clientSecret\\":\\"sec\\\\\\"inner\\",\\"ok\\":false}'),
    '{\\"clientSecret\\":[REDACTED],\\"ok\\":false}',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('client_secret="unclosed secret value'),
    "client_secret=[REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription("refreshToken='unclosed single value"),
    "refreshToken=[REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('{\\"accessToken\\":\\"truncated_tok_123'),
    '{\\"accessToken\\":[REDACTED]',
  );

  assert.equal(
    sanitizeOAuthErrorDescription('code="unclosed_code_123'),
    "code=[REDACTED]",
  );

  assert.equal(
    sanitizeOAuthErrorDescription('\\"code\\"=\\"abc987\\" and code=\\"xyz123\\"'),
    '\\"code\\"=[REDACTED] and code=[REDACTED]',
  );

  assert.equal(
    sanitizeOAuthErrorDescription(
      "ownerToken=ow1 apiKey=ak1 api_key=ak2 authorizationCode=ac1 codeVerifier=cv1 idToken=id1",
    ),
    "ownerToken=[REDACTED] apiKey=[REDACTED] api_key=[REDACTED] authorizationCode=[REDACTED] codeVerifier=[REDACTED] idToken=[REDACTED]",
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

test("sanitizeOAuthErrorDescription handles 100KB adversarial inputs in linear time", () => {
  // Warm up JIT and regex compilation before timing.
  sanitizeOAuthErrorDescription('client_secret="warmup" Bearer "tok"');

  const payloads = [
    `client_secret="${'\\"'.repeat(50_000)}`,
    `{\\"clientSecret\\":\\"${"\\".repeat(100_000)}`,
    `client_secret="${"a".repeat(100_000)}\\`,
    `Authorization: Bearer "${'\\"'.repeat(50_000)}`,
    `Authorization: Bearer ${"\\".repeat(100_000)}"`,
    `Bearer "${'\\"'.repeat(50_000)}`,
    `Bearer ${"\\".repeat(100_000)}`,
    `Bearer ${"\\".repeat(100_000)}"`,
    `Basic ${"\\".repeat(100_000)}`,
    `code="${"x".repeat(100_000)}`,
  ];

  for (const payload of payloads) {
    const startedAt = performance.now();
    const result = sanitizeOAuthErrorDescription(payload);
    const elapsedMs = performance.now() - startedAt;

    assert.ok(result);
    assert.ok(result.includes("[REDACTED]"), result);
    assert.ok(elapsedMs < 50, `expected linear-time redaction (<50ms), took ${elapsedMs.toFixed(2)}ms`);
  }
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
