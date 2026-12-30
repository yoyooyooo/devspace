import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { request as httpRequest } from "node:http";
import { readFileSync } from "node:fs";
import {
  access,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import express from "express";
import { loadConfig } from "./config.js";
import { redactEphemeralFilePath } from "./ephemeral-files.js";
import {
  createEphemeralUploadRouter,
  EPHEMERAL_UPLOADS_PATH,
  EphemeralUploadRegistry,
} from "./ephemeral-uploads.js";
import { isJsonString, isObjectValue, type JsonObject } from "./json-value.js";
import { redactSecretText } from "./secret-redaction.js";
import { shutdownHttpServer } from "./server-shutdown.js";
import { configureHttpServer, createServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";
import { listTurnToolCalls, listWorkspaceTurns } from "./workspace-activity.js";
import { WorkspaceActivityStore } from "./workspace-activity-store.js";
import { SqliteWorkspaceStore } from "./workspace-store.js";
import { WorkspaceRegistry } from "./workspaces.js";

const execFileAsync = promisify(execFile);
const require = createRequire(import.meta.url);
const packageJsonPath = fileURLToPath(new URL("../package.json", import.meta.url));
const repoRoot = dirname(packageJsonPath);

// SAFETY: package.json declares bin.devspace string entrypoint.
const packageJson = JSON.parse(readFileSync(packageJsonPath, "utf8")) as {
  bin: { devspace: string };
};

const cliPath = join(repoRoot, packageJson.bin.devspace);
const tscPath = require.resolve("typescript/bin/tsc");

const SAMPLE_JPEG = Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]),
  Buffer.alloc(4096, 0xa5),
  Buffer.from([0xff, 0xd9]),
]);

test("redaction masks ephemeral upload tokens in paths and secret text", () => {
  assert.equal(
    redactEphemeralFilePath("/ephemeral-uploads/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde/cat.jpg"),
    "/ephemeral-uploads/[REDACTED]/cat.jpg",
  );
  assert.equal(
    redactEphemeralFilePath("/EPHEMERAL-UPLOADS/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde"),
    "/EPHEMERAL-UPLOADS/[REDACTED]",
  );
  assert.equal(
    redactSecretText("https://devspace.example.test/ephemeral-uploads/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde/cat.jpg"),
    "https://devspace.example.test/ephemeral-uploads/[redacted]/cat.jpg",
  );
});

test("ephemeral upload router enforces single-use, TTL, size caps, mid-stream abort safety, overwrite policy, and symlink containment", async (t) => {
  const rawRoot = await mkdtemp(join(tmpdir(), "devspace-ephemeral-upload-router-"));
  const outsideDir = await mkdtemp(join(tmpdir(), "devspace-ephemeral-upload-outside-"));
  const canonicalRoot = await realpath(rawRoot);

  const config = loadConfig(writeTestDevspaceConfig(join(canonicalRoot, ".config"), {
    server: {
      port: 1,
      publicBaseUrl: "https://devspace.example.test",
    },
    logging: { level: "silent" },
    workspaces: {
      allowedRoots: [canonicalRoot],
      worktreeRoot: join(canonicalRoot, ".worktrees"),
    },
    storage: { stateDir: join(canonicalRoot, ".state") },
  }));

  const store = new SqliteWorkspaceStore(config.stateDir);
  const workspaces = new WorkspaceRegistry(config, store);
  const opened = await workspaces.openWorkspace({ path: canonicalRoot });
  const workspaceId = opened.workspace.id;

  let currentNow = 2_000_000;

  const registry = new EphemeralUploadRegistry({
    publicBaseUrl: "https://devspace.example.test",
    now: () => currentNow,
    ttlMs: 90_000,
    maxEntries: 2,
    maxFileBytes: 8_192,
  });

  const app = express();
  app.use(EPHEMERAL_UPLOADS_PATH, createEphemeralUploadRouter({
    registry,
    config,
    workspaces,
  }));

  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));

  t.after(async () => {
    await shutdownHttpServer(server, async () => {
      registry.clear();
      store.close();
    });
    await rm(canonicalRoot, { recursive: true, force: true });
    await rm(outsideDir, { recursive: true, force: true });
  });

  const address = server.address();
  assert.ok(address && isObjectValue(address));
  // SAFETY: Node TCP AddressInfo exposes numeric port after binding to 127.0.0.1.
  const port = (address as { port: number }).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  // 1. Single-use atomic upload with nested directory creation and SHA-256 verification.
  const first = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/cat.jpg",
    fileNameHint: "cat.jpg",
    overwrite: false,
  });

  assert.ok(first);
  const putPath = `${EPHEMERAL_UPLOADS_PATH}/${first.token}/${first.fileName}`;

  const putRes = await fetch(`${baseUrl}${putPath}`, {
    method: "PUT",
    body: SAMPLE_JPEG,
  });

  assert.equal(putRes.status, 201);

  // SAFETY: 201 response returns JSON upload receipt.
  const receipt = (await putRes.json()) as {
    ok: boolean;
    path: string;
    size: number;
    sha256: string;
  };

  const expectedSha = `sha256:${createHash("sha256").update(SAMPLE_JPEG).digest("hex")}`;
  assert.equal(receipt.ok, true);
  assert.equal(receipt.path, "downloads/cat.jpg");
  assert.equal(receipt.size, SAMPLE_JPEG.length);
  assert.equal(receipt.sha256, expectedSha);
  assert.deepEqual(await readFile(join(canonicalRoot, "downloads", "cat.jpg")), SAMPLE_JPEG);

  // Replay of single-use token must return 404.
  const replayRes = await fetch(`${baseUrl}${putPath}`, {
    method: "PUT",
    body: SAMPLE_JPEG,
  });

  assert.equal(replayRes.status, 404);

  // 2. Exclusive destination conflict (overwrite: false) returns 409 and preserves original file.
  const conflictTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/cat.jpg",
    fileNameHint: "cat.jpg",
    overwrite: false,
  });

  assert.ok(conflictTicket);

  const conflictRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${conflictTicket.token}/${conflictTicket.fileName}`,
    {
      method: "PUT",
      body: Buffer.from("should-not-overwrite"),
    },
  );

  assert.equal(conflictRes.status, 409);
  assert.deepEqual(await readFile(join(canonicalRoot, "downloads", "cat.jpg")), SAMPLE_JPEG);

  // 3. Explicit overwrite: true replaces regular file atomically, but refuses to replace a directory or symlink.
  const replacementBytes = Buffer.from("updated-cat-bytes");

  const overwriteTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/cat.jpg",
    fileNameHint: "cat.jpg",
    overwrite: true,
  });

  assert.ok(overwriteTicket);

  const overwriteRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${overwriteTicket.token}/${overwriteTicket.fileName}`,
    {
      method: "PUT",
      body: replacementBytes,
    },
  );

  assert.equal(overwriteRes.status, 201);
  assert.deepEqual(await readFile(join(canonicalRoot, "downloads", "cat.jpg")), replacementBytes);

  await mkdir(join(canonicalRoot, "downloads", "subdir"));

  const dirOverwriteTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/subdir",
    fileNameHint: "subdir",
    overwrite: true,
  });

  assert.ok(dirOverwriteTicket);

  const dirOverwriteRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${dirOverwriteTicket.token}/${dirOverwriteTicket.fileName}`,
    {
      method: "PUT",
      body: replacementBytes,
    },
  );

  assert.equal(dirOverwriteRes.status, 409);

  if (process.platform !== "win32") {
    const secretOutside = join(outsideDir, "outside-target.txt");
    await writeFile(secretOutside, "do-not-touch");
    await symlink(secretOutside, join(canonicalRoot, "downloads", "escape-link.txt"));

    const linkOverwriteTicket = registry.mint({
      workspaceId,
      workspaceRoot: canonicalRoot,
      allowedRoot: canonicalRoot,
      destinationPath: "downloads/escape-link.txt",
      fileNameHint: "escape-link.txt",
      overwrite: true,
    });

    assert.ok(linkOverwriteTicket);

    const linkOverwriteRes = await fetch(
      `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${linkOverwriteTicket.token}/${linkOverwriteTicket.fileName}`,
      {
        method: "PUT",
        body: Buffer.from("attempted-escape"),
      },
    );

    assert.equal(linkOverwriteRes.status, 409);
    assert.equal(await readFile(secretOutside, "utf8"), "do-not-touch");
  }

  // 4. Empty upload (0 bytes) returns 400 and leaves no file.
  const emptyTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/empty.bin",
    fileNameHint: "empty.bin",
    overwrite: false,
  });

  assert.ok(emptyTicket);

  const emptyRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${emptyTicket.token}/${emptyTicket.fileName}`,
    { method: "PUT", body: Buffer.alloc(0) },
  );

  assert.equal(emptyRes.status, 400);
  await assert.rejects(access(join(canonicalRoot, "downloads", "empty.bin")));

  // 5. Oversized payload returns 413 and cleans up partial files.
  const hugeTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/huge.bin",
    fileNameHint: "huge.bin",
    overwrite: false,
  });

  assert.ok(hugeTicket);

  const hugeRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${hugeTicket.token}/${hugeTicket.fileName}`,
    { method: "PUT", body: Buffer.alloc(12_000, 0x42) },
  );

  assert.equal(hugeRes.status, 413);
  await assert.rejects(access(join(canonicalRoot, "downloads", "huge.bin")));

  // 6. Mid-stream TCP abort never publishes a truncated file or leaves a .partial behind.
  const abortTicket = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/aborted.bin",
    fileNameHint: "aborted.bin",
    overwrite: false,
  });

  assert.ok(abortTicket);
  await new Promise<void>((resolve) => {
    const req = httpRequest({
      host: "127.0.0.1",
      port,
      method: "PUT",
      path: `${EPHEMERAL_UPLOADS_PATH}/${abortTicket.token}/${abortTicket.fileName}`,
      headers: {
        "content-length": "4096",
      },
    });

    req.on("error", () => resolve());
    req.write(Buffer.alloc(512, 0x33), () => {
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 30);
    });
  });

  await new Promise((resolve) => setTimeout(resolve, 60));
  await assert.rejects(access(join(canonicalRoot, "downloads", "aborted.bin")));

  const leftoverPartials = (await readdir(join(canonicalRoot, "downloads")))
    .filter((entry) => entry.startsWith(".devspace-download-"));

  assert.deepEqual(leftoverPartials, []);

  // 7. Capacity eviction (maxEntries = 2) and TTL expiration.
  const dotOnly = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/...猫",
    fileNameHint: "...猫",
    overwrite: false,
  });

  assert.ok(dotOnly);
  assert.equal(dotOnly.fileName, "upload");
  registry.clear();

  const oldest = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/1.bin",
    fileNameHint: "1.bin",
    overwrite: false,
  });

  const middle = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/2.bin",
    fileNameHint: "2.bin",
    overwrite: false,
  });

  const newest = registry.mint({
    workspaceId,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: "downloads/3.bin",
    fileNameHint: "3.bin",
    overwrite: false,
  });

  assert.ok(oldest && middle && newest);

  const evictedRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${oldest.token}/${oldest.fileName}`,
    { method: "PUT", body: Buffer.from("evicted") },
  );

  assert.equal(evictedRes.status, 404);

  currentNow += 91_000;

  const expiredRes = await fetch(
    `${baseUrl}${EPHEMERAL_UPLOADS_PATH}/${newest.token}/${newest.fileName}`,
    { method: "PUT", body: Buffer.from("expired") },
  );

  assert.equal(expiredRes.status, 404);
});

test("MCP prepare_upload and CLI prepare-upload stream Unicode-named images and >100KB JSON payloads without express.json interception", async (t) => {
  const {
    root,
    configDir,
    stateDir,
    localBaseUrl,
    env,
    issueToken,
  } = await startTestMcpHttpServer(t, "https://devspace.example.test");

  const geminiToken = await issueToken("Gemini");

  const listedTools = await listMcpTools(localBaseUrl, geminiToken);
  const prepareUploadTool = listedTools.find((tool) => tool.name === "prepare_upload");
  assert.ok(prepareUploadTool, "prepare_upload must be registered on remote HTTPS publicBaseUrl");
  assert.match(prepareUploadTool.description ?? "", /retriever:expand_tools/);

  const openResult = await callMcp(localBaseUrl, geminiToken, "open_workspace", {
    path: root,
  });

  const workspaceId = openResult.structuredContent.workspace_id;
  assert.ok(isJsonString(workspaceId));

  // 1. Mint upload URL for a UTF-8 filename via MCP prepare_upload and upload binary JPEG.
  const minted = await callMcp(localBaseUrl, geminiToken, "prepare_upload", {
    workspace_id: workspaceId,
    path: "downloads/威武的金渐层.jpg",
  });

  const uploadUrl = minted.structuredContent.upload_url;
  assert.ok(isJsonString(uploadUrl));
  const urlMatch = /^https:\/\/devspace\.example\.test(\/ephemeral-uploads\/[A-Za-z0-9_-]{43}\/upload\.jpg)$/.exec(uploadUrl);
  assert.ok(urlMatch, `Expected ASCII capability URL, received: ${uploadUrl}`);

  const putImg = await fetch(`${localBaseUrl}${urlMatch[1]}`, {
    method: "PUT",
    headers: { "content-type": "image/jpeg" },
    body: SAMPLE_JPEG,
  });

  assert.equal(putImg.status, 201);
  assert.deepEqual(await readFile(join(root, "downloads", "威武的金渐层.jpg")), SAMPLE_JPEG);

  // 2. Upload a 256 KiB JSON file with Content-Type: application/json (exceeds express.json() default 100 KB limit).
  const largeJsonBytes = Buffer.from(
    JSON.stringify({ items: Array.from({ length: 6_000 }, (_, i) => ({ id: i, tag: "golden-shaded-cat" })) }),
    "utf8",
  );

  assert.ok(largeJsonBytes.length > 200 * 1024);

  const mintedJson = await callMcp(localBaseUrl, geminiToken, "prepare_upload", {
    workspace_id: workspaceId,
    path: "downloads/large-dataset.json",
  });

  const jsonUploadUrl = String(mintedJson.structuredContent.upload_url);
  const jsonPathMatch = /^https:\/\/devspace\.example\.test(\/ephemeral-uploads\/[A-Za-z0-9_-]{43}\/large-dataset\.json)$/.exec(jsonUploadUrl);
  assert.ok(jsonPathMatch);

  const putJson = await fetch(`${localBaseUrl}${jsonPathMatch[1]}`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: largeJsonBytes,
  });

  assert.equal(putJson.status, 201);
  assert.deepEqual(await readFile(join(root, "downloads", "large-dataset.json")), largeJsonBytes);

  // 3. Unauthenticated or spoofed X-Forwarded-For requests to POST /_mint return 404.
  const spoofedMint = await fetch(`${localBaseUrl}${EPHEMERAL_UPLOADS_PATH}/_mint`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-forwarded-for": "127.0.0.1",
      authorization: "Bearer invalid-token",
    },
    body: JSON.stringify({ workspace_id: workspaceId, path: "downloads/nope.bin" }),
  });

  assert.equal(spoofedMint.status, 404);

  // 4. Local CLI `devspace prepare-upload` mints a ticket via 0600 runtime-control.json.
  await execFileAsync(process.execPath, [tscPath, "-p", join(repoRoot, "tsconfig.build.json")], {
    cwd: repoRoot,
  });

  const cliOut = await execFileAsync(
    process.execPath,
    [cliPath, "prepare-upload", "downloads/威武的金渐层.jpg", "--overwrite", "--json"],
    {
      cwd: root,
      env: {
        ...process.env,
        ...env,
        DEVSPACE_CONFIG_DIR: configDir,
        DEVSPACE_WORKSPACE_ID: workspaceId,
        DEVSPACE_WORKSPACE_ROOT: root,
      },
      encoding: "utf8",
    },
  );

  // SAFETY: CLI --json emits structured mint receipt object.
  const cliMinted = JSON.parse(cliOut.stdout) as { upload_url: string; overwrite: boolean };
  assert.equal(cliMinted.overwrite, true);
  const cliPathMatch = /^https:\/\/devspace\.example\.test(\/ephemeral-uploads\/[A-Za-z0-9_-]{43}\/upload\.jpg)$/.exec(cliMinted.upload_url);
  assert.ok(cliPathMatch);

  const updatedCat = Buffer.from("cli-overwritten-cat");

  const cliPut = await fetch(`${localBaseUrl}${cliPathMatch[1]}`, {
    method: "PUT",
    body: updatedCat,
  });

  assert.equal(cliPut.status, 201);
  assert.deepEqual(await readFile(join(root, "downloads", "威武的金渐层.jpg")), updatedCat);

  // 5. Verify WorkspaceActivityJournal redacted all upload capability tokens before persisting to SQLite.
  const activityStore = new WorkspaceActivityStore(stateDir, 20);

  try {
    const turns = listWorkspaceTurns(activityStore, workspaceId);
    assert.ok(turns && turns.length > 0);
    const calls = listTurnToolCalls(activityStore, workspaceId, turns[0]!.sequence);
    const serializedCalls = JSON.stringify(calls);
    assert.match(serializedCalls, /\/ephemeral-uploads\/\[redacted\]\/upload\.jpg/);
  } finally {
    activityStore.close();
  }
});

test("MCP omits prepare_upload when publicBaseUrl is loopback", async (t) => {
  const { localBaseUrl, issueToken } = await startTestMcpHttpServer(
    t,
    "http://127.0.0.1:7676",
  );

  const token = await issueToken("Gemini");
  const listedTools = await listMcpTools(localBaseUrl, token);
  assert.equal(listedTools.some((tool) => tool.name === "prepare_upload"), false);
});

interface TestMcpServer {
  root: string;
  configDir: string;
  stateDir: string;
  localBaseUrl: string;
  env: NodeJS.ProcessEnv;
  issueToken: (clientName: string) => Promise<string>;
}

async function startTestMcpHttpServer(
  t: TestContext,
  publicBaseUrl: string,
): Promise<TestMcpServer> {
  const root = await mkdtemp(join(tmpdir(), "devspace-ephemeral-upload-mcp-"));
  const configDir = join(root, ".config");
  const stateDir = join(root, ".state");
  const ownerToken = "test-owner-token-that-is-long-enough";

  const env = writeTestDevspaceConfig(configDir, {
    server: {
      port: 1,
      publicBaseUrl,
    },
    logging: {
      level: "silent",
    },
    workspaces: {
      allowedRoots: [root],
      worktreeRoot: join(root, ".worktrees"),
    },
    storage: { stateDir },
  });

  const config = loadConfig(env);
  const running = createServer(config, { incomingArtifactAdapters: [] });
  const httpServer = running.app.listen(0, "127.0.0.1");
  running.attachRuntimeControl(httpServer);
  await new Promise<void>((resolve) => httpServer.once("listening", resolve));
  configureHttpServer(httpServer);

  t.after(async () => {
    await shutdownHttpServer(httpServer, running.close);
    await rm(root, { recursive: true, force: true });
  });

  const address = httpServer.address();
  assert.ok(address && isObjectValue(address));
  // SAFETY: Node TCP AddressInfo exposes numeric port after binding to 127.0.0.1.
  const port = (address as { port: number }).port;
  const localBaseUrl = `http://127.0.0.1:${port}`;

  return {
    root,
    configDir,
    stateDir,
    localBaseUrl,
    env,
    issueToken: (clientName: string) =>
      issueOAuthToken(localBaseUrl, config.publicBaseUrl, ownerToken, clientName),
  };
}

async function issueOAuthToken(
  localBaseUrl: string,
  publicBaseUrl: string,
  ownerToken: string,
  clientName: string,
): Promise<string> {
  const redirectUri = "http://127.0.0.1/callback";
  const resource = new URL("/mcp", publicBaseUrl).href;
  const verifier = "devspace-ephemeral-uploads-test-verifier-0123456789";
  const challenge = createHash("sha256").update(verifier).digest("base64url");

  const reg = await fetch(`${localBaseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: clientName,
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    }),
  });

  assert.equal(reg.status, 201);
  // SAFETY: OAuth registration endpoint returns a JSON object containing client_id.
  const client = (await reg.json()) as { client_id: string };

  const auth = await fetch(`${localBaseUrl}/authorize`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "devspace",
      resource,
      state: "ephemeral-upload-test",
      owner_token: ownerToken,
    }),
    redirect: "manual",
  });

  assert.equal(auth.status, 302);
  const code = new URL(auth.headers.get("location")!).searchParams.get("code")!;

  const tokenRes = await fetch(`${localBaseUrl}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: client.client_id,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      resource,
    }),
  });

  assert.equal(tokenRes.status, 200);
  // SAFETY: OAuth token endpoint returns a JSON object containing access_token.
  const payload = (await tokenRes.json()) as { access_token: string };

  return payload.access_token;
}

interface McpToolResult {
  content: Array<{ type: string; text?: string }>;
  structuredContent: JsonObject;
}

async function listMcpTools(
  localBaseUrl: string,
  accessToken: string,
): Promise<Array<{ name: string; description?: string }>> {
  const res = await fetch(`${localBaseUrl}/mcp`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      "mcp-method": "tools/list",
      "mcp-protocol-version": "2026-07-28",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: "list-tools",
      method: "tools/list",
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": {
            name: "Gemini",
            version: "1.0.0",
          },
        },
      },
    }),
  });

  assert.equal(res.status, 200);

  // SAFETY: JSON-RPC tools/list returns result.tools array.
  const body = (await res.json()) as {
    result: { tools: Array<{ name: string; description?: string }> };
  };

  return body.result.tools;
}

async function callMcp(
  localBaseUrl: string,
  accessToken: string,
  toolName: string,
  toolArgs: JsonObject,
): Promise<McpToolResult> {
  const res = await fetch(`${localBaseUrl}/mcp`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      "mcp-method": "tools/call",
      "mcp-name": toolName,
      "mcp-protocol-version": "2026-07-28",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: toolName,
        arguments: toolArgs,
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": {
            name: "Gemini",
            version: "1.0.0",
          },
        },
      },
    }),
  });

  assert.equal(res.status, 200);
  // SAFETY: JSON-RPC tools/call response returns result with content and structuredContent.
  const body = (await res.json()) as { result: McpToolResult };

  return body.result;
}
