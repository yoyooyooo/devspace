import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, realpath, rm, symlink, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import express from "express";
import { loadConfig } from "./config.js";
import {
  createEphemeralFileRouter,
  EPHEMERAL_FILES_PATH,
  EphemeralFileRegistry,
  inspectBinaryMediaFile,
  isRemotePublicBaseUrl,
  redactEphemeralFilePath,
} from "./ephemeral-files.js";
import { isJsonString, isObjectValue, type JsonObject } from "./json-value.js";
import { shutdownHttpServer } from "./server-shutdown.js";
import { configureHttpServer, createServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";
import { listTurnToolCalls, listWorkspaceTurns } from "./workspace-activity.js";
import { WorkspaceActivityStore } from "./workspace-activity-store.js";

// Minimal valid 1x1 transparent PNG (67 bytes).
const ONE_BY_ONE_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64",
);

const MINIMAL_PDF = Buffer.from(
  "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
  "ascii",
);

const MINIMAL_WAV = Buffer.concat([
  Buffer.from("RIFF", "ascii"),
  Buffer.from([0x24, 0x00, 0x00, 0x00]),
  Buffer.from("WAVEfmt ", "ascii"),
  Buffer.alloc(24, 0),
]);

const MINIMAL_MP4 = Buffer.concat([
  Buffer.from([0x00, 0x00, 0x00, 0x18]),
  Buffer.from("ftypisom", "ascii"),
  Buffer.alloc(12, 0),
]);

test("isRemotePublicBaseUrl requires HTTPS and rejects loopback or cleartext origins", () => {
  assert.equal(isRemotePublicBaseUrl("https://devspace.timewise.fun"), true);
  assert.equal(isRemotePublicBaseUrl("https://user:pass@devspace.timewise.fun"), false);
  assert.equal(isRemotePublicBaseUrl("http://devspace-mini.example.com:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://127.0.0.1:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://127.0.1.5:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://127.0.1.5:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://localhost:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://localhost.:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://app.localhost:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://app.localhost.:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://[::1]:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://[::1]:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://[::]:7676"), false);
  assert.equal(isRemotePublicBaseUrl("http://0.0.0.0:7676"), false);
  assert.equal(isRemotePublicBaseUrl("https://0.0.0.0:7676"), false);
  assert.equal(isRemotePublicBaseUrl("ftp://devspace.example.com"), false);
  assert.equal(isRemotePublicBaseUrl("not-a-url"), false);
});

test("redactEphemeralFilePath masks capability tokens while keeping asset context", () => {
  assert.equal(
    redactEphemeralFilePath("/ephemeral-files/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde/shot.png"),
    "/ephemeral-files/[REDACTED]/shot.png",
  );
  assert.equal(
    redactEphemeralFilePath("/EPHEMERAL-FILES/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde/shot.png"),
    "/EPHEMERAL-FILES/[REDACTED]/shot.png",
  );
  assert.equal(
    redactEphemeralFilePath("/ephemeral-files/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde"),
    "/ephemeral-files/[REDACTED]",
  );
  assert.equal(
    redactEphemeralFilePath("/subpath/ephemeral-files/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abcde/doc.pdf"),
    "/subpath/ephemeral-files/[REDACTED]/doc.pdf",
  );
  assert.equal(redactEphemeralFilePath("/mcp"), "/mcp");
});

test("inspectBinaryMediaFile classifies images, PDFs, audio, and video without false positives on text", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "devspace-media-inspect-"));
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  const pngPath = join(dir, "shot.png");
  const pdfPath = join(dir, "doc.pdf");
  const wavPath = join(dir, "clip.wav");
  const mp4Path = join(dir, "demo.mp4");
  const svgPath = join(dir, "vector.svg");
  const txtPath = join(dir, "notes.txt");

  await writeFile(pngPath, ONE_BY_ONE_PNG);
  await writeFile(pdfPath, MINIMAL_PDF);
  await writeFile(wavPath, MINIMAL_WAV);
  await writeFile(mp4Path, MINIMAL_MP4);
  await writeFile(svgPath, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>\n');
  await writeFile(txtPath, "BM plain text that starts with BM\n");

  const pngInfo = await inspectBinaryMediaFile(pngPath);
  assert.equal(pngInfo?.kind, "pi-image");
  assert.equal(pngInfo?.mimeType, "image/png");
  assert.equal(pngInfo?.sizeBytes, ONE_BY_ONE_PNG.length);
  assert.ok((pngInfo?.ino ?? 0) > 0);

  const pdfInfo = await inspectBinaryMediaFile(pdfPath);
  assert.equal(pdfInfo?.kind, "binary-media");
  assert.equal(pdfInfo?.mimeType, "application/pdf");
  assert.equal(pdfInfo?.sizeBytes, MINIMAL_PDF.length);

  const wavInfo = await inspectBinaryMediaFile(wavPath);
  assert.equal(wavInfo?.kind, "binary-media");
  assert.equal(wavInfo?.mimeType, "audio/wav");

  const mp4Info = await inspectBinaryMediaFile(mp4Path);
  assert.equal(mp4Info?.kind, "binary-media");
  assert.equal(mp4Info?.mimeType, "video/mp4");

  assert.equal(await inspectBinaryMediaFile(svgPath), undefined);
  assert.equal(await inspectBinaryMediaFile(txtPath), undefined);
});

test("ephemeral file router enforces TTL, read budget, capacity eviction, HEAD idempotency, and TOCTOU symlink containment", async (t) => {
  const rawRoot = await mkdtemp(join(tmpdir(), "devspace-ephemeral-router-"));
  const outsideDir = await mkdtemp(join(tmpdir(), "devspace-ephemeral-outside-"));
  const canonicalRoot = await realpath(rawRoot);

  let currentNow = 1_000_000;

  const registry = new EphemeralFileRegistry({
    publicBaseUrl: "https://devspace.example.test",
    now: () => currentNow,
    ttlMs: 90_000,
    maxReads: 2,
    maxEntries: 2,
  });

  const app = express();
  app.use(EPHEMERAL_FILES_PATH, createEphemeralFileRouter(registry));
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((resolve) => server.once("listening", resolve));

  t.after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(rawRoot, { recursive: true, force: true });
    await rm(outsideDir, { recursive: true, force: true });
  });

  const address = server.address();
  assert.ok(address && isObjectValue(address));
  // SAFETY: Node TCP AddressInfo exposes numeric port after binding to 127.0.0.1.
  const port = (address as { port: number }).port;
  const localOrigin = `http://127.0.0.1:${port}`;

  const firstPath = join(canonicalRoot, "UI 截图 #1.png");
  await writeFile(firstPath, ONE_BY_ONE_PNG);

  const minted = registry.mint({
    absolutePath: firstPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  assert.ok(minted);
  const pathname = new URL(minted.url).pathname;

  // HEAD succeeds without consuming read budget.
  const headRes = await fetch(`${localOrigin}${pathname}`, { method: "HEAD" });
  assert.equal(headRes.status, 200);
  assert.equal(headRes.headers.get("content-type"), "image/png");
  assert.equal(headRes.headers.get("content-length"), String(ONE_BY_ONE_PNG.length));
  assert.equal(headRes.headers.get("cache-control"), "private, no-store, max-age=0");
  assert.equal(headRes.headers.get("x-content-type-options"), "nosniff");

  // Wrong filename under valid token is rejected without leaking file contents.
  const wrongName = await fetch(`${localOrigin}${EPHEMERAL_FILES_PATH}/${minted.token}/spoof.html`);
  assert.equal(wrongName.status, 404);

  // Two GETs succeed and return lossless bytes; third GET returns 404.
  const get1 = await fetch(`${localOrigin}${pathname}`);
  assert.equal(get1.status, 200);
  assert.deepEqual(Buffer.from(await get1.arrayBuffer()), ONE_BY_ONE_PNG);

  const get2 = await fetch(`${localOrigin}${pathname}`);
  assert.equal(get2.status, 200);
  assert.deepEqual(Buffer.from(await get2.arrayBuffer()), ONE_BY_ONE_PNG);

  const get3 = await fetch(`${localOrigin}${pathname}`);
  assert.equal(get3.status, 404);

  // TTL expiration invalidates unconsumed tickets.
  const expiringTicket = registry.mint({
    absolutePath: firstPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  assert.ok(expiringTicket);
  currentNow += 90_001;
  const expiredRes = await fetch(`${localOrigin}${new URL(expiringTicket.url).pathname}`);
  assert.equal(expiredRes.status, 404);

  // Bounded capacity evicts oldest ticket when maxEntries (2) is exceeded.
  const evictedCandidate = registry.mint({
    absolutePath: firstPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  const kept1 = registry.mint({
    absolutePath: firstPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  const kept2 = registry.mint({
    absolutePath: firstPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  assert.ok(evictedCandidate && kept1 && kept2);
  assert.equal((await fetch(`${localOrigin}${new URL(evictedCandidate.url).pathname}`)).status, 404);
  assert.equal((await fetch(`${localOrigin}${new URL(kept1.url).pathname}`)).status, 200);

  // TOCTOU symlink replacement outside allowedRoot is blocked.
  const outsideSecret = join(outsideDir, "secret.png");
  await writeFile(outsideSecret, ONE_BY_ONE_PNG);
  const swapPath = join(canonicalRoot, "swap.png");
  await writeFile(swapPath, ONE_BY_ONE_PNG);

  const swapTicket = registry.mint({
    absolutePath: swapPath,
    allowedRoot: canonicalRoot,
    mimeType: "image/png",
    sizeBytes: ONE_BY_ONE_PNG.length,
  });

  assert.ok(swapTicket);
  await unlink(swapPath);
  await symlink(outsideSecret, swapPath);

  const symlinkRes = await fetch(`${localOrigin}${new URL(swapTicket.url).pathname}`);
  assert.equal(symlinkRes.status, 404);
});

test("MCP read mints ephemeral fetch URLs for images and PDFs on remote publicBaseUrl, preserves inline images, and redacts activity tokens", async (t) => {
  const fixture = await startTestMcpHttpServer(t, "https://devspace.example.test");
  await writeFile(join(fixture.root, "shot.png"), ONE_BY_ONE_PNG);
  await writeFile(join(fixture.root, "spec.pdf"), MINIMAL_PDF);

  const geminiToken = await fixture.issueToken("Google Gemini");
  const chatgptToken = await fixture.issueToken("ChatGPT");

  const openRes = await callMcp(fixture.localBaseUrl, geminiToken, "open_workspace", {
    path: fixture.root,
  });

  const workspaceId = openRes.structuredContent.workspace_id;
  assert.equal(isJsonString(workspaceId), true);

  // Gemini caller receives ephemeral URL in BOTH structuredContent.result and content[0].text.
  const geminiReadImg = await callMcp(fixture.localBaseUrl, geminiToken, "read", {
    workspace_id: workspaceId,
    path: "shot.png",
  });

  const structuredText = String(geminiReadImg.structuredContent.result);
  assert.match(structuredText, /Read image file \[image\/png\]/);
  const urlMatch = /https:\/\/devspace\.example\.test(\/ephemeral-files\/[A-Za-z0-9_-]{43}\/shot\.png)/.exec(structuredText);
  assert.ok(urlMatch, structuredText);

  const firstContentBlock = geminiReadImg.content[0];
  assert.ok(firstContentBlock && firstContentBlock.type === "text");
  assert.match(String(firstContentBlock.text), /Temporary fetch URL/);
  assert.equal(geminiReadImg.content.some((block) => block.type === "image"), true);

  // Fetching the ephemeral URL streams the exact original PNG bytes.
  const fetchedPng = await fetch(`${fixture.localBaseUrl}${urlMatch[1]}`);
  assert.equal(fetchedPng.status, 200);
  assert.equal(fetchedPng.headers.get("content-type"), "image/png");
  assert.deepEqual(Buffer.from(await fetchedPng.arrayBuffer()), ONE_BY_ONE_PNG);

  // ChatGPT caller keeps clean inline-image content[0].text without fetch URL distraction, while structuredContent still has URL.
  const chatgptReadImg = await callMcp(fixture.localBaseUrl, chatgptToken, "read", {
    workspace_id: workspaceId,
    path: "shot.png",
  });

  assert.doesNotMatch(String(chatgptReadImg.content[0]?.text), /Temporary fetch URL/);
  assert.match(String(chatgptReadImg.structuredContent.result), /Temporary fetch URL/);

  // Binary PDF returns concise summary + fetch URL instead of raw UTF-8 Mojibake.
  const readPdf = await callMcp(fixture.localBaseUrl, geminiToken, "read", {
    workspace_id: workspaceId,
    path: "spec.pdf",
  });

  const pdfSummary = String(readPdf.structuredContent.result);
  assert.match(pdfSummary, /Read binary media file \[application\/pdf\]/);
  const pdfUrlMatch = /https:\/\/devspace\.example\.test(\/ephemeral-files\/[A-Za-z0-9_-]{43}\/spec\.pdf)/.exec(pdfSummary);
  assert.ok(pdfUrlMatch, pdfSummary);

  const fetchedPdf = await fetch(`${fixture.localBaseUrl}${pdfUrlMatch[1]}`);
  assert.equal(fetchedPdf.status, 200);
  assert.equal(fetchedPdf.headers.get("content-type"), "application/pdf");
  assert.deepEqual(Buffer.from(await fetchedPdf.arrayBuffer()), MINIMAL_PDF);

  // Persisted workspace activity journal redacts capability tokens.
  const activityStore = new WorkspaceActivityStore(fixture.stateDir);

  try {
    const turns = listWorkspaceTurns(activityStore, String(workspaceId));
    assert.ok(turns && turns.length > 0);
    const recordedCalls = listTurnToolCalls(activityStore, String(workspaceId), turns[0]!.id);
    const serializedCalls = JSON.stringify(recordedCalls);
    assert.match(serializedCalls, /\/ephemeral-files\/\[redacted\]\/shot\.png/);
    assert.doesNotMatch(serializedCalls, new RegExp(urlMatch[1]!.split("/")[2]!));
  } finally {
    activityStore.close();
  }
});

test("MCP read omits ephemeral fetch URLs when publicBaseUrl is loopback", async (t) => {
  const fixture = await startTestMcpHttpServer(t, "http://127.0.0.1:7676");
  await writeFile(join(fixture.root, "shot.png"), ONE_BY_ONE_PNG);

  const token = await fixture.issueToken("Google Gemini");

  const openRes = await callMcp(fixture.localBaseUrl, token, "open_workspace", {
    path: fixture.root,
  });

  const readImg = await callMcp(fixture.localBaseUrl, token, "read", {
    workspace_id: openRes.structuredContent.workspace_id,
    path: "shot.png",
  });

  assert.equal(String(readImg.structuredContent.result), "Read image file [image/png]");
});

interface TestMcpServer {
  root: string;
  stateDir: string;
  localBaseUrl: string;
  issueToken: (clientName: string) => Promise<string>;
}

async function startTestMcpHttpServer(
  t: TestContext,
  publicBaseUrl: string,
): Promise<TestMcpServer> {
  const root = await mkdtemp(join(tmpdir(), "devspace-ephemeral-mcp-"));
  const stateDir = join(root, ".state");
  const ownerToken = "test-owner-token-that-is-long-enough";

  const config = loadConfig(writeTestDevspaceConfig(join(root, ".config"), {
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
  }));

  const running = createServer(config, { incomingArtifactAdapters: [] });
  const httpServer = running.app.listen(0, "127.0.0.1");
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
    stateDir,
    localBaseUrl,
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
  const verifier = "devspace-ephemeral-files-test-verifier-0123456789";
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
      state: "ephemeral-test",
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
  content: Array<{ type: string; text?: string; data?: string; mimeType?: string }>;
  structuredContent: JsonObject;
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
            name: "devspace-ephemeral-files-test",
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
