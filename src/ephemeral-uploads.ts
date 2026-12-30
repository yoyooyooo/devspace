import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import type { AddressInfo } from "node:net";
import { extname, join } from "node:path";
import express, { type Request, type Response, type Router } from "express";
import { ArtifactError } from "./artifact-error.js";
import {
  inspectWorkspaceArtifactDestination,
  isArtifactDownloadSupportedPlatform,
  writeWorkspaceArtifactStream,
} from "./artifact-tools.js";
import type { ServerConfig } from "./config.js";
import {
  formatByteSize,
  isRemotePublicBaseUrl,
} from "./ephemeral-files.js";
import {
  isJsonBoolean,
  isJsonNumber,
  isJsonString,
  isObjectValue,
  type JsonObject,
  type WireInput,
} from "./json-value.js";
import { logEvent } from "./logger.js";
import { AccessDeniedError, resolveCanonicalAllowedPath } from "./roots.js";
import type { WorkspaceRegistry } from "./workspaces.js";

export const EPHEMERAL_UPLOADS_PATH = "/ephemeral-uploads";
export const RUNTIME_CONTROL_FILENAME = "runtime-control.json";
export const DEFAULT_EPHEMERAL_UPLOAD_TTL_MS = 90_000;
export const DEFAULT_MAX_EPHEMERAL_UPLOADS = 64;
export const DEFAULT_MAX_CONCURRENT_UPLOADS = 8;
export const DEFAULT_UPLOAD_STREAM_TIMEOUT_MS = 120_000;
export const MAX_EPHEMERAL_UPLOAD_BYTES = 100 * 1024 * 1024;

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export interface EphemeralUploadTarget {
  workspaceId: string;
  workspaceRoot: string;
  allowedRoot: string;
  destinationPath: string;
  fileNameHint: string;
  overwrite: boolean;
}

export interface MintedEphemeralUpload {
  token: string;
  url: string;
  fileName: string;
  workspaceId: string;
  destinationPath: string;
  overwrite: boolean;
  expiresInSeconds: number;
  maxBytes: number;
}

export interface EphemeralUploadTicket {
  workspaceId: string;
  workspaceRoot: string;
  allowedRoot: string;
  destinationPath: string;
  fileName: string;
  overwrite: boolean;
  expiresAt: number;
}

export interface EphemeralUploadRegistryOptions {
  publicBaseUrl: string;
  now?: () => number;
  ttlMs?: number;
  maxEntries?: number;
  maxConcurrentUploads?: number;
  maxFileBytes?: number;
}

export interface RuntimeControlInfo {
  pid: number;
  host: string;
  port: number;
  token: string;
}

export function formatEphemeralUploadNotice(minted: MintedEphemeralUpload): string {
  const modeNote = minted.overwrite ? "overwrite=true" : "exclusive create";

  return [
    `Prepared single-use HTTPS PUT upload for ${minted.destinationPath} (${modeNote}, max ${formatByteSize(minted.maxBytes)}, expires in ${minted.expiresInSeconds}s):`,
    minted.url,
    `Send raw file bytes with HTTP PUT (for example: curl -fsSL -X PUT --upload-file <local-file> "${minted.url}").`,
  ].join("\n");
}

export class EphemeralUploadRegistry {
  private readonly tickets = new Map<string, EphemeralUploadTicket>();
  private readonly baseUrl: string;
  private readonly remoteEnabled: boolean;
  private readonly now: () => number;
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly maxConcurrentUploads: number;
  private activeUploads = 0;
  readonly maxFileBytes: number;

  constructor(options: EphemeralUploadRegistryOptions) {
    this.baseUrl = options.publicBaseUrl.replace(/\/+$/, "");
    this.remoteEnabled = isRemotePublicBaseUrl(options.publicBaseUrl)
      && isArtifactDownloadSupportedPlatform();
    this.now = options.now ?? (() => Date.now());
    this.ttlMs = options.ttlMs ?? DEFAULT_EPHEMERAL_UPLOAD_TTL_MS;
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_EPHEMERAL_UPLOADS;
    this.maxConcurrentUploads = options.maxConcurrentUploads ?? DEFAULT_MAX_CONCURRENT_UPLOADS;
    const requestedMax = options.maxFileBytes ?? MAX_EPHEMERAL_UPLOAD_BYTES;
    this.maxFileBytes = Math.min(Math.max(1, requestedMax), MAX_EPHEMERAL_UPLOAD_BYTES);
  }

  isEnabled(): boolean {
    return this.remoteEnabled;
  }

  get size(): number {
    this.pruneExpired(this.now());

    return this.tickets.size;
  }

  mint(target: EphemeralUploadTarget): MintedEphemeralUpload | undefined {
    if (!this.remoteEnabled) return undefined;

    const timestamp = this.now();
    this.pruneExpired(timestamp);

    while (this.tickets.size >= this.maxEntries) {
      const oldestToken = this.tickets.keys().next().value;

      if (oldestToken === undefined) break;
      this.tickets.delete(oldestToken);
    }

    const token = randomBytes(32).toString("base64url");
    const fileName = sanitizeUploadUrlFileName(target.fileNameHint);
    const expiresInSeconds = Math.max(1, Math.round(this.ttlMs / 1000));

    this.tickets.set(token, {
      workspaceId: target.workspaceId,
      workspaceRoot: target.workspaceRoot,
      allowedRoot: target.allowedRoot,
      destinationPath: target.destinationPath,
      fileName,
      overwrite: target.overwrite,
      expiresAt: timestamp + this.ttlMs,
    });

    return {
      token,
      url: `${this.baseUrl}${EPHEMERAL_UPLOADS_PATH}/${token}/${encodeURIComponent(fileName)}`,
      fileName,
      workspaceId: target.workspaceId,
      destinationPath: target.destinationPath,
      overwrite: target.overwrite,
      expiresInSeconds,
      maxBytes: this.maxFileBytes,
    };
  }

  peek(token: string, requestedFileName?: string): EphemeralUploadTicket | undefined {
    if (!TOKEN_PATTERN.test(token)) return undefined;

    const timestamp = this.now();
    this.pruneExpired(timestamp);
    const ticket = this.tickets.get(token);

    if (!ticket) return undefined;

    if (ticket.expiresAt <= timestamp) {
      this.tickets.delete(token);

      return undefined;
    }

    if (requestedFileName !== undefined && requestedFileName !== ticket.fileName) {
      return undefined;
    }

    return ticket;
  }

  claim(token: string, requestedFileName?: string): EphemeralUploadTicket | undefined {
    const ticket = this.peek(token, requestedFileName);

    if (!ticket) return undefined;

    this.tickets.delete(token);

    return ticket;
  }

  tryAcquireUploadSlot(): boolean {
    if (this.activeUploads >= this.maxConcurrentUploads) return false;
    this.activeUploads += 1;

    return true;
  }

  releaseUploadSlot(): void {
    if (this.activeUploads > 0) {
      this.activeUploads -= 1;
    }
  }

  clear(): void {
    this.tickets.clear();
  }

  private pruneExpired(timestamp: number): void {
    for (const [token, ticket] of this.tickets) {
      if (ticket.expiresAt <= timestamp) {
        this.tickets.delete(token);
      }
    }
  }
}

export async function mintWorkspaceUploadTicket({
  registry,
  workspaces,
  workspaceId,
  path,
  overwrite = false,
}: {
  registry: EphemeralUploadRegistry;
  workspaces: WorkspaceRegistry;
  workspaceId: string;
  path: string;
  overwrite?: boolean;
}): Promise<MintedEphemeralUpload> {
  if (!registry.isEnabled()) {
    throw new ArtifactError(
      "ephemeral_upload_unavailable",
      "Temporary HTTPS upload URLs require a remote HTTPS publicBaseUrl on a supported platform.",
    );
  }

  const workspace = await workspaces.getWorkspace(workspaceId);

  const canonicalRoot = await resolveCanonicalAllowedPath(
    workspace.canonicalRoot,
    workspace.canonicalRoot,
    [workspace.canonicalRoot],
  );

  const inspected = await inspectWorkspaceArtifactDestination(canonicalRoot, path, {
    createParents: false,
  });

  if (!overwrite && inspected.kind !== "missing") {
    throw new ArtifactError(
      "artifact_destination_exists",
      `Destination '${inspected.destination.path}' already exists; pass overwrite=true to replace an existing regular file.`,
    );
  }

  if (overwrite && inspected.kind === "non_regular") {
    throw new ArtifactError(
      "artifact_destination_unsafe",
      `Destination '${inspected.destination.path}' exists and is not a regular file.`,
    );
  }

  const minted = registry.mint({
    workspaceId: workspace.id,
    workspaceRoot: canonicalRoot,
    allowedRoot: canonicalRoot,
    destinationPath: inspected.destination.path,
    fileNameHint: inspected.destination.name,
    overwrite,
  });

  if (!minted) {
    throw new ArtifactError(
      "ephemeral_upload_unavailable",
      "Temporary HTTPS upload URL could not be minted.",
    );
  }

  return minted;
}

export function createEphemeralUploadRouter(options: {
  registry: EphemeralUploadRegistry;
  config: ServerConfig;
  workspaces: WorkspaceRegistry;
  runtimeControlToken?: string;
  streamTimeoutMs?: number;
}): Router {
  const {
    registry,
    config,
    workspaces,
    runtimeControlToken,
    streamTimeoutMs = DEFAULT_UPLOAD_STREAM_TIMEOUT_MS,
  } = options;

  const router = express.Router();

  router.post("/_mint", express.json({ limit: "16kb" }), async (req: Request, res: Response) => {
    setEphemeralUploadSecurityHeaders(res);

    if (
      !runtimeControlToken
      || !isLoopbackSocketAddress(req.socket.remoteAddress)
      || !matchesBearerToken(req.header("authorization"), runtimeControlToken)
    ) {
      sendNotFound(res);

      return;
    }

    const rawBody: WireInput = req.body;

    if (!isObjectValue(rawBody) || Array.isArray(rawBody)) {
      res.status(400).json({ error: "invalid_request", message: "Expected a JSON object body." });

      return;
    }

    // SAFETY: Verified non-null plain JSON object above.
    const body = rawBody as JsonObject;
    const rawPath = body.path;

    if (!isJsonString(rawPath) || rawPath.trim().length === 0) {
      res.status(400).json({ error: "invalid_path", message: "A non-empty relative path is required." });

      return;
    }

    const overwrite = isJsonBoolean(body.overwrite) ? body.overwrite : false;

    try {
      let workspaceId = isJsonString(body.workspace_id) && body.workspace_id.trim().length > 0
        ? body.workspace_id.trim()
        : undefined;

      if (!workspaceId && isJsonString(body.workspace_root) && body.workspace_root.trim().length > 0) {
        const opened = await workspaces.openWorkspace({ path: body.workspace_root.trim() });
        workspaceId = opened.workspace.id;
      }

      if (!workspaceId) {
        res.status(400).json({
          error: "missing_workspace",
          message: "Provide workspace_id or workspace_root.",
        });

        return;
      }

      const minted = await mintWorkspaceUploadTicket({
        registry,
        workspaces,
        workspaceId,
        path: rawPath,
        overwrite,
      });

      res.status(201).json({
        ok: true,
        upload_url: minted.url,
        method: "PUT",
        workspace_id: minted.workspaceId,
        path: minted.destinationPath,
        overwrite: minted.overwrite,
        expires_in_seconds: minted.expiresInSeconds,
        max_bytes: minted.maxBytes,
      });
    } catch (error) {
      sendUploadError(res, error);
    }
  });

  const handleUpload = async (req: Request, res: Response): Promise<void> => {
    setEphemeralUploadSecurityHeaders(res);
    const startedAt = performance.now();

    const rawToken = req.params.token;
    const rawFileName = req.params.filename;
    const token = isJsonString(rawToken) ? rawToken : undefined;
    const requestedFileName = isJsonString(rawFileName) ? rawFileName : undefined;

    if (!token) {
      rejectEarlyUpload(req, res, () => sendNotFound(res));

      return;
    }

    if (!registry.peek(token, requestedFileName)) {
      rejectEarlyUpload(req, res, () => sendNotFound(res));

      return;
    }

    const declaredLength = parseDeclaredContentLength(req.header("content-length"));

    if (declaredLength === "invalid") {
      rejectEarlyUpload(req, res, () => res.status(400).json({
        error: "invalid_content_length",
        message: "Content-Length header is invalid.",
      }));

      return;
    }

    if (declaredLength === 0) {
      rejectEarlyUpload(req, res, () => res.status(400).json({
        error: "artifact_file_empty",
        message: "Uploaded file body must not be empty.",
      }));

      return;
    }

    if (declaredLength !== undefined && declaredLength > registry.maxFileBytes) {
      rejectEarlyUpload(req, res, () => res.status(413).json({
        error: "artifact_file_too_large",
        message: "Uploaded file exceeds the configured per-file limit.",
      }));

      return;
    }

    if (!registry.tryAcquireUploadSlot()) {
      rejectEarlyUpload(req, res, () => res.status(429).json({
        error: "too_many_uploads",
        message: "Too many concurrent uploads are in progress.",
      }));

      return;
    }

    const ticket = registry.claim(token, requestedFileName);

    if (!ticket) {
      registry.releaseUploadSlot();
      rejectEarlyUpload(req, res, () => sendNotFound(res));

      return;
    }

    let disconnectedBeforeEnd = false;
    let timedOut = false;

    const onAborted = () => {
      disconnectedBeforeEnd = true;
    };

    const onClose = () => {
      if (!req.complete) {
        disconnectedBeforeEnd = true;
      }
    };

    req.once("aborted", onAborted);
    req.once("close", onClose);

    const timeoutHandle = setTimeout(() => {
      timedOut = true;
      req.destroy(new ArtifactError("artifact_upload_timeout", "Upload timed out."));
    }, streamTimeoutMs);

    timeoutHandle.unref?.();

    try {
      const canonicalRoot = await resolveCanonicalAllowedPath(
        ticket.workspaceRoot,
        ticket.allowedRoot,
        [ticket.allowedRoot],
      );

      if (canonicalRoot !== ticket.workspaceRoot) {
        rejectEarlyUpload(req, res, () => sendNotFound(res));

        return;
      }

      const written = await writeWorkspaceArtifactStream({
        workspaceId: ticket.workspaceId,
        workspaceRoot: canonicalRoot,
        maxFileBytes: registry.maxFileBytes,
        stream: req,
        expectedSize: declaredLength,
        disallowEmpty: true,
        isAborted: () => timedOut || disconnectedBeforeEnd || req.aborted || !req.complete,
        path: ticket.destinationPath,
        overwrite: ticket.overwrite,
      });

      if (config.logging.toolCalls) {
        logEvent(config.logging, "info", "ephemeral_upload", {
          workspaceId: ticket.workspaceId,
          path: written.path,
          overwrite: ticket.overwrite,
          size: written.size,
          sha256: written.sha256,
          success: true,
          durationMs: Math.round(performance.now() - startedAt),
        });
      }

      if (!res.headersSent && !res.destroyed) {
        res.status(201).json({
          ok: true,
          workspace_id: ticket.workspaceId,
          path: written.path,
          size: written.size,
          sha256: written.sha256,
        });
      }
    } catch (error) {
      if (config.logging.toolCalls) {
        logEvent(config.logging, "warn", "ephemeral_upload", {
          workspaceId: ticket.workspaceId,
          path: ticket.destinationPath,
          overwrite: ticket.overwrite,
          success: false,
          errorCode: error instanceof ArtifactError ? error.code : "upload_failed",
          durationMs: Math.round(performance.now() - startedAt),
        });
      }

      if (!res.headersSent && !res.destroyed) {
        rejectEarlyUpload(req, res, () => sendUploadError(res, error));
      }
    } finally {
      clearTimeout(timeoutHandle);
      req.off("aborted", onAborted);
      req.off("close", onClose);
      registry.releaseUploadSlot();
    }
  };

  router.put("/:token", handleUpload);
  router.put("/:token/:filename", handleUpload);

  router.use((_req, res) => {
    setEphemeralUploadSecurityHeaders(res);
    sendNotFound(res);
  });

  return router;
}

export function writeRuntimeControlFile(
  stateDir: string,
  configuredHost: string,
  address: string | AddressInfo | null,
  token: string,
): string | undefined {
  if (!address || isJsonString(address)) return undefined;

  const connectHost = resolveLoopbackConnectHost(configuredHost, address.address);

  if (!connectHost) return undefined;

  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const targetPath = join(stateDir, RUNTIME_CONTROL_FILENAME);
  const tempPath = join(stateDir, `.${RUNTIME_CONTROL_FILENAME}.${process.pid}.tmp`);

  const payload: RuntimeControlInfo = {
    pid: process.pid,
    host: connectHost,
    port: address.port,
    token,
  };

  writeFileSync(tempPath, `${JSON.stringify(payload)}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(tempPath, targetPath);

  return targetPath;
}

export function removeRuntimeControlFile(stateDir: string): void {
  const targetPath = join(stateDir, RUNTIME_CONTROL_FILENAME);

  try {
    const raw: WireInput = JSON.parse(readFileSync(targetPath, "utf8"));

    if (isObjectValue(raw) && !Array.isArray(raw)) {
      // SAFETY: Verified non-null plain JSON object above.
      const record = raw as JsonObject;

      if (record.pid === process.pid) {
        rmSync(targetPath, { force: true });
      }
    }
  } catch {
    // Best-effort cleanup on shutdown.
  }
}

export function readRuntimeControlFile(stateDir: string): RuntimeControlInfo {
  const targetPath = join(stateDir, RUNTIME_CONTROL_FILENAME);
  let parsed: WireInput;

  try {
    parsed = JSON.parse(readFileSync(targetPath, "utf8"));
  } catch {
    throw new Error(
      "DevSpace server runtime control file was not found. Ensure `devspace serve` is running.",
    );
  }

  if (!isObjectValue(parsed) || Array.isArray(parsed)) {
    throw new Error("DevSpace runtime control file is malformed.");
  }

  // SAFETY: Verified non-null plain JSON object above.
  const record = parsed as JsonObject;

  if (
    !isJsonNumber(record.pid)
    || !isJsonString(record.host)
    || !isJsonNumber(record.port)
    || !isJsonString(record.token)
    || !record.token
  ) {
    throw new Error("DevSpace runtime control file is incomplete.");
  }

  return {
    pid: record.pid,
    host: record.host,
    port: record.port,
    token: record.token,
  };
}

function resolveLoopbackConnectHost(configuredHost: string, boundAddress: string): string | undefined {
  const candidate = configuredHost.trim() || boundAddress;

  if (
    candidate === "127.0.0.1"
    || candidate === "localhost"
    || candidate === "0.0.0.0"
  ) {
    return "127.0.0.1";
  }

  if (candidate === "::1" || candidate === "[::1]" || candidate === "::") {
    return "[::1]";
  }

  if (boundAddress === "127.0.0.1") return "127.0.0.1";

  if (boundAddress === "::1") return "[::1]";

  return undefined;
}

function isLoopbackSocketAddress(remoteAddress: string | undefined): boolean {
  if (!remoteAddress) return false;

  return (
    remoteAddress === "127.0.0.1"
    || remoteAddress === "::1"
    || remoteAddress === "::ffff:127.0.0.1"
  );
}

function matchesBearerToken(authorizationHeader: string | undefined, expectedToken: string): boolean {
  if (!authorizationHeader) return false;
  const prefix = "Bearer ";

  if (!authorizationHeader.startsWith(prefix)) return false;
  const candidate = Buffer.from(authorizationHeader.slice(prefix.length), "utf8");
  const expected = Buffer.from(expectedToken, "utf8");

  if (candidate.length !== expected.length) return false;

  return timingSafeEqual(candidate, expected);
}

function parseDeclaredContentLength(header: string | undefined): number | "invalid" | undefined {
  if (header === undefined) return undefined;
  const trimmed = header.trim();

  if (!/^\d+$/.test(trimmed)) return "invalid";
  const parsed = Number(trimmed);

  if (!Number.isSafeInteger(parsed) || parsed < 0) return "invalid";

  return parsed;
}

function sanitizeUploadUrlFileName(rawName: string): string {
  const rawExt = extname(rawName).toLowerCase();
  const safeExt = /^\.[a-z0-9]{1,8}$/.test(rawExt) ? rawExt : "";
  const stemSource = rawExt ? rawName.slice(0, -rawExt.length) : rawName;

  const cleanStem = stemSource
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, 64);

  const candidate = `${cleanStem || "upload"}${safeExt}`;

  if (!candidate || candidate === "." || candidate === "..") {
    return "upload";
  }

  return candidate;
}

function setEphemeralUploadSecurityHeaders(res: Response): void {
  res.setHeader("Cache-Control", "private, no-store, max-age=0");
  res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
}

function sendNotFound(res: Response): void {
  res.status(404).type("text/plain").send("Not found");
}

function rejectEarlyUpload(req: Request, res: Response, respond: () => void): void {
  if (!req.complete) {
    res.setHeader("Connection", "close");
    let drainedBytes = 0;

    const onData = (chunk: Buffer) => {
      drainedBytes += chunk.length;

      if (drainedBytes > 64 * 1024 && res.writableFinished) {
        req.off("data", onData);
        req.destroy();
      }
    };

    req.on("data", onData);
    res.once("finish", () => {
      setTimeout(() => {
        req.off("data", onData);

        if (!req.complete && !req.destroyed) {
          req.destroy();
        }
      }, 25).unref?.();
    });
    req.resume();
  }

  respond();
}

function sendUploadError(res: Response, error: WireInput): void {
  if (error instanceof AccessDeniedError) {
    res.status(403).json({ error: "access_denied", message: error.message });

    return;
  }

  if (error instanceof ArtifactError) {
    const status = statusForArtifactError(error.code);
    res.status(status).json({ error: error.code, message: error.message });

    return;
  }

  if (error instanceof Error && /unknown workspace/i.test(error.message)) {
    res.status(404).json({ error: "workspace_not_found", message: error.message });

    return;
  }

  res.status(500).json({
    error: "upload_failed",
    message: "File upload could not be completed.",
  });
}

function statusForArtifactError(code: string): number {
  switch (code) {
    case "artifact_file_too_large":
      return 413;
    case "artifact_upload_timeout":
      return 408;
    case "artifact_destination_exists":
    case "artifact_destination_unsafe":
    case "artifact_destination_parent_unsafe":
    case "artifact_workspace_unsafe":
      return 409;
    case "artifact_file_empty":
    case "artifact_file_size_mismatch":
    case "artifact_stream_aborted":
    case "artifact_destination_invalid":
    case "artifact_workspace_invalid":
      return 400;
    case "ephemeral_upload_unavailable":
    case "artifact_platform_unsupported":
      return 503;
    default:
      return 500;
  }
}
