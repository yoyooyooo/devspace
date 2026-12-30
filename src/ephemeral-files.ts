import { randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import { basename, extname } from "node:path";
import express, { type Request, type Response, type Router } from "express";
import { isErrorValue, isJsonString, type WireInput } from "./json-value.js";
import { AccessDeniedError, resolveCanonicalAllowedPath } from "./roots.js";

export const EPHEMERAL_FILES_PATH = "/ephemeral-files";
export const DEFAULT_EPHEMERAL_FILE_TTL_MS = 90_000;
export const DEFAULT_MAX_EPHEMERAL_FILE_READS = 2;
export const DEFAULT_MAX_EPHEMERAL_FILES = 128;
export const MAX_EPHEMERAL_FILE_BYTES = 100 * 1024 * 1024;

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const HEADER_PROBE_BYTES = 64;
const LOOPBACK_IPV4_PATTERN = /^127(?:\.\d{1,3}){3}$/;

export interface BinaryMediaInspection {
  kind: "pi-image" | "binary-media";
  mimeType: string;
  sizeBytes: number;
  dev: number;
  ino: number;
}

export interface EphemeralFileTarget {
  absolutePath: string;
  allowedRoot: string;
  mimeType: string;
  sizeBytes: number;
  dev?: number;
  ino?: number;
}

export interface MintedEphemeralFile {
  token: string;
  url: string;
  fileName: string;
  expiresInSeconds: number;
}

export interface EphemeralFileRegistryOptions {
  publicBaseUrl: string;
  now?: () => number;
  ttlMs?: number;
  maxReads?: number;
  maxEntries?: number;
  maxFileBytes?: number;
}

interface EphemeralTicket {
  absolutePath: string;
  allowedRoot: string;
  mimeType: string;
  fileName: string;
  sizeBytes: number;
  expiresAt: number;
  remainingReads: number;
  dev?: number;
  ino?: number;
}

export function isRemotePublicBaseUrl(publicBaseUrl: string): boolean {
  const parsed = URL.parse(publicBaseUrl);

  if (!parsed) return false;

  if (parsed.protocol !== "https:") {
    return false;
  }

  if (parsed.username || parsed.password) {
    return false;
  }

  const host = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();

  if (!host) return false;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "0.0.0.0" ||
    host === "::" ||
    host === "::1" ||
    host.startsWith("::ffff:127.") ||
    host === "::ffff:7f00:1" ||
    LOOPBACK_IPV4_PATTERN.test(host)
  ) {
    return false;
  }

  return true;
}

export function redactEphemeralFilePath(path: string): string {
  return path.replace(/(\/ephemeral-(?:files|uploads)\/)[^/?#]+/gi, "$1[REDACTED]");
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;

  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;

  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatEphemeralFetchNotice(minted: MintedEphemeralFile): string {
  return `Temporary fetch URL (expires in ${minted.expiresInSeconds}s): ${minted.url}`;
}

export async function inspectBinaryMediaFile(
  absolutePath: string,
): Promise<BinaryMediaInspection | undefined> {
  let handle: FileHandle | undefined;

  try {
    handle = await open(absolutePath, openReadFlags());
    const stats = await handle.stat();

    if (!stats.isFile() || stats.size <= 0) return undefined;

    const probeLength = Math.min(HEADER_PROBE_BYTES, stats.size);
    const header = Buffer.alloc(probeLength);
    const { bytesRead } = await handle.read(header, 0, probeLength, 0);
    const slice = bytesRead === probeLength ? header : header.subarray(0, bytesRead);
    const detected = classifyBinaryMediaHeader(slice, extname(absolutePath).toLowerCase());

    if (!detected) return undefined;

    return {
      kind: detected.kind,
      mimeType: detected.mimeType,
      sizeBytes: stats.size,
      dev: stats.dev,
      ino: stats.ino,
    };
  } catch {
    return undefined;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export class EphemeralFileRegistry {
  private readonly tickets = new Map<string, EphemeralTicket>();
  private readonly baseUrl: string;
  private readonly remoteEnabled: boolean;
  private readonly now: () => number;
  private readonly ttlMs: number;
  private readonly maxReads: number;
  private readonly maxEntries: number;
  readonly maxFileBytes: number;

  constructor(options: EphemeralFileRegistryOptions) {
    this.baseUrl = options.publicBaseUrl.replace(/\/+$/, "");
    this.remoteEnabled = isRemotePublicBaseUrl(options.publicBaseUrl);
    this.now = options.now ?? (() => Date.now());
    this.ttlMs = options.ttlMs ?? DEFAULT_EPHEMERAL_FILE_TTL_MS;
    this.maxReads = options.maxReads ?? DEFAULT_MAX_EPHEMERAL_FILE_READS;
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_EPHEMERAL_FILES;
    this.maxFileBytes = options.maxFileBytes ?? MAX_EPHEMERAL_FILE_BYTES;
  }

  isEnabled(): boolean {
    return this.remoteEnabled;
  }

  get size(): number {
    this.pruneExpired(this.now());

    return this.tickets.size;
  }

  mint(target: EphemeralFileTarget): MintedEphemeralFile | undefined {
    if (!this.remoteEnabled) return undefined;

    if (target.sizeBytes <= 0 || target.sizeBytes > this.maxFileBytes) {
      return undefined;
    }

    const timestamp = this.now();
    this.pruneExpired(timestamp);

    while (this.tickets.size >= this.maxEntries) {
      const oldestToken = this.tickets.keys().next().value;

      if (oldestToken === undefined) break;
      this.tickets.delete(oldestToken);
    }

    const token = randomBytes(32).toString("base64url");
    const fileName = sanitizeEphemeralFileName(basename(target.absolutePath), target.mimeType);

    this.tickets.set(token, {
      absolutePath: target.absolutePath,
      allowedRoot: target.allowedRoot,
      mimeType: target.mimeType,
      fileName,
      sizeBytes: target.sizeBytes,
      expiresAt: timestamp + this.ttlMs,
      remainingReads: this.maxReads,
      dev: target.dev,
      ino: target.ino,
    });

    return {
      token,
      url: `${this.baseUrl}${EPHEMERAL_FILES_PATH}/${token}/${encodeURIComponent(fileName)}`,
      fileName,
      expiresInSeconds: Math.max(1, Math.round(this.ttlMs / 1000)),
    };
  }

  peek(token: string, requestedFileName?: string): EphemeralTicket | undefined {
    if (!TOKEN_PATTERN.test(token)) return undefined;

    const timestamp = this.now();
    this.pruneExpired(timestamp);
    const ticket = this.tickets.get(token);

    if (!ticket) return undefined;

    if (ticket.remainingReads <= 0 || ticket.expiresAt <= timestamp) {
      this.tickets.delete(token);

      return undefined;
    }

    if (requestedFileName !== undefined && requestedFileName !== ticket.fileName) {
      return undefined;
    }

    return ticket;
  }

  consumeRead(token: string): EphemeralTicket | undefined {
    const ticket = this.peek(token);

    if (!ticket) return undefined;

    ticket.remainingReads -= 1;

    if (ticket.remainingReads <= 0) {
      this.tickets.delete(token);
    }

    return ticket;
  }

  delete(token: string): void {
    this.tickets.delete(token);
  }

  clear(): void {
    this.tickets.clear();
  }

  private pruneExpired(timestamp: number): void {
    for (const [token, ticket] of this.tickets) {
      if (ticket.expiresAt <= timestamp || ticket.remainingReads <= 0) {
        this.tickets.delete(token);
      }
    }
  }
}

export function createEphemeralFileRouter(registry: EphemeralFileRegistry): Router {
  const router = express.Router();

  const serveTicket = async (req: Request, res: Response): Promise<void> => {
    setEphemeralSecurityHeaders(res);

    const rawToken = req.params.token;
    const rawFileName = req.params.filename;
    const token = isJsonString(rawToken) ? rawToken : undefined;
    const requestedFileName = isJsonString(rawFileName) ? rawFileName : undefined;

    if (!token) {
      sendNotFound(res);

      return;
    }

    const ticket = registry.peek(token, requestedFileName);

    if (!ticket) {
      sendNotFound(res);

      return;
    }

    let handle: FileHandle | undefined;

    try {
      const canonicalPath = await resolveCanonicalAllowedPath(
        ticket.absolutePath,
        ticket.allowedRoot,
        [ticket.allowedRoot],
      );

      if (canonicalPath !== ticket.absolutePath) {
        registry.delete(token);
        sendNotFound(res);

        return;
      }

      handle = await open(canonicalPath, openReadFlags());
      const stats = await handle.stat();

      const inodeChanged =
        (ticket.ino !== undefined && ticket.ino > 0 && stats.ino > 0 && stats.ino !== ticket.ino) ||
        (ticket.dev !== undefined && ticket.dev > 0 && stats.dev > 0 && stats.dev !== ticket.dev);

      if (
        inodeChanged ||
        !stats.isFile() ||
        stats.size !== ticket.sizeBytes ||
        stats.size <= 0 ||
        stats.size > registry.maxFileBytes
      ) {
        await handle.close().catch(() => undefined);
        handle = undefined;
        registry.delete(token);
        sendNotFound(res);

        return;
      }

      res.setHeader("Content-Type", ticket.mimeType);
      res.setHeader("Content-Length", String(stats.size));
      res.setHeader("Content-Disposition", `inline; filename="${ticket.fileName}"`);

      if (req.method === "HEAD") {
        await handle.close().catch(() => undefined);
        handle = undefined;
        res.status(200).end();

        return;
      }

      if (res.destroyed || res.writableEnded) {
        await handle.close().catch(() => undefined);
        handle = undefined;

        return;
      }

      const consumed = registry.consumeRead(token);

      if (!consumed) {
        await handle.close().catch(() => undefined);
        handle = undefined;
        sendNotFound(res);

        return;
      }

      const activeHandle = handle;
      handle = undefined;

      const stream = activeHandle.createReadStream({
        start: 0,
        end: stats.size - 1,
        autoClose: true,
      });

      res.on("close", () => {
        if (!stream.destroyed) {
          stream.destroy();
        }
      });

      stream.on("error", () => {
        if (!res.headersSent) {
          sendNotFound(res);
        } else {
          res.destroy();
        }
      });

      res.status(200);
      stream.pipe(res);
    } catch (error) {
      await handle?.close().catch(() => undefined);

      if (isPermanentFileAccessFailure(error)) {
        registry.delete(token);
      }

      if (!res.headersSent) {
        sendNotFound(res);
      } else {
        res.destroy();
      }
    }
  };

  router.get("/:token", serveTicket);
  router.get("/:token/:filename", serveTicket);

  router.use((_req, res) => {
    setEphemeralSecurityHeaders(res);
    sendNotFound(res);
  });

  return router;
}

function openReadFlags(): number {
  if (process.platform !== "win32" && fsConstants.O_NOFOLLOW !== undefined) {
    return fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW;
  }

  return fsConstants.O_RDONLY;
}

function isPermanentFileAccessFailure(error: WireInput): boolean {
  if (error instanceof AccessDeniedError) return true;

  if (!isErrorValue(error)) return false;

  // SAFETY: Node system errors expose a string `code` field on Error instances.
  const code = (error as NodeJS.ErrnoException).code;

  return (
    code === "ENOENT" ||
    code === "ELOOP" ||
    code === "ENOTDIR" ||
    code === "EISDIR" ||
    code === "EACCES" ||
    code === "EPERM"
  );
}

function setEphemeralSecurityHeaders(res: Response): void {
  res.setHeader("Cache-Control", "private, no-store, max-age=0");
  res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
}

function sendNotFound(res: Response): void {
  res.status(404).type("text/plain").send("Not found");
}

function sanitizeEphemeralFileName(rawBaseName: string, mimeType: string): string {
  const fallbackExt = defaultExtensionForMime(mimeType);
  const rawExt = extname(rawBaseName).toLowerCase();
  const safeExt = /^\.[a-z0-9]{1,8}$/.test(rawExt) ? rawExt : fallbackExt;
  const stemSource = rawExt ? rawBaseName.slice(0, -rawExt.length) : rawBaseName;

  const cleanStem = stemSource
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);

  return `${cleanStem || "media"}${safeExt}`;
}

function defaultExtensionForMime(mimeType: string): string {
  switch (mimeType) {
    case "image/png":
      return ".png";
    case "image/jpeg":
      return ".jpg";
    case "image/gif":
      return ".gif";
    case "image/webp":
      return ".webp";
    case "image/bmp":
      return ".bmp";
    case "image/avif":
      return ".avif";
    case "image/heic":
      return ".heic";
    case "application/pdf":
      return ".pdf";
    case "video/mp4":
      return ".mp4";
    case "video/quicktime":
      return ".mov";
    case "video/webm":
      return ".webm";
    case "audio/wav":
      return ".wav";
    case "audio/mpeg":
      return ".mp3";
    case "audio/ogg":
      return ".ogg";
    case "audio/flac":
      return ".flac";
    case "audio/mp4":
      return ".m4a";
    case "audio/webm":
      return ".weba";
    default:
      return ".bin";
  }
}

function classifyBinaryMediaHeader(
  header: Buffer,
  extension: string,
): { kind: BinaryMediaInspection["kind"]; mimeType: string } | undefined {
  if (
    header.length >= 8 &&
    header[0] === 0x89 &&
    header[1] === 0x50 &&
    header[2] === 0x4e &&
    header[3] === 0x47 &&
    header[4] === 0x0d &&
    header[5] === 0x0a &&
    header[6] === 0x1a &&
    header[7] === 0x0a
  ) {
    return { kind: "pi-image", mimeType: "image/png" };
  }

  if (header.length >= 3 && header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff) {
    return { kind: "pi-image", mimeType: "image/jpeg" };
  }

  if (header.length >= 6) {
    const magic6 = header.subarray(0, 6).toString("ascii");

    if (magic6 === "GIF87a" || magic6 === "GIF89a") {
      return { kind: "pi-image", mimeType: "image/gif" };
    }
  }

  if (header.length >= 12 && header.subarray(0, 4).toString("ascii") === "RIFF") {
    const riffType = header.subarray(8, 12).toString("ascii");

    if (riffType === "WEBP") {
      return { kind: "pi-image", mimeType: "image/webp" };
    }

    if (riffType === "WAVE") {
      return { kind: "binary-media", mimeType: "audio/wav" };
    }
  }

  if (header.length >= 5 && header.subarray(0, 5).toString("ascii") === "%PDF-") {
    return { kind: "binary-media", mimeType: "application/pdf" };
  }

  if (extension === ".bmp" && header.length >= 2 && header[0] === 0x42 && header[1] === 0x4d) {
    return { kind: "pi-image", mimeType: "image/bmp" };
  }

  if (header.length >= 4) {
    const magic4 = header.subarray(0, 4).toString("ascii");

    if (magic4 === "OggS") {
      return { kind: "binary-media", mimeType: "audio/ogg" };
    }

    if (magic4 === "fLaC") {
      return { kind: "binary-media", mimeType: "audio/flac" };
    }
  }

  if (
    extension === ".mp3" &&
    header.length >= 3 &&
    (header.subarray(0, 3).toString("ascii") === "ID3" ||
      (header[0] === 0xff && (header[1]! & 0xe0) === 0xe0))
  ) {
    return { kind: "binary-media", mimeType: "audio/mpeg" };
  }

  if (
    header.length >= 4 &&
    header[0] === 0x1a &&
    header[1] === 0x45 &&
    header[2] === 0xdf &&
    header[3] === 0xa3
  ) {
    if (extension === ".weba") {
      return { kind: "binary-media", mimeType: "audio/webm" };
    }

    if (extension === ".webm") {
      return { kind: "binary-media", mimeType: "video/webm" };
    }
  }

  if (header.length >= 12 && header.subarray(4, 8).toString("ascii") === "ftyp") {
    const brand = header.subarray(8, 12).toString("ascii");

    if (brand === "avif" || brand === "avis") {
      return { kind: "binary-media", mimeType: "image/avif" };
    }

    if (
      brand === "heic" ||
      brand === "heix" ||
      brand === "hevc" ||
      brand === "hevx" ||
      (brand === "mif1" && (extension === ".heic" || extension === ".heif"))
    ) {
      return { kind: "binary-media", mimeType: "image/heic" };
    }

    if (brand === "M4A " || extension === ".m4a") {
      return { kind: "binary-media", mimeType: "audio/mp4" };
    }

    if (brand === "qt  " || extension === ".mov") {
      return { kind: "binary-media", mimeType: "video/quicktime" };
    }

    if (
      extension === ".mp4" ||
      extension === ".m4v" ||
      brand === "isom" ||
      brand === "iso2" ||
      brand === "mp41" ||
      brand === "mp42" ||
      brand === "avc1" ||
      brand === "dash" ||
      brand === "MSNV"
    ) {
      return { kind: "binary-media", mimeType: "video/mp4" };
    }
  }

  return undefined;
}
