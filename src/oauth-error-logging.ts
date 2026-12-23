import { STATUS_CODES } from "node:http";
import type { Response } from "express";
import {
  isJsonNumber,
  isJsonString,
  isObjectValue,
  optionalField,
  type WireInput,
} from "./json-value.js";

const MAX_OAUTH_ERROR_CODE_LENGTH = 64;
const MAX_OAUTH_ERROR_DESCRIPTION_LENGTH = 160;
const MIN_HIGH_ENTROPY_TOKEN_LENGTH = 24;
const MAX_INSPECTED_BUFFER_BYTES = 2048;
const REDACTED = "[REDACTED]";

const OAUTH_ENDPOINT_PATHS = new Set([
  "/register",
  "/authorize",
  "/token",
  "/revoke",
]);

const OAUTH_ERROR_CODE_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;

const AUTHORIZATION_SCHEME_PATTERN =
  /\b(authorization["']?\s*[:=]\s*["']?)(?:bearer|basic|token|digest)\s+[^\s"',;]+/gi;

const BEARER_TOKEN_PATTERN =
  /\b(bearer\s+)(?!TOKEN(?=['"\s,.;)]|$))[^\s"',;]+/gi;

const SECRET_ASSIGNMENT_PATTERN =
  /\b(access_token|refresh_token|client_secret|owner_token|authorization_code|code_verifier|id_token|token|secret|password)(["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"',;&)]+)/gi;

const CODE_PARAM_PATTERN =
  /\b(code=)(?:"[^"]*"|'[^']*'|[^\s"',;&)#]+)/gi;

const JWT_PATTERN =
  /\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const TOKEN_CANDIDATE_PATTERN =
  /[A-Za-z0-9._~+/-]{24,}={0,2}/g;

const PASCAL_OR_CAMEL_WORDS_PATTERN =
  /^(?:[A-Z]?[a-z]{2,})(?:[A-Z][a-z]{2,})+$/;

export interface RawOAuthError {
  error?: string;
  description?: string;
}

export interface OAuthErrorLogFields {
  oauthError?: string;
  oauthErrorDescription?: string;
}

const explicitOAuthErrors = new WeakMap<Response, RawOAuthError>();

export function recordOAuthError(
  res: Response,
  error: string,
  description?: string,
): void {
  explicitOAuthErrors.set(res, { error, description });
}

export function isOAuthEndpointPath(path: string): boolean {
  const normalized = path.length > 1 ? path.replace(/\/+$/, "") : path;

  return OAUTH_ENDPOINT_PATHS.has(normalized);
}

export function shouldLogOAuthError(path: string, statusCode: number): boolean {
  if (statusCode === 401 || statusCode === 403) return true;

  return statusCode >= 400 && isOAuthEndpointPath(path);
}

export function attachOAuthErrorObserver(
  res: Response,
  path: string,
): () => OAuthErrorLogFields | undefined {
  let captured: RawOAuthError | undefined;
  let inspectedJsonBody = false;

  const originalJson = res.json.bind(res);
  const originalSend = res.send.bind(res);

  // SAFETY: Wrapping res.json preserves its Express call signature and return value.
  res.json = ((body?: WireInput) => {
    if (!captured && shouldLogOAuthError(path, res.statusCode)) {
      inspectedJsonBody = true;
      captured = extractErrorFromJsonBody(body);
    }

    return originalJson(body);
  }) as Response["json"];

  // SAFETY: Wrapping res.send preserves its Express call signature and return value.
  res.send = ((body?: WireInput) => {
    if (!captured && !inspectedJsonBody && shouldLogOAuthError(path, res.statusCode)) {
      captured = extractErrorFromSendBody(body, headerToString(res.getHeader("content-type")));
    }

    return originalSend(body);
  }) as Response["send"];

  return () => resolveOAuthErrorLogFields(res, path, captured);
}

export function extractErrorFromJsonBody(body: WireInput): RawOAuthError | undefined {
  if (!isObjectValue(body) || Array.isArray(body)) return undefined;

  // SAFETY: Verified above that body is a non-null, non-array object.
  const record = body as { error?: WireInput; error_description?: WireInput; message?: WireInput };

  if (isJsonString(record.error)) {
    const trimmedError = record.error.trim();
    const description = isJsonString(record.error_description) ? record.error_description : undefined;

    if (OAUTH_ERROR_CODE_PATTERN.test(trimmedError)) {
      return {
        error: trimmedError,
        description,
      };
    }

    return {
      description: description ?? trimmedError,
    };
  }

  if (isObjectValue(record.error) && !Array.isArray(record.error)) {
    // SAFETY: Verified above that record.error is a non-null, non-array object.
    const nested = record.error as { code?: WireInput; message?: WireInput };
    const error = isJsonNumber(nested.code) ? `jsonrpc_${nested.code}` : "jsonrpc_error";
    const description = isJsonString(nested.message) ? nested.message : undefined;

    if (description) {
      return { error, description };
    }
  }

  if (isJsonString(record.message)) {
    return { description: record.message };
  }

  return undefined;
}

export function extractErrorFromSendBody(
  body: WireInput,
  contentType?: string,
): RawOAuthError | undefined {
  if (body === undefined || body === null) return undefined;

  if (Buffer.isBuffer(body)) {
    const text = body.subarray(0, MAX_INSPECTED_BUFFER_BYTES).toString("utf8");

    return extractErrorFromTextBody(text, contentType);
  }

  if (isJsonString(body)) {
    return extractErrorFromTextBody(body, contentType);
  }

  if (isObjectValue(body) && !ArrayBuffer.isView(body)) {
    return extractErrorFromJsonBody(body);
  }

  return undefined;
}

export function extractErrorFromWwwAuthenticate(
  header: string | number | readonly string[] | undefined,
): RawOAuthError | undefined {
  const values = Array.isArray(header)
    ? header.filter(isJsonString)
    : isJsonString(header)
      ? [header]
      : [];

  let error: string | undefined;
  let description: string | undefined;

  for (const value of values) {
    error ??= matchWwwAuthenticateParam(value, "error");
    description ??= matchWwwAuthenticateParam(value, "error_description");
  }

  if (!error && !description) return undefined;

  return { error, description };
}

export function sanitizeOAuthErrorCode(raw: string): string | undefined {
  const cleaned = sanitizeOAuthText(raw, MAX_OAUTH_ERROR_CODE_LENGTH);

  return cleaned || undefined;
}

export function sanitizeOAuthErrorDescription(raw: string): string | undefined {
  const cleaned = sanitizeOAuthText(raw, MAX_OAUTH_ERROR_DESCRIPTION_LENGTH);

  return cleaned || undefined;
}

function resolveOAuthErrorLogFields(
  res: Response,
  path: string,
  captured: RawOAuthError | undefined,
): OAuthErrorLogFields | undefined {
  if (!shouldLogOAuthError(path, res.statusCode)) return undefined;

  const explicit = explicitOAuthErrors.get(res);
  const fromHeader = extractErrorFromWwwAuthenticate(res.getHeader("www-authenticate"));

  const rawError = explicit?.error ?? captured?.error ?? fromHeader?.error;
  const rawDescription = explicit?.description ?? captured?.description ?? fromHeader?.description;

  const oauthError = rawError ? sanitizeOAuthErrorCode(rawError) : undefined;

  const oauthErrorDescription = rawDescription
    ? sanitizeOAuthErrorDescription(rawDescription)
    : (!oauthError ? fallbackStatusDescription(res.statusCode) : undefined);

  if (!oauthError && !oauthErrorDescription) return undefined;

  return {
    ...optionalField("oauthError", oauthError),
    ...optionalField("oauthErrorDescription", oauthErrorDescription),
  };
}

function extractErrorFromTextBody(
  rawText: string,
  contentType?: string,
): RawOAuthError | undefined {
  const trimmed = rawText.trim();

  if (!trimmed) return undefined;

  const normalizedType = contentType?.toLowerCase() ?? "";

  if (normalizedType.includes("json") || trimmed.startsWith("{")) {
    try {
      // SAFETY: JSON.parse output is immediately validated inside extractErrorFromJsonBody.
      const parsed = JSON.parse(trimmed) as WireInput;
      const extracted = extractErrorFromJsonBody(parsed);

      if (extracted) return extracted;
    } catch {
      // Fall through to plain-text handling for malformed JSON bodies.
    }
  }

  if (normalizedType.includes("html") || trimmed.startsWith("<")) {
    return undefined;
  }

  return { description: trimmed };
}

function matchWwwAuthenticateParam(header: string, name: string): string | undefined {
  const pattern = new RegExp(`(?:^|[\\s,])${name}=(?:(?:"((?:\\\\.|[^"\\\\])*)")|([^\\s,]+))`, "i");
  const match = pattern.exec(header);

  if (!match) return undefined;

  const raw = match[1] !== undefined
    ? match[1].replace(/\\(.)/g, "$1")
    : match[2];

  return raw?.trim() || undefined;
}

function sanitizeOAuthText(raw: string, maxLength: number): string {
  const singleLine = raw
    .replace(/\p{Cc}+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (!singleLine) return "";

  const redacted = singleLine
    .replace(AUTHORIZATION_SCHEME_PATTERN, `$1${REDACTED}`)
    .replace(BEARER_TOKEN_PATTERN, `$1${REDACTED}`)
    .replace(SECRET_ASSIGNMENT_PATTERN, `$1$2${REDACTED}`)
    .replace(CODE_PARAM_PATTERN, `$1${REDACTED}`)
    .replace(JWT_PATTERN, REDACTED)
    .replace(TOKEN_CANDIDATE_PATTERN, (candidate) =>
      isHighEntropyTokenFragment(candidate) ? REDACTED : candidate,
    );

  if (redacted.length > maxLength) {
    return `${redacted.slice(0, maxLength - 3).trimEnd()}...`;
  }

  return redacted;
}

function isHighEntropyTokenFragment(candidate: string): boolean {
  if (candidate.length < MIN_HIGH_ENTROPY_TOKEN_LENGTH) return false;

  const hasLower = /[a-z]/.test(candidate);
  const hasUpper = /[A-Z]/.test(candidate);
  const hasDigit = /[0-9]/.test(candidate);
  const entropy = shannonEntropy(candidate);

  if (hasDigit && entropy >= 3.0) return true;

  if (!hasDigit && PASCAL_OR_CAMEL_WORDS_PATTERN.test(candidate)) return false;

  if (hasLower && hasUpper && entropy >= 3.5) return true;

  if (/[A-Za-z0-9]{24,}/.test(candidate) && entropy >= 3.5) return true;

  return false;
}

function shannonEntropy(value: string): number {
  const counts = new Map<string, number>();

  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }

  let entropy = 0;

  for (const count of counts.values()) {
    const probability = count / value.length;
    entropy -= probability * Math.log2(probability);
  }

  return entropy;
}

function fallbackStatusDescription(statusCode: number): string | undefined {
  return STATUS_CODES[statusCode] || undefined;
}

function headerToString(
  header: string | number | readonly string[] | undefined,
): string | undefined {
  if (isJsonString(header)) return header;

  if (Array.isArray(header)) return header.filter(isJsonString).join(", ");

  return undefined;
}
