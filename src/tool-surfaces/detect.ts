import type { ToolSurfaceName } from "./types.js";

/** What an MCP host tells us about itself; every field is optional. */
export interface HostHints {
  /** `client_name` the host registered through OAuth dynamic client registration. */
  clientName?: string;
  /** `redirect_uris` the host registered. */
  redirectUris?: readonly string[];
  userAgent?: string;
}

export const DEFAULT_TOOL_SURFACE: ToolSurfaceName = "claude";

interface HostSignature {
  surface: ToolSurfaceName;
  clientName: RegExp;
  redirectDomains: readonly string[];
  userAgent: RegExp;
}

const HOST_SIGNATURES: readonly HostSignature[] = [
  {
    surface: "codex",
    clientName: /chatgpt|openai/i,
    redirectDomains: ["chatgpt.com", "openai.com"],
    userAgent: /openai|chatgpt/i,
  },
  {
    surface: "claude",
    clientName: /claude|anthropic/i,
    redirectDomains: ["claude.ai", "claude.com", "anthropic.com"],
    userAgent: /claude|anthropic/i,
  },
];

const GEMINI_CLIENT_NAME_RE = /\b(?:gemini|google)\b/i;
const GEMINI_USER_AGENT_RE = /^(?:Google(?:\b|\/|-)|Gemini(?:\b|\/|-))/i;

const GEMINI_REDIRECT_DOMAINS: readonly string[] = [
  "gemini.google.com",
  "googleusercontent.com",
  "google.com",
];

/**
 * Pick the tool surface a host is trained on.
 *
 * The registered OAuth client identifies a connector and does not change between
 * requests, so it decides first (name, then redirect host). The User-Agent only
 * decides when the client says nothing. Unknown hosts get the Claude surface:
 * plain edit/write/bash tools need no host-specific training.
 */
export function detectToolSurface(hints: HostHints): ToolSurfaceName {
  const { clientName, redirectUris = [], userAgent } = hints;

  const match = (test: (signature: HostSignature) => boolean) =>
    HOST_SIGNATURES.find(test)?.surface;

  return (
    match((s) => clientName !== undefined && s.clientName.test(clientName))
    ?? match((s) => redirectUris.some((uri) => redirectDomainMatches(uri, s.redirectDomains)))
    ?? match((s) => userAgent !== undefined && s.userAgent.test(userAgent))
    ?? DEFAULT_TOOL_SURFACE
  );
}

/**
 * Detect Google Gemini MCP hosts, which fold custom MCP tools into per-turn
 * `<available_deferred_tools>` (showing only the first sentence of each tool
 * description) and require calling `retriever:expand_tools` once per new turn.
 */
export function isGeminiDeferredToolsHost(hints: HostHints): boolean {
  const { clientName, redirectUris = [], userAgent } = hints;

  if (clientName !== undefined) {
    if (HOST_SIGNATURES.some((s) => s.clientName.test(clientName))) return false;

    if (GEMINI_CLIENT_NAME_RE.test(clientName)) return true;
  }

  if (redirectUris.length > 0) {
    if (
      HOST_SIGNATURES.some((s) =>
        redirectUris.some((uri) => redirectDomainMatches(uri, s.redirectDomains)),
      )
    ) {
      return false;
    }

    if (redirectUris.some((uri) => redirectDomainMatches(uri, GEMINI_REDIRECT_DOMAINS))) {
      return true;
    }
  }

  return userAgent !== undefined && GEMINI_USER_AGENT_RE.test(userAgent.trim());
}

function redirectDomainMatches(uri: string, domains: readonly string[]): boolean {
  const hostname = URL.parse(uri)?.hostname;

  if (!hostname) return false;

  return domains.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}
