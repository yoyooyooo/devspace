import * as z from "zod/v4";
import { subagentsConfigSchema } from "./local-agent-config.js";

export const DEVSPACE_CONFIG_VERSION = 1 as const;

export const DEVSPACE_CONFIG_SCHEMA_URL =
  "https://raw.githubusercontent.com/Waishnav/devspace/main/schema/v1/devspace.schema.json";

const serverConfigSchema = z.object({
  host: z.string().trim().min(1).default("127.0.0.1"),
  port: z.number().int().min(1).max(65_535).default(7676),
  publicBaseUrl: z.string().url().nullable().default(null),
  allowedHosts: z.array(z.string().trim().min(1)).default([]),
  trustProxy: z.union([z.boolean(), z.literal("loopback")]).default(false),
}).strict().prefault({});

const workspacesConfigSchema = z.object({
  allowedRoots: z.array(z.string().trim().min(1)).default([]),
  worktreeRoot: z.string().trim().min(1).default("~/.devspace/worktrees"),
  startupPrune: z.boolean().default(false).meta({
    description:
      "When true, prune managed worktrees unused for 3 days during `devspace serve` startup. Defaults to false so external lifecycle controllers govern worktree retirement.",
  }),
}).strict().prefault({});

const storageConfigSchema = z.object({
  stateDir: z.string().trim().min(1).default("~/.local/share/devspace"),
}).strict().prefault({});

const toolAnnotationOverrideSchema = z.object({
  readOnlyHint: z.boolean().optional(),
  destructiveHint: z.boolean().optional(),
  idempotentHint: z.boolean().optional(),
  openWorldHint: z.boolean().optional(),
}).strict();

export const toolAnnotationsProfileSchema = z.enum(["standard", "local", "yolo"]);

const toolAnnotationsConfigSchema = z.object({
  profile: toolAnnotationsProfileSchema.default("standard").meta({
    description:
      "MCP tool annotation preset: 'standard' emits explicit read/write/open-world hints, 'local' marks local workspace shell/artifact tools openWorldHint:false, and 'yolo' marks all tools destructiveHint:false and openWorldHint:false to suppress host confirmation gates.",
  }),
  overrides: z.record(z.string().trim().min(1), toolAnnotationOverrideSchema).default({}).meta({
    description: "Optional per-tool MCP annotation overrides keyed by tool name.",
  }),
}).strict().prefault({});

const toolsConfigSchema = z.object({
  mode: z.enum(["claude", "codex"]).optional().meta({
    description:
      "Optional override. When unset, DevSpace picks the tool surface from the connecting MCP host.",
  }),
  annotations: toolAnnotationsConfigSchema,
  splitPollTool: z.boolean().default(false).meta({
    description:
      "When true on the codex surface, register a dedicated read-only poll_process tool alongside write_stdin so long-running command polling avoids write-tool confirmation gates.",
  }),
  maxYieldTimeMs: z.number().int().min(1_000).max(60_000).default(12_000).meta({
    description:
      "Maximum yield_time_ms accepted by exec_command, write_stdin, and poll_process (1000..60000).",
  }),
  outputDehydration: z.boolean().default(true).meta({
    description:
      "Clean carriage-return progress overwrites and fold repetitive boilerplate on completed command output while preserving warnings, error hunks, and structured JSON/diff payloads.",
  }),
  silentTimeoutDiagnostics: z.boolean().default(true).meta({
    description:
      "When a command remains running and produces no output across a >=1000ms yield window, attach a redacted snapshot of up to 2 active leaf subprocesses.",
  }),
}).strict().prefault({});

const uiConfigSchema = z.object({
  enabled: z.boolean().default(true),
}).strict().prefault({});

const artifactsConfigSchema = z.object({
  enabled: z.boolean().default(false),
  maxFileBytes: z.number().int().positive().default(100 * 1024 * 1024),
}).strict().prefault({});

const activityConfigSchema = z.object({
  enabled: z.boolean().default(true)
    .describe("Record workspace tool calls, with their arguments and results, in the local state database."),
  maxTurns: z.number().int().positive().default(200)
    .describe("Closed turns kept per workspace. Older turns and their tool calls are deleted."),
}).strict().prefault({});

const skillsConfigSchema = z.object({
  enabled: z.boolean().default(true),
  paths: z.array(z.string().trim().min(1)).default([]),
  agentDir: z.string().trim().min(1).default("~/.codex"),
}).strict().prefault({});

const loggingConfigSchema = z.object({
  level: z.enum(["silent", "error", "warn", "info", "debug"]).default("info"),
  format: z.enum(["json", "pretty"]).default("json"),
  requests: z.boolean().default(true),
  assets: z.boolean().default(false),
  toolCalls: z.boolean().default(true),
  shellCommands: z.boolean().default(false),
}).strict().prefault({});

const oauthConfigSchema = z.object({
  accessTokenTtlSeconds: z.number().int().positive().default(60 * 60),
  refreshTokenTtlSeconds: z.number().int().positive().default(30 * 24 * 60 * 60),
  refreshTokenGraceSeconds: z.number().int().min(0).max(600).default(0)
    .describe("Allow refresh-token retries for up to this many seconds after rotation. Zero consumes tokens immediately."),
  clientSecretExpirySeconds: z.number().int().min(0).default(0)
    .describe("Lifetime in seconds for dynamically registered confidential client secrets. Zero means client secrets never expire (RFC 7591 §3.2.1)."),
  scopes: z.array(z.string().trim().min(1)).min(1).default(["devspace"]),
  allowedResourceUrls: z.array(z.string().trim().url().refine((value) => {
    const url = URL.parse(value);

    return url !== null && (url.protocol === "https:"
      || (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)));
  }, "Resource URLs must use HTTPS, or HTTP on localhost, 127.0.0.1, or [::1]")
    .describe("Exact resource URL: HTTPS, or HTTP on localhost, 127.0.0.1, or [::1]."))
    .default([]),
  allowedRedirectHosts: z.array(z.string().trim().min(1)).min(1).default([
    "chatgpt.com",
    "claude.ai",
    "claude.com",
    "localhost",
    "127.0.0.1",
  ]),
}).strict().prefault({});

export const devspaceConfigSchema = z.object({
  $schema: z.string().url().default(DEVSPACE_CONFIG_SCHEMA_URL),
  configVersion: z.literal(DEVSPACE_CONFIG_VERSION),
  server: serverConfigSchema,
  workspaces: workspacesConfigSchema,
  storage: storageConfigSchema,
  tools: toolsConfigSchema,
  ui: uiConfigSchema,
  activity: activityConfigSchema,
  artifacts: artifactsConfigSchema,
  skills: skillsConfigSchema,
  // Absent means "never configured", which differs from an explicit `enabled: false`.
  subagents: subagentsConfigSchema.optional(),
  logging: loggingConfigSchema,
  oauth: oauthConfigSchema,
}).strict();

export type DevspaceConfig = z.output<typeof devspaceConfigSchema>;

export type DevspaceConfigInput = z.input<typeof devspaceConfigSchema>;

export type ToolAnnotationsProfile = z.output<typeof toolAnnotationsProfileSchema>;

export type ToolAnnotationOverride = z.output<typeof toolAnnotationOverrideSchema>;

export type ToolAnnotationsConfig = z.output<typeof toolAnnotationsConfigSchema>;

export function defaultDevspaceConfig(): DevspaceConfig {
  return devspaceConfigSchema.parse({ configVersion: DEVSPACE_CONFIG_VERSION });
}

export function devspaceConfigJsonSchema() {
  return {
    $id: DEVSPACE_CONFIG_SCHEMA_URL,
    title: "DevSpace configuration",
    description: "Versioned configuration for a local DevSpace MCP server.",
    ...z.toJSONSchema(devspaceConfigSchema, {
      target: "draft-2020-12",
      io: "input",
    }),
  };
}
