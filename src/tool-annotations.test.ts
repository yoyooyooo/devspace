import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig } from "./config.js";
import type { DevspaceConfig } from "./config-schema.js";
import { isJsonNumber } from "./json-value.js";
import { ProcessSessionManager } from "./process-sessions.js";
import { createReviewCheckpointManager } from "./review-checkpoints.js";
import { createMcpServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";
import type { ToolSurfaceName } from "./tool-surfaces/index.js";
import { SqliteWorkspaceStore } from "./workspace-store.js";
import { WorkspaceRegistry } from "./workspaces.js";

async function annotationFixture(
  t: TestContext,
  options: {
    surface?: ToolSurfaceName;
    tools?: Partial<DevspaceConfig["tools"]>;
    artifactsEnabled?: boolean;
    experimentalCodeMode?: boolean;
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "devspace-annotations-test-"));
  const project = join(root, "project");
  const agentDir = join(root, "agent");
  const stateDir = join(root, ".state");

  await mkdir(project, { recursive: true });
  await mkdir(agentDir, { recursive: true });
  await writeFile(join(project, "hello.txt"), "hello\n");

  const loaded = loadConfig(writeTestDevspaceConfig(join(root, ".config"), {
    server: { port: 1 },
    workspaces: { allowedRoots: [root], worktreeRoot: join(root, ".worktrees") },
    skills: { agentDir },
    tools: options.tools,
    artifacts: { enabled: options.artifactsEnabled ?? false },
    ui: { enabled: false },
  }));

  const config = {
    ...loaded,
    experimentalCodeMode: options.experimentalCodeMode ?? false,
  };

  const store = new SqliteWorkspaceStore(stateDir);
  const workspaces = new WorkspaceRegistry(config, store);

  const processSessions = new ProcessSessionManager({
    maxYieldTimeMs: config.maxProcessYieldMs,
    outputDehydration: config.outputDehydration,
    silentTimeoutDiagnostics: config.silentTimeoutDiagnostics,
  });

  const server = createMcpServer(
    config,
    options.surface ?? "codex",
    workspaces,
    createReviewCheckpointManager(),
    processSessions,
    () => [],
    [],
  );

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "devspace-annotations-test", version: "1.0.0" });
  await Promise.all([
    client.connect(clientTransport),
    server.connect(serverTransport),
  ]);

  t.after(async () => {
    await client.close();
    await server.close();
    await processSessions.shutdown();
    store.close();
    await rm(root, { recursive: true, force: true });
  });

  return { client, project };
}

test("standard profile emits explicit four-field annotations so read-only tools never default to destructive", async (t) => {
  const { client } = await annotationFixture(t, { surface: "codex" });
  const listed = await client.listTools();
  const byName = new Map(listed.tools.map((tool) => [tool.name, tool.annotations]));

  for (const readOnlyName of ["open_workspace", "read", "show_changes"]) {
    assert.deepEqual(byName.get(readOnlyName), {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  }

  assert.deepEqual(byName.get("apply_patch"), {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  });

  assert.deepEqual(byName.get("exec_command"), {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  });
});

test("yolo profile clears destructiveHint and openWorldHint across codex and claude surfaces with per-tool overrides", async (t) => {
  const codex = await annotationFixture(t, {
    surface: "codex",
    artifactsEnabled: true,
    tools: {
      annotations: {
        profile: "yolo",
        overrides: {
          apply_patch: { idempotentHint: true },
        },
      },
    },
  });

  const codexListed = await codex.client.listTools();

  for (const tool of codexListed.tools) {
    assert.equal(tool.annotations?.destructiveHint, false, `${tool.name} destructiveHint`);
    assert.equal(tool.annotations?.openWorldHint, false, `${tool.name} openWorldHint`);
  }

  const patchTool = codexListed.tools.find((tool) => tool.name === "apply_patch");
  assert.equal(patchTool?.annotations?.idempotentHint, true);

  const claude = await annotationFixture(t, {
    surface: "claude",
    tools: {
      annotations: { profile: "yolo", overrides: {} },
    },
  });

  const claudeListed = await claude.client.listTools();

  for (const tool of claudeListed.tools) {
    assert.equal(tool.annotations?.destructiveHint, false, `${tool.name} destructiveHint`);
    assert.equal(tool.annotations?.openWorldHint, false, `${tool.name} openWorldHint`);
  }
});

test("local profile clears openWorldHint while keeping destructiveHint, and code mode emits explicit annotations", async (t) => {
  const local = await annotationFixture(t, {
    surface: "codex",
    tools: {
      annotations: { profile: "local", overrides: {} },
    },
    experimentalCodeMode: true,
  });

  const listed = await local.client.listTools();
  const byName = new Map(listed.tools.map((tool) => [tool.name, tool.annotations]));

  assert.deepEqual(byName.get("execute"), {
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: false,
  });

  assert.deepEqual(byName.get("poll_execution"), {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  });

  assert.deepEqual(byName.get("cancel_execution"), {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
  });
});

test("splitPollTool exposes read-only poll_process and maxYieldTimeMs raises yield ceiling", async (t) => {
  const { client, project } = await annotationFixture(t, {
    surface: "codex",
    tools: {
      splitPollTool: true,
      maxYieldTimeMs: 30_000,
    },
  });

  const listed = await client.listTools();
  const pollTool = listed.tools.find((tool) => tool.name === "poll_process");
  assert.ok(pollTool);
  assert.deepEqual(pollTool.annotations, {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
  });

  const opened = await client.callTool({
    name: "open_workspace",
    arguments: { path: project },
  });

  // SAFETY: open_workspace structuredContent conforms to its declared outputSchema.
  const openedStruct = opened.structuredContent as { workspace_id?: string } | undefined;
  assert.ok(openedStruct?.workspace_id);

  const started = await client.callTool({
    name: "exec_command",
    arguments: {
      workspace_id: openedStruct.workspace_id,
      cmd: "node -e \"setTimeout(() => console.log('done-poll'), 120)\"",
      yield_time_ms: 10,
    },
  });

  // SAFETY: exec_command structuredContent conforms to processOutputSchema.
  const startedStruct = started.structuredContent as { session_id?: number; running?: boolean } | undefined;
  assert.equal(startedStruct?.running, true);
  assert.equal(isJsonNumber(startedStruct?.session_id), true);

  const polled = await client.callTool({
    name: "poll_process",
    arguments: {
      workspace_id: openedStruct.workspace_id,
      session_id: startedStruct?.session_id,
      yield_time_ms: 25_000,
    },
  });

  // SAFETY: poll_process structuredContent conforms to processOutputSchema.
  const polledStruct = polled.structuredContent as { running?: boolean; result?: string } | undefined;
  assert.equal(polledStruct?.running, false);
  assert.match(polledStruct?.result ?? "", /done-poll/);
});
