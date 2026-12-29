import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfig } from "./config.js";
import { inspectActiveLeafProcesses } from "./process-inspector.js";
import { terminateProcessTree } from "./process-platform.js";
import { ProcessSessionManager } from "./process-sessions.js";
import { createReviewCheckpointManager } from "./review-checkpoints.js";
import { createMcpServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";
import { SqliteWorkspaceStore } from "./workspace-store.js";
import { WorkspaceRegistry } from "./workspaces.js";

const nodeExecutable = process.platform === "win32"
  ? `"${process.execPath}"`
  : JSON.stringify(process.execPath);

test(
  "inspectActiveLeafProcesses resolves deepest leaf child and redacts CLI secrets",
  { skip: process.platform !== "darwin" && process.platform !== "linux" },
  async (t) => {
    const fakeGithubToken = "ghp_secretTokenValue1234567890abcdef";

    const child = spawn(
      "/bin/sh",
      [
        "-c",
        `${nodeExecutable} -e "setTimeout(() => {}, 15000)" -- --token ${fakeGithubToken} --password "probealpha probebeta"; true`,
      ],
      {
        detached: true,
        stdio: "ignore",
      },
    );

    t.after(() => {
      terminateProcessTree(child, "SIGKILL", true);
    });

    assert.ok(child.pid);

    let leaves = inspectActiveLeafProcesses({ rootPid: child.pid });

    for (let attempt = 0; attempt < 15; attempt += 1) {
      const hasLeafChild = leaves.some((leaf) => leaf.pid !== child.pid);

      if (hasLeafChild) break;

      await new Promise((resolve) => setTimeout(resolve, 40));
      leaves = inspectActiveLeafProcesses({ rootPid: child.pid });
    }

    assert.ok(leaves.length >= 1);
    const primaryLeaf = leaves[0]!;
    assert.notEqual(primaryLeaf.pid, child.pid);
    assert.equal(primaryLeaf.command.includes(fakeGithubToken), false);
    assert.equal(primaryLeaf.command.includes("probebeta"), false);
    assert.match(primaryLeaf.command, /\[redacted\]/);
    assert.ok((primaryLeaf.rssMb ?? 0) > 0);
  },
);

test(
  "inspectActiveLeafProcesses succeeds inside macOS sandbox-exec where setuid /bin/ps fails with EPERM",
  { skip: process.platform !== "darwin" || !existsSync("/usr/bin/sandbox-exec") },
  async (t) => {
    const psInCurrentProcess = spawnSync("/bin/ps", ["-p", String(process.pid)]);

    if (psInCurrentProcess.status !== 0) {
      // Already running inside macOS Seatbelt (nested sandbox_apply is disallowed by XNU).
      const child = spawn("/bin/sh", ["-c", "sleep 10"], { detached: true, stdio: "ignore" });

      t.after(() => {
        terminateProcessTree(child, "SIGKILL", true);
      });

      assert.ok(child.pid);
      let leaves = inspectActiveLeafProcesses({ rootPid: child.pid });

      for (let attempt = 0; attempt < 20; attempt += 1) {
        if (leaves.some((leaf) => leaf.command.includes("sleep"))) break;

        await new Promise((resolve) => setTimeout(resolve, 40));
        leaves = inspectActiveLeafProcesses({ rootPid: child.pid });
      }

      assert.ok(leaves.length >= 1);
      assert.ok(leaves.some((leaf) => leaf.command.includes("sleep")));

      return;
    }

    const verifyScript = `
      import assert from "node:assert/strict";
      import { spawn, spawnSync } from "node:child_process";
      import { inspectActiveLeafProcesses } from "./src/process-inspector.ts";

      const psCheck = spawnSync("/bin/ps", ["-p", String(process.pid)]);
      assert.notEqual(psCheck.status, 0, "Expected setuid /bin/ps to fail inside sandbox-exec");

      const child = spawn("/bin/sh", ["-c", "sleep 10"], { detached: true, stdio: "ignore" });
      try {
        let leaves = [];
        for (let i = 0; i < 20; i += 1) {
          await new Promise((r) => setTimeout(r, 40));
          leaves = inspectActiveLeafProcesses({ rootPid: child.pid });
          if (leaves.some((leaf) => leaf.command.includes("sleep"))) break;
        }
        assert.ok(leaves.length >= 1, "Expected non-empty active leaf snapshot under sandbox-exec");
        assert.ok(leaves.some((leaf) => leaf.command.includes("sleep")));
      } finally {
        try { process.kill(-child.pid, "SIGKILL"); } catch {}
      }
    `;

    const run = spawnSync(
      "/usr/bin/sandbox-exec",
      [
        "-p",
        "(version 1) (allow default)",
        process.execPath,
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        verifyScript,
      ],
      {
        cwd: process.cwd(),
        encoding: "utf8",
        timeout: 15_000,
      },
    );

    assert.equal(run.status, 0, `sandbox-exec probe failed:\nstdout=${run.stdout}\nstderr=${run.stderr}`);
  },
);

async function createProcessMcpFixture(t: TestContext, experimentalCodeMode = false) {
  const root = await mkdtemp(join(tmpdir(), "devspace-proc-feature-test-"));
  const project = join(root, "project");
  const agentDir = join(root, "agent");
  const stateDir = join(root, ".state");

  await mkdir(project, { recursive: true });
  await mkdir(agentDir, { recursive: true });
  await writeFile(join(project, "README.md"), "# Test\n");

  const loaded = loadConfig(writeTestDevspaceConfig(join(root, ".config"), {
    server: { port: 1 },
    workspaces: { allowedRoots: [root], worktreeRoot: join(root, ".worktrees") },
    skills: { agentDir },
    tools: {
      splitPollTool: true,
      maxYieldTimeMs: 25_000,
    },
    ui: { enabled: false },
  }));

  const config = {
    ...loaded,
    experimentalCodeMode,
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
    "codex",
    workspaces,
    createReviewCheckpointManager(),
    processSessions,
    () => [],
    [],
  );

  const client = new Client({ name: "process-feature-test", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  t.after(async () => {
    await client.close();
    await server.close();
    await processSessions.shutdown();
    store.close();
    await rm(root, { recursive: true, force: true });
  });

  return { client, project };
}

test("ProcessSessionManager rescues middle errors in >120KB failing logs before token truncation", async (t) => {
  const manager = new ProcessSessionManager();

  t.after(async () => {
    await manager.shutdown();
  });

  const script = [
    "const pad = 'building_subcrate_module_with_verbose_trace_padding_0123456789abcdef';",
    "for (let i = 1; i <= 1700; i++) {",
    "  if (i === 850) console.error('FATAL: compilation failed in src/core/kernel.ts:99:12');",
    "  else console.log(i + ' ' + pad);",
    "}",
    "process.exit(2);",
  ].join(" ");

  const snapshot = await manager.start({
    workspaceId: "ws-large-fail",
    cwd: process.cwd(),
    command: `${nodeExecutable} -e ${JSON.stringify(script)}`,
    yieldTimeMs: 10_000,
  });

  assert.equal(snapshot.running, false);
  assert.equal(snapshot.exitCode, 2);
  assert.equal(snapshot.outputDehydrated, true);
  assert.equal(snapshot.outputTruncated, false);
  assert.match(snapshot.output, /FATAL: compilation failed in src\/core\/kernel\.ts:99:12/);
});

test("ProcessSessionManager preserves multi-drain JSON documents across start and final write", async (t) => {
  const manager = new ProcessSessionManager();

  t.after(async () => {
    await manager.shutdown();
  });

  const script = [
    "const nl = String.fromCharCode(10);",
    "process.stdout.write('[' + nl);",
    "setTimeout(() => {",
    "  const items = [];",
    "  for (let i = 0; i < 90; i++) items.push(JSON.stringify({ id: i, note: 'ok test_case_' + i + ' (4ms) padding_0123456789' }));",
    "  process.stdout.write(items.join(',' + nl) + nl + ']' + nl);",
    "  process.exit(0);",
    "}, 140);",
  ].join(" ");

  const first = await manager.start({
    workspaceId: "ws-split-json",
    cwd: process.cwd(),
    command: `${nodeExecutable} -e ${JSON.stringify(script)}`,
    yieldTimeMs: 40,
  });

  assert.equal(first.running, true);
  assert.ok(first.sessionId);

  const second = await manager.write({
    workspaceId: "ws-split-json",
    sessionId: first.sessionId,
    yieldTimeMs: 3_000,
  });

  assert.equal(second.running, false);
  assert.equal(second.outputDehydrated, undefined);
  const combined = `${first.output}${second.output}`;
  // SAFETY: The test child writes a JSON array of `{ id: number }` objects.
  const parsed = JSON.parse(combined) as Array<{ id: number }>;
  assert.equal(parsed.length, 90);
});

test("MCP and Code Mode validate dehydrated outputs, raw_output bypass, and silent-timeout leaf snapshots", async (t) => {
  const { client, project } = await createProcessMcpFixture(t, true);

  const opened = await client.callTool({
    name: "open_workspace",
    arguments: { path: project },
  });

  // SAFETY: open_workspace structuredContent conforms to its declared outputSchema.
  const openedStruct = opened.structuredContent as { workspace_id?: string } | undefined;
  const workspaceId = openedStruct?.workspace_id;
  assert.ok(workspaceId);

  // 1. Verify Code Mode schema validation on both dehydrated exit and silent timeout.
  const codeRun = await client.callTool({
    name: "execute",
    arguments: {
      workspace_id: workspaceId,
      yield_time_ms: 10_000,
      code: `
        const noisy = await tools.exec_command({
          cmd: ${JSON.stringify(`${nodeExecutable} -e "for (let i = 0; i < 120; i++) console.log('ok test_case_' + i + ' (3ms) routine passing line padding_0123456789'); console.log('Summary: 120 passed');"`)}
        });
        const raw = await tools.exec_command({
          cmd: ${JSON.stringify(`${nodeExecutable} -e "for (let i = 0; i < 80; i++) console.log('same-line-padding-0123456789');"`)} ,
          raw_output: true
        });
        const silent = await tools.exec_command({
          cmd: ${JSON.stringify(`${nodeExecutable} -e "setTimeout(() => {}, 15000)"`)},
          yield_time_ms: 1100
        });
        if (silent.session_id) {
          await tools.write_stdin({ session_id: silent.session_id, chars: "\\u0003" });
        }
        return {
          noisyDehydrated: noisy.output_dehydrated,
          rawDehydrated: raw.output_dehydrated ?? false,
          silentRunning: silent.running,
          silentActiveCount: silent.active_processes?.length ?? 0,
          silentResultText: silent.result
        };
      `,
    },
  });

  assert.notEqual(codeRun.isError, true);

  // SAFETY: execute structuredContent contains the returned script value under output/result.
  const codeText = JSON.stringify(codeRun.structuredContent ?? codeRun.content);
  assert.match(codeText, /"noisyDehydrated":true/);
  assert.match(codeText, /"rawDehydrated":false/);
  assert.match(codeText, /"silentRunning":true/);

  if (process.platform === "darwin" || process.platform === "linux") {
    assert.match(codeText, /active leaf:/);
  }
});

test("direct MCP poll_process honors raw_output bypass without stripping ANSI codes", async (t) => {
  const { client, project } = await createProcessMcpFixture(t, false);

  const opened = await client.callTool({
    name: "open_workspace",
    arguments: { path: project },
  });

  // SAFETY: open_workspace structuredContent conforms to its declared outputSchema.
  const openedStruct = opened.structuredContent as { workspace_id?: string } | undefined;
  const workspaceId = openedStruct?.workspace_id;
  assert.ok(workspaceId);

  const startedBg = await client.callTool({
    name: "exec_command",
    arguments: {
      workspace_id: workspaceId,
      cmd: `${nodeExecutable} -e "setTimeout(() => { process.stdout.write('\\u001b[32mok\\u001b[0m\\n'); }, 80)"`,
      yield_time_ms: 0,
    },
  });

  // SAFETY: exec_command structuredContent conforms to processOutputSchema.
  const bgStruct = startedBg.structuredContent as { session_id?: number } | undefined;
  assert.ok(bgStruct?.session_id);

  const polledRaw = await client.callTool({
    name: "poll_process",
    arguments: {
      workspace_id: workspaceId,
      session_id: bgStruct.session_id,
      yield_time_ms: 3_000,
      raw_output: true,
    },
  });

  // SAFETY: poll_process structuredContent conforms to processOutputSchema.
  const polledRawStruct = polledRaw.structuredContent as { running?: boolean; result?: string } | undefined;
  assert.equal(polledRawStruct?.running, false);
  assert.equal((polledRawStruct?.result ?? "").includes("\u001b[32mok\u001b[0m"), true);
});
