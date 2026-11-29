import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { discoverWorkspaceInstructions } from "./workspace-instruction-discovery.js";

test("discovery keeps instructions inside the opened repository", async (t) => {
  const root = await tempRoot(t);
  await mkdir(join(root, ".git"));
  await mkdir(join(root, "nested"));
  await writeFile(join(root, "nested", "AGENTS.md"), "nested\n");
  await writeFile(join(root, "nested", "CLAUDE.md"), "claude\n");

  const discovered = await discoverWorkspaceInstructions(root);

  assert.equal(discovered.complete, true);
  assert.equal(discovered.skippedNestedRepositories, false);
  assert.deepEqual(
    discovered.files.map((file) => file.path).sort(),
    [join(root, "nested", "AGENTS.md"), join(root, "nested", "CLAUDE.md")].sort(),
  );
});

test("discovery does not enter a nested git repository", async (t) => {
  const root = await tempRoot(t);
  const repo = join(root, "project");
  await mkdir(join(repo, ".git"), { recursive: true });
  await mkdir(join(repo, "pkg"));
  await writeFile(join(repo, "AGENTS.md"), "project\n");
  await writeFile(join(repo, "pkg", "AGENTS.md"), "deep\n");
  await mkdir(join(root, "notes"));
  await writeFile(join(root, "notes", "CLAUDE.md"), "notes\n");

  const discovered = await discoverWorkspaceInstructions(root);

  assert.equal(discovered.complete, true);
  assert.equal(discovered.skippedNestedRepositories, true);
  assert.deepEqual(
    discovered.files.map((file) => file.path).sort(),
    [join(repo, "AGENTS.md"), join(root, "notes", "CLAUDE.md")].sort(),
  );
});

test("a git worktree file is also a nested repository boundary", async (t) => {
  const root = await tempRoot(t);
  const repo = join(root, "worktree");
  await mkdir(repo);
  await writeFile(join(repo, ".git"), "gitdir: /elsewhere\n");
  await mkdir(join(repo, "src"));
  await writeFile(join(repo, "AGENTS.md"), "worktree\n");
  await writeFile(join(repo, "src", "AGENTS.md"), "deep\n");

  const discovered = await discoverWorkspaceInstructions(root);

  assert.deepEqual(discovered.files.map((file) => file.path), [join(repo, "AGENTS.md")]);
  assert.equal(discovered.skippedNestedRepositories, true);
});

test("discovery stops when the directory budget is exhausted", async (t) => {
  const root = await tempRoot(t);
  await mkdir(join(root, "a", "b"), { recursive: true });
  await writeFile(join(root, "a", "b", "AGENTS.md"), "deep\n");
  await writeFile(join(root, "AGENTS.md"), "root\n");

  const discovered = await discoverWorkspaceInstructions(root, {
    maxDirectories: 1,
    maxEntries: 10_000,
    maxDurationMs: 1_000,
  });

  assert.equal(discovered.complete, false);
  assert.deepEqual(discovered.files.map((file) => file.path), [join(root, "AGENTS.md")]);
});

async function tempRoot(t: TestContext): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "devspace-instruction-discovery-"));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });

  return root;
}
