import { opendir } from "node:fs/promises";
import { join } from "node:path";

const SKIPPED_CONTEXT_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  ".devspace",
  "node_modules",
  "dist",
  "build",
  ".next",
  ".turbo",
  ".cache",
]);

const CONTEXT_FILE_NAMES = new Set(["AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD"]);

export interface InstructionDiscoveryLimits {
  maxDirectories: number;
  maxEntries: number;
  maxDurationMs: number;
}

export const DEFAULT_INSTRUCTION_DISCOVERY_LIMITS: InstructionDiscoveryLimits = {
  maxDirectories: 2_000,
  maxEntries: 10_000,
  maxDurationMs: 1_000,
};

export interface DiscoveredInstructionFile {
  path: string;
  name: string;
}

export interface InstructionDiscoveryResult {
  files: DiscoveredInstructionFile[];
  complete: boolean;
  skippedNestedRepositories: boolean;
}

const INCOMPLETE_DISCOVERY_NOTE = "Instruction discovery stopped early because the directory is too large. This list is incomplete. Open the specific project directory before relying on instructions that were not listed.";
const NESTED_REPOSITORY_NOTE = "Instruction files inside nested Git repositories were not scanned. Open that repository before relying on instructions that were not listed.";

export function instructionDiscoveryNote(
  result: Pick<InstructionDiscoveryResult, "complete" | "skippedNestedRepositories">,
): string | undefined {
  if (!result.complete) return INCOMPLETE_DISCOVERY_NOTE;

  if (result.skippedNestedRepositories) return NESTED_REPOSITORY_NOTE;

  return undefined;
}

/**
 * Find nested instruction files without walking through an entire filesystem.
 *
 * The opened workspace root is scanned normally, including when that root is
 * itself a Git repository. A child directory with a `.git` file or directory
 * contributes only the instruction files directly inside it. A time, directory,
 * and entry budget stops a remaining huge tree before an MCP client gives up.
 * One stalled filesystem read is not cancelled by the time budget.
 */
export async function discoverWorkspaceInstructions(
  root: string,
  limits: InstructionDiscoveryLimits = DEFAULT_INSTRUCTION_DISCOVERY_LIMITS,
): Promise<InstructionDiscoveryResult> {
  const files: DiscoveredInstructionFile[] = [];
  let complete = true;
  let skippedNestedRepositories = false;
  let directories = 0;
  let entriesVisited = 0;
  const deadline = performance.now() + limits.maxDurationMs;

  async function walk(directory: string, isRoot: boolean): Promise<void> {
    if (!complete) return;

    if (directories >= limits.maxDirectories || performance.now() >= deadline) {
      complete = false;

      return;
    }

    directories++;
    let handle;

    try {
      handle = await opendir(directory);
    } catch {
      return;
    }

    const subdirectories: string[] = [];
    let sawGit = false;

    try {
      while (complete) {
        if (entriesVisited >= limits.maxEntries || performance.now() >= deadline) {
          complete = false;
          break;
        }

        const entry = await handle.read();

        if (entry === null) break;

        entriesVisited++;

        if (entry.name === ".git") sawGit = true;

        const path = join(directory, entry.name);

        if (entry.isDirectory()) {
          if (!SKIPPED_CONTEXT_DIRS.has(entry.name)) subdirectories.push(path);
          continue;
        }

        if (entry.isFile() && CONTEXT_FILE_NAMES.has(entry.name)) {
          files.push({ path, name: entry.name });
        }
      }
    } finally {
      await handle.close();
    }

    if (!complete) return;

    if (sawGit && !isRoot) {
      skippedNestedRepositories = true;

      return;
    }

    for (const subdirectory of subdirectories) {
      await walk(subdirectory, false);

      if (!complete) return;
    }
  }

  await walk(root, true);

  return { files, complete, skippedNestedRepositories };
}
