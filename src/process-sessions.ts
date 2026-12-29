import { optionalFields } from "./json-value.js";
import { AsyncLocalStorage } from "node:async_hooks";
import { spawn } from "node:child_process";
import { cleanTerminalStream, dehydrateProcessOutput, hasStructuredPrefix } from "./process-dehydrate.js";
import {
  inspectActiveLeafProcesses,
  primeProcessCpuSamples,
  type ActiveLeafProcess,
  type CpuSample,
} from "./process-inspector.js";
import { resolveShellCommand, terminateProcessTree } from "./process-platform.js";

const DEFAULT_EXEC_YIELD_MS = 10_000;
const DEFAULT_INTERACTIVE_YIELD_MS = 250;
const DEFAULT_POLL_YIELD_MS = 5_000;
const MIN_DIAGNOSTIC_WAIT_MS = 1_000;
export const MAX_PROCESS_YIELD_MS = 12_000;
export const MAX_CONFIGURABLE_PROCESS_YIELD_MS = 60_000;
const DEFAULT_MAX_OUTPUT_TOKENS = 10_000;
const DEFAULT_BUFFER_CHARACTERS = 1_000_000;
const COMPLETED_SESSION_TTL_MS = 5 * 60 * 1_000;
const DEFAULT_IDLE_SESSION_TTL_MS = 5 * 60 * 1_000;
const DEFAULT_COLUMNS = 80;
const DEFAULT_ROWS = 24;
const OWNER_TERMINATE_GRACE_MS = 2_000;
const OWNER_KILL_WAIT_MS = 2_000;

async function allExitWithin(sessions: ProcessSession[], ms: number): Promise<boolean> {
  let timer: NodeJS.Timeout | undefined;

  try {
    return await Promise.race([
      Promise.all(sessions.map((session) => session.exitPromise)).then(() => true),
      new Promise<boolean>((resolve) => { timer = setTimeout(() => resolve(false), ms); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface StartCommandInput {
  workspaceId: string;
  command: string;
  cwd: string;
  workspaceRoot?: string;
  tty?: boolean;
  columns?: number;
  rows?: number;
  yieldTimeMs?: number;
  maxOutputTokens?: number;
  rawOutput?: boolean;
}

export interface WriteStdinInput {
  workspaceId: string;
  sessionId: number;
  chars?: string;
  columns?: number;
  rows?: number;
  yieldTimeMs?: number;
  maxOutputTokens?: number;
  rawOutput?: boolean;
  signal?: AbortSignal;
}

export interface ProcessSnapshot {
  sessionId?: number;
  output: string;
  outputTruncated: boolean;
  outputDehydrated?: boolean;
  dehydratedLines?: number;
  activeProcesses?: ActiveLeafProcess[];
  waitedMs?: number;
  running: boolean;
  exitCode?: number;
  signal?: string;
  wallTimeMs: number;
}

interface ConsumeOptions {
  maxOutputTokens?: number;
  rawOutput?: boolean;
  requestedYieldMs?: number;
  waitedMs?: number;
}

interface ManagedProcess {
  pid?: number;
  detached: boolean;
  write(data: string): void;
  closeInput?(): void;
  forceFinish?(): void;
  kill(signal?: NodeJS.Signals): void;
  resize?(columns: number, rows: number): void;
}

interface ProcessSession {
  id: number;
  workspaceId: string;
  isPty: boolean;
  process?: ManagedProcess;
  terminate: () => void;
  startedAt: number;
  columns: number;
  rows: number;
  buffer: HeadTailBuffer;
  drainedChunksCount: number;
  structuredStreamActive: boolean;
  cpuSamples: Map<number, CpuSample>;
  running: boolean;
  interruptCount: number;
  exitCode?: number;
  signal?: string;
  exitPromise: Promise<void>;
  resolveExit: () => void;
  idleTimer?: NodeJS.Timeout;
  killTimer?: NodeJS.Timeout;
  forceFinishTimer?: NodeJS.Timeout;
  cleanupTimer?: NodeJS.Timeout;
}

export interface ProcessSessionManagerOptions {
  maxBufferCharacters?: number;
  completedSessionTtlMs?: number;
  idleSessionTtlMs?: number;
  terminateGraceMs?: number;
  maxYieldTimeMs?: number;
  outputDehydration?: boolean;
  silentTimeoutDiagnostics?: boolean;
}

function boundedInteger(value: number | undefined, fallback: number, maximum: number): number {
  if (value === undefined) return Math.min(fallback, maximum);

  if (!Number.isFinite(value) || value < 0) {
    throw new Error("Duration and output limits must be non-negative.");
  }

  return Math.min(Math.floor(value), maximum);
}

function terminalSize(value: number | undefined, fallback: number): number {
  if (value === undefined) return fallback;

  if (!Number.isInteger(value) || value < 1 || value > 1_000) {
    throw new Error("Terminal dimensions must be integers between 1 and 1000.");
  }

  return value;
}

function processEnvironment(input?: {
  workspaceId?: string;
  workspaceRoot?: string;
}) {
  return {
    ...Object.fromEntries(
      Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined),
    ),
    NO_COLOR: "1",
    TERM: "dumb",
    PAGER: "cat",
    GIT_PAGER: "cat",
    GH_PAGER: "cat",
    CODEX_CI: "1",
    LANG: process.env.LANG ?? "C.UTF-8",
    LC_ALL: process.env.LC_ALL ?? "C.UTF-8",
    ...optionalFields(input?.workspaceId ? { DEVSPACE_WORKSPACE_ID: input.workspaceId } : undefined),
    ...optionalFields(input?.workspaceRoot ? { DEVSPACE_WORKSPACE_ROOT: input.workspaceRoot } : undefined),
  };
}

function codePointLength(value: string): number {
  return Array.from(value).length;
}

function sliceCodePoints(value: string, start: number, end?: number): string {
  return Array.from(value).slice(start, end).join("");
}

function takeHead(value: string, count: number): string {
  if (count <= 0) return "";

  return sliceCodePoints(value, 0, count);
}

function takeTail(value: string, count: number): string {
  if (count <= 0) return "";
  const characters = Array.from(value);

  return characters.slice(Math.max(0, characters.length - count)).join("");
}

interface CharacterBudget {
  head: number;
  tail: number;
}

function splitBudget(maxCharacters: number): CharacterBudget {
  return {
    head: Math.ceil(maxCharacters / 2),
    tail: Math.floor(maxCharacters / 2),
  };
}

function formatHeadTail(head: string, tail: string, omittedCharacters: number): string {
  if (omittedCharacters <= 0) return head + tail;

  return `${head}\n... output truncated (${omittedCharacters} characters omitted) ...\n${tail}`;
}

export class HeadTailBuffer {
  private head = "";
  private tail = "";
  private totalCharacters = 0;

  constructor(private readonly maxCharacters: number) {
    if (!Number.isInteger(maxCharacters) || maxCharacters < 1) {
      throw new Error("Head/tail buffer limit must be a positive integer.");
    }
  }

  append(output: string): void {
    if (!output) return;

    const previousTotal = this.totalCharacters;
    this.totalCharacters += codePointLength(output);

    if (this.totalCharacters <= this.maxCharacters) {
      this.head += output;

      return;
    }

    const budget = splitBudget(this.maxCharacters);

    if (previousTotal <= this.maxCharacters) {
      const fullOutput = this.head + output;
      this.head = takeHead(fullOutput, budget.head);
      this.tail = takeTail(fullOutput, budget.tail);

      return;
    }

    this.tail = takeTail(this.tail + output, budget.tail);
  }

  hasOutput(): boolean {
    return this.totalCharacters > 0;
  }

  drainRaw(): RawDrainedOutput {
    const omittedByBuffer = Math.max(
      0,
      this.totalCharacters - codePointLength(this.head) - codePointLength(this.tail),
    );

    const retained = formatHeadTail(this.head, this.tail, omittedByBuffer);
    this.head = "";
    this.tail = "";
    this.totalCharacters = 0;

    return { retained, omittedByBuffer };
  }

  drain(maxCharacters: number): TruncatedOutput {
    if (!Number.isInteger(maxCharacters) || maxCharacters < 1) {
      throw new Error("Output limit must be a positive integer.");
    }

    const { retained, omittedByBuffer } = this.drainRaw();
    const output = truncateOutput(retained, maxCharacters);
    const truncated = omittedByBuffer > 0 || output.truncated;

    return { output: output.output, truncated };
  }
}

interface RawDrainedOutput {
  retained: string;
  omittedByBuffer: number;
}

interface TruncatedOutput {
  output: string;
  truncated: boolean;
}

function truncateOutput(output: string, maxCharacters: number): TruncatedOutput {
  const outputCharacters = codePointLength(output);

  if (outputCharacters <= maxCharacters) return { output, truncated: false };

  const marker = "\n... output truncated ...\n";
  const markerCharacters = codePointLength(marker);
  const available = Math.max(0, maxCharacters - markerCharacters);
  const budget = splitBudget(available);

  return {
    output: takeHead(output, budget.head) + marker + takeTail(output, budget.tail),
    truncated: true,
  };
}

/**
 * Groups the commands started on behalf of one caller, such as a Code Mode script.
 * Commands are adopted as soon as they spawn, so terminate() also covers a command
 * whose exec_command call has not returned its session ID yet.
 */
export class ProcessOwner {
  private readonly sessions = new Set<ProcessSession>();
  private terminated = false;

  get isTerminated(): boolean {
    return this.terminated;
  }

  adopt(session: ProcessSession): void {
    this.sessions.add(session);
    void session.exitPromise.then(() => this.sessions.delete(session));

    if (this.terminated && session.running) session.terminate();
  }

  /**
   * Stops every adopted command. Resolves with how many commands were killed
   * but never confirmed their exit: a descendant that left the process group
   * (e.g. via setsid) can keep inherited output open indefinitely, so the
   * final wait is bounded and reported instead of treated as success.
   */
  async terminate(): Promise<number> {
    this.terminated = true;
    const running = [...this.sessions].filter((session) => session.running);

    for (const session of running) session.process?.kill("SIGTERM");

    if (await allExitWithin(running, OWNER_TERMINATE_GRACE_MS)) return 0;

    for (const session of running) if (session.running) session.process?.kill("SIGKILL");
    await allExitWithin(running, OWNER_KILL_WAIT_MS);

    const unconfirmed = running.filter((session) => session.running).length;

    for (const session of running) {
      if (session.running) session.process?.forceFinish?.();
    }

    return unconfirmed;
  }
}

export class ProcessSessionManager {
  private readonly sessions = new Map<number, ProcessSession>();
  private readonly owners = new AsyncLocalStorage<ProcessOwner>();
  private readonly maxBufferCharacters: number;
  private readonly completedSessionTtlMs: number;
  private readonly idleSessionTtlMs: number;
  private readonly terminateGraceMs: number;
  private readonly maxYieldTimeMs: number;
  private readonly outputDehydration: boolean;
  private readonly silentTimeoutDiagnostics: boolean;
  private nextSessionId = 1;

  constructor(options: ProcessSessionManagerOptions = {}) {
    this.maxBufferCharacters = options.maxBufferCharacters ?? DEFAULT_BUFFER_CHARACTERS;
    this.completedSessionTtlMs = options.completedSessionTtlMs ?? COMPLETED_SESSION_TTL_MS;
    this.idleSessionTtlMs = options.idleSessionTtlMs ?? DEFAULT_IDLE_SESSION_TTL_MS;
    this.terminateGraceMs = options.terminateGraceMs ?? OWNER_TERMINATE_GRACE_MS;
    this.maxYieldTimeMs = options.maxYieldTimeMs === undefined
      ? MAX_PROCESS_YIELD_MS
      : Math.min(Math.max(1_000, Math.floor(options.maxYieldTimeMs)), MAX_CONFIGURABLE_PROCESS_YIELD_MS);
    this.outputDehydration = options.outputDehydration ?? true;
    this.silentTimeoutDiagnostics = options.silentTimeoutDiagnostics ?? true;
  }

  /** Runs fn so that every command it starts is adopted by owner. */
  runOwned<T>(owner: ProcessOwner, fn: () => T): T {
    return this.owners.run(owner, fn);
  }

  async start(input: StartCommandInput): Promise<ProcessSnapshot> {
    const owner = this.owners.getStore();

    if (owner?.isTerminated) throw new Error("The caller that owns this command was stopped.");
    const usePty = Boolean(input.tty) && process.platform !== "win32";
    const session = this.createSession(input, usePty);
    this.sessions.set(session.id, session);

    try {
      if (usePty) await this.startPty(session, input);
      else this.startPipe(session, input);
    } catch (error) {
      this.sessions.delete(session.id);
      throw error;
    }

    owner?.adopt(session);

    const yieldTimeMs = boundedInteger(input.yieldTimeMs, DEFAULT_EXEC_YIELD_MS, this.maxYieldTimeMs);
    const waitStartedAt = Date.now();

    if (this.silentTimeoutDiagnostics && yieldTimeMs >= MIN_DIAGNOSTIC_WAIT_MS && session.process?.pid) {
      primeProcessCpuSamples(session.process.pid, session.cpuSamples, waitStartedAt);
    }

    await this.waitForExit(session, yieldTimeMs);
    const waitedMs = Math.max(0, Date.now() - waitStartedAt);

    const snapshot = this.consume(session, {
      maxOutputTokens: input.maxOutputTokens,
      rawOutput: input.rawOutput,
      requestedYieldMs: yieldTimeMs,
      waitedMs,
    });

    if (!session.running) this.removeSession(session.id);
    else if (!session.killTimer) this.scheduleIdleTimer(session);

    return snapshot;
  }

  async write(input: WriteStdinInput): Promise<ProcessSnapshot> {
    input.signal?.throwIfAborted();
    const session = this.getOwnedSession(input.workspaceId, input.sessionId);
    this.clearIdleTimer(session);

    try {
      const chars = input.chars ?? "";

      const interactionRequested =
        chars.length > 0 || input.columns !== undefined || input.rows !== undefined;

      if (input.columns !== undefined || input.rows !== undefined) {
        session.columns = terminalSize(input.columns, session.columns);
        session.rows = terminalSize(input.rows, session.rows);

        if (!session.process?.resize) {
          throw new Error(`Process session ${session.id} is not a PTY and cannot be resized.`);
        }

        session.process.resize(session.columns, session.rows);
      }

      const interruptRequested = chars.includes("\u0003") && session.running;

      if (interruptRequested) {
        session.interruptCount += 1;

        if (session.interruptCount === 1) session.process?.kill("SIGINT");
        else this.terminateSessionProcess(session);
      }

      const writableChars = chars.replaceAll("\u0003", "");

      if (!session.isPty && writableChars.includes("\u0004")) {
        const beforeEof = writableChars.slice(0, writableChars.indexOf("\u0004"));

        if (beforeEof && session.running) session.process?.write(beforeEof);

        if (session.running) session.process?.closeInput?.();
      } else if (writableChars && session.running) {
        session.process?.write(writableChars);
      }

      let requestedYieldMs = 0;
      let waitedMs = 0;

      if ((interactionRequested || !session.buffer.hasOutput()) && session.running) {
        const fallback = interactionRequested ? DEFAULT_INTERACTIVE_YIELD_MS : DEFAULT_POLL_YIELD_MS;
        const yieldTimeMs = boundedInteger(input.yieldTimeMs, fallback, this.maxYieldTimeMs);
        const waitStartedAt = Date.now();

        if (
          this.silentTimeoutDiagnostics
          && yieldTimeMs >= MIN_DIAGNOSTIC_WAIT_MS
          && session.process?.pid
        ) {
          primeProcessCpuSamples(session.process.pid, session.cpuSamples, waitStartedAt);
        }

        requestedYieldMs = yieldTimeMs;
        await this.waitForExit(session, yieldTimeMs, input.signal);
        waitedMs = Math.max(0, Date.now() - waitStartedAt);
      }

      // A cancelled request must not drain output or discard the completed session.
      input.signal?.throwIfAborted();

      const snapshot = this.consume(session, {
        maxOutputTokens: input.maxOutputTokens,
        rawOutput: input.rawOutput,
        requestedYieldMs,
        waitedMs,
      });

      if (!session.running) this.removeSession(session.id);

      return snapshot;
    } finally {
      if (session.running && !session.killTimer && this.sessions.has(session.id)) {
        this.scheduleIdleTimer(session);
      }
    }
  }

  terminate(workspaceId: string, sessionId: number): void {
    const session = this.getOwnedSession(workspaceId, sessionId);

    if (session.running) this.terminateSessionProcess(session);
  }

  async shutdown(): Promise<void> {
    const running: ProcessSession[] = [];

    for (const session of this.sessions.values()) {
      this.clearSessionTimers(session);

      if (session.running) {
        running.push(session);
        session.process?.kill("SIGTERM");
      }
    }

    this.sessions.clear();

    if (running.length === 0) return;

    if (!await allExitWithin(running, this.terminateGraceMs)) {
      for (const session of running) {
        if (session.running) session.process?.kill("SIGKILL");
      }

      await allExitWithin(running, OWNER_KILL_WAIT_MS);
    }

    for (const session of running) {
      if (session.running) session.process?.forceFinish?.();
    }
  }

  private async waitForExit(
    session: ProcessSession,
    yieldTimeMs: number,
    signal?: AbortSignal,
  ): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    let onAbort: (() => void) | undefined;

    try {
      await Promise.race([
        session.exitPromise,
        new Promise<void>((resolve, reject) => {
          timer = setTimeout(resolve, yieldTimeMs);

          if (signal) {
            onAbort = () => reject(signal.reason);
            signal.addEventListener("abort", onAbort, { once: true });

            if (signal.aborted) onAbort();
          }
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);

      if (onAbort) signal?.removeEventListener("abort", onAbort);
    }
  }

  private createSession(input: StartCommandInput, isPty: boolean): ProcessSession {
    let resolveExit = (): void => undefined;

    const exitPromise = new Promise<void>((resolve) => {
      resolveExit = resolve;
    });

    const session: ProcessSession = {
      id: this.nextSessionId++,
      workspaceId: input.workspaceId,
      isPty,
      terminate: () => this.terminateSessionProcess(session),
      startedAt: Date.now(),
      columns: terminalSize(input.columns, DEFAULT_COLUMNS),
      rows: terminalSize(input.rows, DEFAULT_ROWS),
      buffer: new HeadTailBuffer(this.maxBufferCharacters),
      drainedChunksCount: 0,
      structuredStreamActive: false,
      cpuSamples: new Map(),
      running: true,
      interruptCount: 0,
      exitPromise,
      resolveExit,
    };

    return session;
  }

  private startPipe(session: ProcessSession, input: StartCommandInput): void {
    const shell = resolveShellCommand(input.command);
    const detached = process.platform !== "win32";

    const child = spawn(input.command, {
      cwd: input.cwd,
      env: processEnvironment({
        workspaceId: input.workspaceId,
        workspaceRoot: input.workspaceRoot,
      }),
      stdio: "pipe",
      windowsHide: true,
      detached,
      shell: shell.executable,
    });

    child.stdin.on("error", () => undefined);

    session.process = {
      pid: child.pid,
      detached,
      write: (data) => {
        if (!child.stdin.destroyed && child.stdin.writable) child.stdin.write(data);
      },
      closeInput: () => {
        if (!child.stdin.destroyed) child.stdin.end();
      },
      forceFinish: () => {
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
        this.finish(session, child.exitCode ?? undefined, child.signalCode ?? "SIGKILL");
      },
      kill: (signal = "SIGTERM") => terminateProcessTree(child, signal, detached),
      resize: input.tty ? () => undefined : undefined,
    };
    child.stdout.on("data", (data: Buffer) => this.append(session, data.toString("utf8")));
    child.stderr.on("data", (data: Buffer) => this.append(session, data.toString("utf8")));
    child.on("error", (error) => this.append(session, `${error.message}\n`));
    child.on("close", (code, signal) => this.finish(session, code ?? undefined, signal ?? undefined));
  }

  private async startPty(session: ProcessSession, input: StartCommandInput): Promise<void> {
    let nodePty: typeof import("@lydell/node-pty");

    try {
      nodePty = await import("@lydell/node-pty");
    } catch {
      throw new Error("PTY support requires the optional @lydell/node-pty dependency.");
    }

    const shell = resolveShellCommand(input.command);
    const detached = process.platform !== "win32";
    let pty: import("@lydell/node-pty").IPty;

    pty = nodePty.spawn(shell.executable, shell.args, {
      cwd: input.cwd,
      env: processEnvironment({
        workspaceId: input.workspaceId,
        workspaceRoot: input.workspaceRoot,
      }),
      name: "xterm-256color",
      cols: session.columns,
      rows: session.rows,
    });

    session.process = {
      pid: pty.pid,
      detached,
      write: (data) => pty.write(data),
      forceFinish: () => this.finish(session, undefined, "SIGKILL"),
      kill: (signal = "SIGTERM") => terminateProcessTree(
        {
          pid: pty.pid,
          kill: (nextSignal) => {
            pty.kill(nextSignal);

            return true;
          },
        },
        signal,
        detached,
      ),
      resize: (columns, rows) => pty.resize(columns, rows),
    };
    pty.onData((data) => this.append(session, data));
    pty.onExit(({ exitCode, signal }) => {
      this.finish(session, exitCode, signal === 0 ? undefined : String(signal));
    });
  }

  private scheduleIdleTimer(session: ProcessSession): void {
    this.clearIdleTimer(session);

    if (!session.running || this.idleSessionTtlMs <= 0) return;

    session.idleTimer = setTimeout(() => {
      session.idleTimer = undefined;

      if (!session.running) return;
      this.append(
        session,
        `\nProcess session timed out after ${this.idleSessionTtlMs}ms without write_stdin activity.\n`,
      );
      this.terminateSessionProcess(session);
    }, this.idleSessionTtlMs);
    session.idleTimer.unref();
  }

  private clearIdleTimer(session: ProcessSession): void {
    if (!session.idleTimer) return;
    clearTimeout(session.idleTimer);
    session.idleTimer = undefined;
  }

  private clearTerminationTimers(session: ProcessSession): void {
    if (session.killTimer) {
      clearTimeout(session.killTimer);
      session.killTimer = undefined;
    }

    if (session.forceFinishTimer) {
      clearTimeout(session.forceFinishTimer);
      session.forceFinishTimer = undefined;
    }
  }

  private clearSessionTimers(session: ProcessSession): void {
    this.clearIdleTimer(session);
    this.clearTerminationTimers(session);

    if (session.cleanupTimer) {
      clearTimeout(session.cleanupTimer);
      session.cleanupTimer = undefined;
    }
  }

  private terminateSessionProcess(session: ProcessSession): void {
    this.clearIdleTimer(session);

    if (!session.running) return;
    session.process?.kill("SIGTERM");

    if (session.killTimer) return;

    session.killTimer = setTimeout(() => {
      session.killTimer = undefined;

      if (!session.running) return;
      session.process?.kill("SIGKILL");

      session.forceFinishTimer = setTimeout(() => {
        session.forceFinishTimer = undefined;

        if (session.running) session.process?.forceFinish?.();
      }, OWNER_KILL_WAIT_MS);
      session.forceFinishTimer.unref();
    }, this.terminateGraceMs);
    session.killTimer.unref();
  }

  private finish(session: ProcessSession, exitCode?: number, signal?: string): void {
    if (!session.running) return;
    session.running = false;
    session.exitCode = exitCode;
    session.signal = signal;
    this.clearIdleTimer(session);
    this.clearTerminationTimers(session);
    session.resolveExit();
    session.cleanupTimer = setTimeout(
      () => this.sessions.delete(session.id),
      this.completedSessionTtlMs,
    );
    session.cleanupTimer.unref();
  }

  private append(session: ProcessSession, output: string): void {
    session.buffer.append(output);
  }

  private consume(session: ProcessSession, options: ConsumeOptions = {}): ProcessSnapshot {
    const limit = boundedInteger(options.maxOutputTokens, DEFAULT_MAX_OUTPUT_TOKENS, 100_000);
    const maxCharacters = Math.max(256, limit * 4);
    const { retained, omittedByBuffer } = session.buffer.drainRaw();
    const previousDrainedChunks = session.drainedChunksCount;

    if (retained.length > 0) {
      if (
        previousDrainedChunks === 0
        && !options.rawOutput
        && this.outputDehydration
        && hasStructuredPrefix(cleanTerminalStream(retained.slice(0, 2048)))
      ) {
        session.structuredStreamActive = true;
      }

      session.drainedChunksCount += 1;
    }

    const dehydrated = dehydrateProcessOutput({
      raw: retained,
      running: session.running,
      exitCode: session.exitCode,
      signal: session.signal,
      rawOutput: options.rawOutput,
      enabled: this.outputDehydration,
      isPartialDrain: previousDrainedChunks > 0,
      structuredStreamActive: session.structuredStreamActive,
    });

    const truncated = truncateOutput(dehydrated.output, maxCharacters);
    const outputTruncated = omittedByBuffer > 0 || truncated.truncated;
    const nowMs = Date.now();
    const requestedYieldMs = options.requestedYieldMs ?? 0;

    const shouldInspectSilentTimeout =
      this.silentTimeoutDiagnostics
      && session.running
      && requestedYieldMs >= MIN_DIAGNOSTIC_WAIT_MS
      && dehydrated.cleanedOutput.trim().length === 0
      && session.process?.pid !== undefined
      && session.process.pid > 0;

    const activeProcesses = shouldInspectSilentTimeout && session.process?.pid
      ? inspectActiveLeafProcesses({
          rootPid: session.process.pid,
          cpuSamples: session.cpuSamples,
          nowMs,
          sessionStartedAtMs: session.startedAt,
        })
      : undefined;

    const effectiveWaitMs = Math.max(options.waitedMs ?? 0, requestedYieldMs);

    return {
      sessionId: session.running ? session.id : undefined,
      output: truncated.output,
      outputTruncated,
      ...optionalFields(dehydrated.dehydrated ? { outputDehydrated: true } : undefined),
      ...optionalFields(dehydrated.omittedLines > 0 ? { dehydratedLines: dehydrated.omittedLines } : undefined),
      ...optionalFields(
        activeProcesses && activeProcesses.length > 0
          ? { activeProcesses, waitedMs: effectiveWaitMs }
          : undefined,
      ),
      running: session.running,
      exitCode: session.exitCode,
      signal: session.signal,
      wallTimeMs: nowMs - session.startedAt,
    };
  }

  private getOwnedSession(workspaceId: string, sessionId: number): ProcessSession {
    const session = this.sessions.get(sessionId);

    if (!session) throw new Error(`Unknown process session: ${sessionId}`);

    if (session.workspaceId !== workspaceId) {
      throw new Error(`Process session ${sessionId} does not belong to workspace ${workspaceId}.`);
    }

    return session;
  }

  private removeSession(sessionId: number): void {
    const session = this.sessions.get(sessionId);

    if (session) this.clearSessionTimers(session);
    this.sessions.delete(sessionId);
  }
}
