import { readdirSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import koffi from "koffi";
import { optionalFields } from "./json-value.js";
import { REDACTED, redactSecretText } from "./secret-redaction.js";

const MAX_TREE_DEPTH = 16;
const MAX_SUBTREE_PIDS = 256;
const MAX_LEAF_RESULTS = 2;
const MAX_COMMAND_CODE_POINTS = 120;

// Darwin <sys/proc_info.h> and <sys/sysctl.h> constants (64-bit arm64 & x86_64).
const DARWIN_PROC_PGRP_ONLY = 2;
const DARWIN_PROC_PIDTBSDINFO = 3;
const DARWIN_PROC_PIDTASKINFO = 4;
const DARWIN_BSDINFO_BYTES = 136;
const DARWIN_TASKINFO_BYTES = 96;
const DARWIN_MAXPATHLEN = 4096;
const DARWIN_CTL_KERN = 1;
const DARWIN_KERN_PROCARGS2 = 49;
const DARWIN_PROCARGS_DEFAULT_BYTES = 64 * 1024;
const DARWIN_PROCARGS_MAX_BYTES = 512 * 1024;

const DARWIN_SIDL = 1;
const DARWIN_SRUN = 2;
const DARWIN_SSLEEP = 3;
const DARWIN_SSTOP = 4;
const DARWIN_SZOMB = 5;

const LINUX_CLK_TCK_NS = 10_000_000n;

const SECRET_STANDALONE_FLAG_PATTERN =
  /^--(?:[a-z0-9]+-)*(?:password|passwd|token|secret|api-?key|access-?key|secret-?key|private-?key)$/i;

const SECRET_INLINE_FLAG_PATTERN =
  /^(--(?:[a-z0-9]+-)*(?:password|passwd|token|secret|api-?key|access-?key|secret-?key|private-?key)=)([\s\S]+)$/i;

const SECRET_INLINE_ENV_PATTERN =
  /^([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|CREDENTIALS?)=)(?!\$)([\s\S]+)$/;

export interface CpuSample {
  readonly cpuTimeNs: bigint;
  readonly sampledAtMs: number;
}

export interface ActiveLeafProcess {
  readonly pid: number;
  readonly ppid: number;
  readonly state?: string;
  readonly cpuPercent?: number;
  readonly rssMb?: number;
  readonly elapsedMs?: number;
  readonly command: string;
}

export interface InspectLeafOptions {
  readonly rootPid: number;
  readonly cpuSamples?: Map<number, CpuSample>;
  readonly nowMs?: number;
  readonly sessionStartedAtMs?: number;
}

interface RawProcessNode {
  readonly pid: number;
  readonly ppid: number;
  readonly state?: string;
  readonly cpuTimeNs?: bigint;
  readonly rssMb?: number;
  readonly elapsedMs?: number;
  readonly comm: string;
  readonly resolveCommand: () => string;
}

interface DarwinProcLib {
  procListPids(kind: number, kindInfo: number, buffer: Buffer, bufferBytes: number): number;
  procListChildPids(ppid: number, buffer: Buffer, bufferBytes: number): number;
  procPidInfo(pid: number, flavor: number, arg: number, buffer: Buffer, bufferBytes: number): number;
  procPidPath(pid: number, buffer: Buffer, bufferBytes: number): number;
  sysctl(
    mib: Int32Array,
    mibLength: number,
    oldBuffer: Buffer | null,
    oldLength: number[],
    newBuffer: null,
    newLength: number,
  ): number;
  timebaseNumer: bigint;
  timebaseDenom: bigint;
}

let cachedDarwinProcLib: DarwinProcLib | null | undefined;

function darwinProcLib(): DarwinProcLib | null {
  if (process.platform !== "darwin") return null;

  if (cachedDarwinProcLib !== undefined) return cachedDarwinProcLib;

  try {
    const libc = koffi.load("/usr/lib/libSystem.B.dylib");

    const procListPids = libc.func(
      "int proc_listpids(uint32_t type, uint32_t typeinfo, _Out_ void *buffer, int buffersize)",
    );

    const procListChildPids = libc.func(
      "int proc_listchildpids(int ppid, _Out_ void *buffer, int buffersize)",
    );

    const procPidInfo = libc.func(
      "int proc_pidinfo(int pid, int flavor, uint64_t arg, _Out_ void *buffer, int buffersize)",
    );

    const procPidPath = libc.func(
      "int proc_pidpath(int pid, _Out_ void *buffer, uint32_t buffersize)",
    );

    const sysctl = libc.func(
      "int sysctl(const int *name, uint32_t namelen, _Out_ void *oldp, _Inout_ size_t *oldlenp, const void *newp, size_t newlen)",
    );

    const machTimebaseInfo = libc.func("int mach_timebase_info(_Out_ void *info)");
    const timebaseBuffer = Buffer.alloc(8);
    const tbRc = machTimebaseInfo(timebaseBuffer);
    const rawNumer = tbRc === 0 ? timebaseBuffer.readUInt32LE(0) : 1;
    const rawDenom = tbRc === 0 ? timebaseBuffer.readUInt32LE(4) : 1;

    cachedDarwinProcLib = {
      procListPids: (kind, kindInfo, buffer, bufferBytes) =>
        procListPids(kind, kindInfo, buffer, bufferBytes),
      procListChildPids: (ppid, buffer, bufferBytes) =>
        procListChildPids(ppid, buffer, bufferBytes),
      procPidInfo: (pid, flavor, arg, buffer, bufferBytes) =>
        procPidInfo(pid, flavor, arg, buffer, bufferBytes),
      procPidPath: (pid, buffer, bufferBytes) =>
        procPidPath(pid, buffer, bufferBytes),
      sysctl: (mib, mibLength, oldBuffer, oldLength, newBuffer, newLength) =>
        sysctl(mib, mibLength, oldBuffer, oldLength, newBuffer, newLength),
      timebaseNumer: BigInt(rawNumer > 0 ? rawNumer : 1),
      timebaseDenom: BigInt(rawDenom > 0 ? rawDenom : 1),
    };
  } catch {
    cachedDarwinProcLib = null;
  }

  return cachedDarwinProcLib;
}

function roundOneDecimal(value: number): number {
  return Math.round(value * 10) / 10;
}

function sanitizeCommandPreview(rawCommand: string, fallbackComm: string): string {
  const source = rawCommand.trim() || fallbackComm.trim() || "unknown";
  const redacted = redactSecretText(source).replace(/\s+/g, " ").trim();
  const codePoints = Array.from(redacted);

  if (codePoints.length <= MAX_COMMAND_CODE_POINTS) return redacted;

  return `${codePoints.slice(0, MAX_COMMAND_CODE_POINTS - 3).join("")}...`;
}

function darwinStateLabel(status: number): string | undefined {
  switch (status) {
    case DARWIN_SIDL:
      return "I";
    case DARWIN_SRUN:
      return "R";
    case DARWIN_SSLEEP:
      return "S";
    case DARWIN_SSTOP:
      return "T";
    case DARWIN_SZOMB:
      return "Z";
    default:
      return undefined;
  }
}

function readNullTerminatedUtf8(buffer: Buffer, startOffset: number, endOffset: number): string {
  const slice = buffer.subarray(startOffset, endOffset);
  const zeroIndex = slice.indexOf(0);

  return (zeroIndex >= 0 ? slice.subarray(0, zeroIndex) : slice).toString("utf8");
}

function formatArgvPreview(args: readonly string[]): string {
  if (args.length === 0) return "";

  const executable = args[0]!;
  const shortExec = executable.includes("/") ? (basename(executable) || executable) : executable;
  const sanitizedArgs: string[] = [shortExec];
  let maskNextValue = false;

  for (let index = 1; index < args.length; index += 1) {
    const token = args[index]!;

    if (maskNextValue) {
      maskNextValue = false;

      if (!token.startsWith("-")) {
        sanitizedArgs.push(REDACTED);
        continue;
      }
    }

    if (SECRET_STANDALONE_FLAG_PATTERN.test(token)) {
      sanitizedArgs.push(token);
      maskNextValue = true;
      continue;
    }

    const inlineFlag = SECRET_INLINE_FLAG_PATTERN.exec(token);

    if (inlineFlag?.[1]) {
      sanitizedArgs.push(`${inlineFlag[1]}${REDACTED}`);
      continue;
    }

    const inlineEnv = SECRET_INLINE_ENV_PATTERN.exec(token);

    if (inlineEnv?.[1]) {
      sanitizedArgs.push(`${inlineEnv[1]}${REDACTED}`);
      continue;
    }

    sanitizedArgs.push(redactSecretText(token));
  }

  return sanitizedArgs.join(" ");
}

function readDarwinCommandArgs(lib: DarwinProcLib, pid: number, fallbackComm: string): string {
  const mib = new Int32Array([DARWIN_CTL_KERN, DARWIN_KERN_PROCARGS2, pid]);
  const probeLength = [0];
  const probeRc = lib.sysctl(mib, 3, null, probeLength, null, 0);

  const estimatedBytes = probeRc === 0 && (probeLength[0] ?? 0) > 4
    ? Math.min(DARWIN_PROCARGS_MAX_BYTES, (probeLength[0] ?? 0) + 4096)
    : DARWIN_PROCARGS_DEFAULT_BYTES;

  const argBuffer = Buffer.alloc(Math.max(4096, estimatedBytes));
  const lengthHolder = [argBuffer.length];
  const rc = lib.sysctl(mib, 3, argBuffer, lengthHolder, null, 0);
  const usedBytes = lengthHolder[0] ?? 0;

  if (rc === 0 && usedBytes > 4 && usedBytes <= argBuffer.length) {
    const argc = argBuffer.readInt32LE(0);

    if (argc > 0 && argc <= 256) {
      let cursor = 4;

      while (cursor < usedBytes && argBuffer[cursor] !== 0) cursor += 1;

      while (cursor < usedBytes && argBuffer[cursor] === 0) cursor += 1;

      const args: string[] = [];

      while (cursor < usedBytes && args.length < argc) {
        const end = argBuffer.indexOf(0, cursor);

        if (end < 0 || end > usedBytes) break;

        args.push(argBuffer.subarray(cursor, end).toString("utf8"));
        cursor = end + 1;
      }

      if (args.length > 0) return formatArgvPreview(args);
    }
  }

  const pathBuffer = Buffer.alloc(DARWIN_MAXPATHLEN);
  const pathLen = lib.procPidPath(pid, pathBuffer, pathBuffer.length);

  if (pathLen > 0 && pathLen <= pathBuffer.length) {
    const fullPath = pathBuffer.subarray(0, pathLen).toString("utf8");

    return basename(fullPath) || fullPath;
  }

  return fallbackComm;
}

function collectDarwinSubtreeNodes(rootPid: number, nowMs: number): RawProcessNode[] {
  const lib = darwinProcLib();

  if (!lib || rootPid <= 0) return [];

  const discoveredPids = new Set<number>([rootPid]);
  const pidBuffer = Buffer.alloc(4 * MAX_SUBTREE_PIDS);

  const pgrpBytes = lib.procListPids(
    DARWIN_PROC_PGRP_ONLY,
    rootPid,
    pidBuffer,
    pidBuffer.length,
  );

  for (let offset = 0; offset + 4 <= pgrpBytes && discoveredPids.size < MAX_SUBTREE_PIDS; offset += 4) {
    const pid = pidBuffer.readInt32LE(offset);

    if (pid > 0) discoveredPids.add(pid);
  }

  let frontier: number[] = [...discoveredPids];

  for (let depth = 0; depth < MAX_TREE_DEPTH && frontier.length > 0 && discoveredPids.size < MAX_SUBTREE_PIDS; depth += 1) {
    const nextFrontier: number[] = [];

    for (const parentPid of frontier) {
      const childBytes = lib.procListChildPids(parentPid, pidBuffer, pidBuffer.length);

      for (let offset = 0; offset + 4 <= childBytes && discoveredPids.size < MAX_SUBTREE_PIDS; offset += 4) {
        const childPid = pidBuffer.readInt32LE(offset);

        if (childPid > 0 && !discoveredPids.has(childPid)) {
          discoveredPids.add(childPid);
          nextFrontier.push(childPid);
        }
      }
    }

    frontier = nextFrontier;
  }

  const bsdBuffer = Buffer.alloc(DARWIN_BSDINFO_BYTES);
  const taskBuffer = Buffer.alloc(DARWIN_TASKINFO_BYTES);
  const nodes: RawProcessNode[] = [];

  for (const pid of discoveredPids) {
    const bsdBytes = lib.procPidInfo(
      pid,
      DARWIN_PROC_PIDTBSDINFO,
      0,
      bsdBuffer,
      bsdBuffer.length,
    );

    if (bsdBytes < DARWIN_BSDINFO_BYTES) continue;

    const status = bsdBuffer.readUInt32LE(4);

    if (status === DARWIN_SZOMB) continue;

    const actualPid = bsdBuffer.readUInt32LE(12);
    const ppid = bsdBuffer.readUInt32LE(16);
    const name = readNullTerminatedUtf8(bsdBuffer, 64, 96);
    const comm = name || readNullTerminatedUtf8(bsdBuffer, 48, 64) || String(actualPid);
    const startSec = Number(bsdBuffer.readBigUInt64LE(120));
    const startUsec = Number(bsdBuffer.readBigUInt64LE(128));
    const startMs = startSec > 0 ? (startSec * 1_000) + Math.floor(startUsec / 1_000) : undefined;
    const elapsedMs = startMs !== undefined ? Math.max(0, nowMs - startMs) : undefined;

    let rssMb: number | undefined;
    let cpuTimeNs: bigint | undefined;

    const taskBytes = lib.procPidInfo(
      pid,
      DARWIN_PROC_PIDTASKINFO,
      0,
      taskBuffer,
      taskBuffer.length,
    );

    if (taskBytes >= DARWIN_TASKINFO_BYTES) {
      const residentBytes = Number(taskBuffer.readBigUInt64LE(8));
      const totalUserTicks = taskBuffer.readBigUInt64LE(16);
      const totalSystemTicks = taskBuffer.readBigUInt64LE(24);
      rssMb = roundOneDecimal(residentBytes / (1024 * 1024));
      cpuTimeNs = ((totalUserTicks + totalSystemTicks) * lib.timebaseNumer) / lib.timebaseDenom;
    }

    nodes.push({
      pid: actualPid,
      ppid,
      state: darwinStateLabel(status),
      cpuTimeNs,
      rssMb,
      elapsedMs,
      comm,
      resolveCommand: () => readDarwinCommandArgs(lib, actualPid, comm),
    });
  }

  return nodes;
}

function readLinuxUptimeMs(): number | undefined {
  try {
    const raw = readFileSync("/proc/uptime", "utf8").trim();
    const firstToken = raw.split(/\s+/)[0];
    const seconds = firstToken ? Number(firstToken) : Number.NaN;

    return Number.isFinite(seconds) && seconds > 0 ? Math.floor(seconds * 1_000) : undefined;
  } catch {
    return undefined;
  }
}

interface LinuxStatRecord {
  readonly pid: number;
  readonly ppid: number;
  readonly pgrp: number;
  readonly state: string;
  readonly comm: string;
  readonly cpuTimeNs: bigint;
  readonly startTimeMs: number;
}

function readLinuxStat(pid: number): LinuxStatRecord | undefined {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, "utf8");
    const openParen = raw.indexOf("(");
    const closeParen = raw.lastIndexOf(")");

    if (openParen < 0 || closeParen <= openParen) return undefined;

    const comm = raw.slice(openParen + 1, closeParen);
    const fields = raw.slice(closeParen + 2).trim().split(/\s+/);

    if (fields.length < 20) return undefined;

    const state = fields[0] ?? "";

    if (state === "Z" || state === "X") return undefined;

    const ppid = Number.parseInt(fields[1] ?? "0", 10);
    const pgrp = Number.parseInt(fields[2] ?? "0", 10);
    const utimeTicks = BigInt(fields[11] ?? "0");
    const stimeTicks = BigInt(fields[12] ?? "0");
    const startTicks = Number.parseInt(fields[19] ?? "0", 10);

    if (!Number.isFinite(ppid) || !Number.isFinite(pgrp)) return undefined;

    return {
      pid,
      ppid,
      pgrp,
      state,
      comm,
      cpuTimeNs: (utimeTicks + stimeTicks) * LINUX_CLK_TCK_NS,
      startTimeMs: Number.isFinite(startTicks) ? startTicks * 10 : 0,
    };
  } catch {
    return undefined;
  }
}

function readLinuxRssMb(pid: number): number | undefined {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const match = /^VmRSS:\s+(\d+)\s+kB/m.exec(status);

    if (!match?.[1]) return undefined;

    const rssKb = Number.parseInt(match[1], 10);

    return Number.isFinite(rssKb) ? roundOneDecimal(rssKb / 1024) : undefined;
  } catch {
    return undefined;
  }
}

function readLinuxCommandArgs(pid: number, fallbackComm: string): string {
  try {
    const raw = readFileSync(`/proc/${pid}/cmdline`, "utf8");
    const args: string[] = [];

    for (const part of raw.split("\0")) {
      if (part.length > 0) args.push(part);
    }

    return args.length > 0 ? formatArgvPreview(args) : fallbackComm;
  } catch {
    return fallbackComm;
  }
}

function readLinuxDirectChildren(pid: number): number[] {
  try {
    const taskEntries = readdirSync(`/proc/${pid}/task`);
    const children: number[] = [];

    for (const tid of taskEntries) {
      try {
        const raw = readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8").trim();

        if (!raw) continue;

        for (const token of raw.split(/\s+/)) {
          const childPid = Number.parseInt(token, 10);

          if (Number.isInteger(childPid) && childPid > 0) children.push(childPid);
        }
      } catch {
        // Threads may exit between directory enumeration and reading children.
      }
    }

    return children;
  } catch {
    return [];
  }
}

function collectLinuxSubtreeNodes(
  rootPid: number,
  nowMs: number,
  sessionStartedAtMs?: number,
): RawProcessNode[] {
  if (rootPid <= 0) return [];

  const uptimeMs = readLinuxUptimeMs();
  const discoveredPids = new Set<number>([rootPid]);
  let frontier: number[] = [rootPid];

  for (let depth = 0; depth < MAX_TREE_DEPTH && frontier.length > 0 && discoveredPids.size < MAX_SUBTREE_PIDS; depth += 1) {
    const nextFrontier: number[] = [];

    for (const pid of frontier) {
      for (const childPid of readLinuxDirectChildren(pid)) {
        if (discoveredPids.size >= MAX_SUBTREE_PIDS) break;

        if (!discoveredPids.has(childPid)) {
          discoveredPids.add(childPid);
          nextFrontier.push(childPid);
        }
      }
    }

    frontier = nextFrontier;
  }

  // Fallback scan when /proc/<pid>/task/<tid>/children is disabled or descendants re-parented within the pgrp.
  if (discoveredPids.size <= 1) {
    try {
      const procEntries = readdirSync("/proc");
      const allStats = new Map<number, LinuxStatRecord>();

      for (const entry of procEntries) {
        if (!/^\d+$/.test(entry)) continue;

        const pid = Number.parseInt(entry, 10);
        const stat = readLinuxStat(pid);

        if (stat) allStats.set(pid, stat);
      }

      for (const stat of allStats.values()) {
        if (discoveredPids.size >= MAX_SUBTREE_PIDS) break;

        if (stat.pid === rootPid || stat.pgrp === rootPid) {
          discoveredPids.add(stat.pid);
          continue;
        }

        let cursor = stat.ppid;

        for (let hop = 0; hop < MAX_TREE_DEPTH && cursor > 1; hop += 1) {
          if (cursor === rootPid || discoveredPids.has(cursor)) {
            discoveredPids.add(stat.pid);
            break;
          }

          const parent = allStats.get(cursor);

          if (!parent) break;

          cursor = parent.ppid;
        }
      }
    } catch {
      // Fail-open when /proc enumeration is restricted.
    }
  }

  const nodes: RawProcessNode[] = [];

  for (const pid of discoveredPids) {
    const stat = readLinuxStat(pid);

    if (!stat) continue;

    const elapsedMs = uptimeMs !== undefined && stat.startTimeMs > 0
      ? Math.max(0, uptimeMs - stat.startTimeMs)
      : sessionStartedAtMs !== undefined
        ? Math.max(0, nowMs - sessionStartedAtMs)
        : undefined;

    nodes.push({
      pid: stat.pid,
      ppid: stat.ppid,
      state: stat.state,
      cpuTimeNs: stat.cpuTimeNs,
      rssMb: readLinuxRssMb(stat.pid),
      elapsedMs,
      comm: stat.comm,
      resolveCommand: () => readLinuxCommandArgs(stat.pid, stat.comm),
    });
  }

  return nodes;
}

function collectSubtreeNodes(
  rootPid: number,
  nowMs: number,
  sessionStartedAtMs?: number,
): RawProcessNode[] {
  try {
    if (process.platform === "darwin") {
      return collectDarwinSubtreeNodes(rootPid, nowMs);
    }

    if (process.platform === "linux") {
      return collectLinuxSubtreeNodes(rootPid, nowMs, sessionStartedAtMs);
    }

    return [];
  } catch {
    return [];
  }
}

function computeCpuPercent(
  node: RawProcessNode,
  previous: CpuSample | undefined,
  nowMs: number,
): number | undefined {
  if (node.cpuTimeNs === undefined) return undefined;

  if (previous !== undefined) {
    const wallDeltaMs = nowMs - previous.sampledAtMs;

    if (wallDeltaMs >= 50 && node.cpuTimeNs >= previous.cpuTimeNs) {
      const cpuDeltaNs = Number(node.cpuTimeNs - previous.cpuTimeNs);

      return roundOneDecimal(Math.max(0, (cpuDeltaNs / (wallDeltaMs * 1_000_000)) * 100));
    }
  }

  if (node.elapsedMs !== undefined) {
    const denominatorMs = Math.max(100, node.elapsedMs);

    return roundOneDecimal(Math.max(0, (Number(node.cpuTimeNs) / (denominatorMs * 1_000_000)) * 100));
  }

  return undefined;
}

/**
 * Records a fast pre-wait CPU baseline for active processes in rootPid's subtree
 * without decoding command arguments, enabling window-accurate %cpu on silent timeouts.
 */
export function primeProcessCpuSamples(
  rootPid: number,
  cpuSamples: Map<number, CpuSample>,
  nowMs: number = Date.now(),
): void {
  const nodes = collectSubtreeNodes(rootPid, nowMs);

  if (nodes.length === 0) return;

  for (const node of nodes) {
    if (node.cpuTimeNs !== undefined) {
      cpuSamples.set(node.pid, {
        cpuTimeNs: node.cpuTimeNs,
        sampledAtMs: nowMs,
      });
    }
  }
}

export function inspectActiveLeafProcesses(options: InspectLeafOptions): ActiveLeafProcess[] {
  const nowMs = options.nowMs ?? Date.now();
  const nodes = collectSubtreeNodes(options.rootPid, nowMs, options.sessionStartedAtMs);

  if (nodes.length === 0) return [];

  const activeParentPids = new Set<number>();
  const alivePids = new Set<number>();

  for (const node of nodes) {
    alivePids.add(node.pid);
  }

  for (const node of nodes) {
    if (node.pid !== node.ppid && alivePids.has(node.ppid)) {
      activeParentPids.add(node.ppid);
    }
  }

  const leafNodes: RawProcessNode[] = [];

  for (const node of nodes) {
    if (!activeParentPids.has(node.pid)) {
      leafNodes.push(node);
    }
  }

  const candidates = leafNodes.length > 0 ? leafNodes : nodes;
  const previousSamples = new Map<number, CpuSample>();

  if (options.cpuSamples) {
    for (const [pid, sample] of options.cpuSamples) {
      previousSamples.set(pid, sample);
    }

    options.cpuSamples.clear();

    for (const node of nodes) {
      if (node.cpuTimeNs !== undefined) {
        options.cpuSamples.set(node.pid, {
          cpuTimeNs: node.cpuTimeNs,
          sampledAtMs: nowMs,
        });
      }
    }
  }

  const scored = candidates.map((node) => ({
    node,
    cpuPercent: computeCpuPercent(node, previousSamples.get(node.pid), nowMs),
  }));

  scored.sort((left, right) => {
    const cpuDiff = (right.cpuPercent ?? -1) - (left.cpuPercent ?? -1);

    if (Math.abs(cpuDiff) >= 0.1) return cpuDiff;

    return right.node.pid - left.node.pid;
  });

  const topLeaves = scored.slice(0, MAX_LEAF_RESULTS);

  return topLeaves.map(({ node, cpuPercent }) => ({
    pid: node.pid,
    ppid: node.ppid,
    ...optionalFields(node.state !== undefined ? { state: node.state } : undefined),
    ...optionalFields(cpuPercent !== undefined ? { cpuPercent } : undefined),
    ...optionalFields(node.rssMb !== undefined ? { rssMb: node.rssMb } : undefined),
    ...optionalFields(node.elapsedMs !== undefined ? { elapsedMs: node.elapsedMs } : undefined),
    command: sanitizeCommandPreview(node.resolveCommand(), node.comm),
  }));
}
