// oxlint-disable-next-line no-control-regex -- Intentional ANSI CSI/OSC escape sequence matcher.
const ANSI_ESCAPE_PATTERN = /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;

const PASSING_SIGNAL_PATTERN = /\b(warn|warning|deprecated|summary|coverage|passed|failed|total|built|bundle|listening|ready in|error)\b|err!/i;

const FAILURE_SIGNAL_PATTERN = /(\berror\b|\bfail\b|\bfailed\b|\bpanic\b|\bfatal\b|\bexception\b|traceback|undefined:|cannot |syntax|--- FAIL|FAIL\t|\bERR_[A-Z0-9_]+|\bE(?:ACCES|ADDRINUSE|CONNREFUSED|NOENT|PERM|TIMEDOUT)\b)/i;

const XML_HEADER_PATTERN = /^(?:<\?xml\b|<!DOCTYPE\s+plist\b|<svg\b)/i;

const UNIFIED_DIFF_PATTERN = /(?:^|\n)(?:diff --git |\*\*\* Begin Patch\b|@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)/m;

const MIN_DEHYDRATE_CHARS = 1_200;
const MAX_STRUCTURED_JSON_BYTES = 512 * 1024;
const REPEAT_RUN_THRESHOLD = 3;

const PASSING_LINE_THRESHOLD = 64;
const PASSING_HEAD_KEEP = 14;
const PASSING_TAIL_KEEP = 24;
const PASSING_MAX_SIGNALS = 16;
const PASSING_MIN_SKIPPED = 16;

const FAILURE_LINE_THRESHOLD = 120;
const FAILURE_HEAD_KEEP = 12;
const FAILURE_TAIL_KEEP = 48;
const FAILURE_CONTEXT_RADIUS = 3;
const FAILURE_MAX_MID_LINES = 90;
const FAILURE_MIN_SKIPPED = 20;

export interface DehydrateInput {
  readonly raw: string;
  readonly running: boolean;
  readonly exitCode?: number;
  readonly signal?: string;
  readonly rawOutput?: boolean;
  readonly enabled?: boolean;
}

export interface DehydrateResult {
  readonly output: string;
  readonly cleanedOutput: string;
  readonly dehydrated: boolean;
  readonly omittedLines: number;
}

export function cleanTerminalStream(raw: string): string {
  if (!raw) return "";

  const stripped = raw.replace(ANSI_ESCAPE_PATTERN, "").replace(/\r\n/g, "\n");

  if (!stripped.includes("\r")) return stripped;

  const lines = stripped.split("\n");

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]!;

    if (!line.includes("\r")) continue;

    const segments = line.split("\r");
    let chosen = "";

    for (let segIndex = segments.length - 1; segIndex >= 0; segIndex -= 1) {
      const candidate = segments[segIndex]!;

      if (candidate.length > 0) {
        chosen = candidate;
        break;
      }
    }

    lines[index] = chosen;
  }

  return lines.join("\n");
}

function isValidJsonDocument(candidate: string): boolean {
  try {
    JSON.parse(candidate);

    return true;
  } catch {
    return false;
  }
}

function isJsonLinesPayload(trimmed: string): boolean {
  const nonEmptyLines: string[] = [];

  for (const rawLine of trimmed.split("\n")) {
    const line = rawLine.trim();

    if (line.length > 0) nonEmptyLines.push(line);
  }

  if (nonEmptyLines.length < 2) return false;

  const headSample = nonEmptyLines.slice(0, 8);
  const tailSample = nonEmptyLines.slice(Math.max(0, nonEmptyLines.length - 8));

  for (const sample of [...headSample, ...tailSample]) {
    if (!sample.startsWith("{") || !sample.endsWith("}")) return false;

    if (!isValidJsonDocument(sample)) return false;
  }

  return true;
}

export function isStructuredPayload(cleaned: string): boolean {
  const trimmed = cleaned.trim();

  if (!trimmed) return false;

  if (XML_HEADER_PATTERN.test(trimmed)) return true;

  if (UNIFIED_DIFF_PATTERN.test(cleaned)) return true;

  if (/(?:^|\n)--- a\//m.test(cleaned) && /(?:^|\n)\+\+\+ b\//m.test(cleaned)) {
    return true;
  }

  if (trimmed.length <= MAX_STRUCTURED_JSON_BYTES) {
    const isObjectEnvelope = trimmed.startsWith("{") && trimmed.endsWith("}");
    const isArrayEnvelope = trimmed.startsWith("[") && trimmed.endsWith("]");

    if ((isObjectEnvelope || isArrayEnvelope) && isValidJsonDocument(trimmed)) {
      return true;
    }

    if (trimmed.startsWith("{") && isJsonLinesPayload(trimmed)) {
      return true;
    }
  }

  return false;
}

function withTrailingNewline(lines: readonly string[], hasTrailingNewline: boolean): string {
  const joined = lines.join("\n");

  return hasTrailingNewline ? `${joined}\n` : joined;
}

interface CollapsedLinesResult {
  readonly lines: string[];
  readonly omittedLines: number;
}

function collapseRepeatedLines(rawLines: readonly string[]): CollapsedLinesResult {
  const deduped: string[] = [];
  let omittedLines = 0;
  let index = 0;

  while (index < rawLines.length) {
    const current = rawLines[index]!;
    let nextIndex = index + 1;

    if (current.trim().length > 0) {
      while (nextIndex < rawLines.length && rawLines[nextIndex] === current) {
        nextIndex += 1;
      }
    }

    const runLength = nextIndex - index;

    if (runLength >= REPEAT_RUN_THRESHOLD) {
      deduped.push(current, `  ... [repeated ${runLength - 1} times]`);
      omittedLines += runLength - 2;
    } else {
      for (let cursor = index; cursor < nextIndex; cursor += 1) {
        deduped.push(rawLines[cursor]!);
      }
    }

    index = nextIndex;
  }

  return { lines: deduped, omittedLines };
}

export function dehydrateProcessOutput(input: DehydrateInput): DehydrateResult {
  if (input.rawOutput === true || input.enabled === false) {
    return {
      output: input.raw,
      cleanedOutput: input.raw,
      dehydrated: false,
      omittedLines: 0,
    };
  }

  const cleaned = cleanTerminalStream(input.raw);

  if (cleaned.length < MIN_DEHYDRATE_CHARS || isStructuredPayload(cleaned)) {
    return {
      output: cleaned,
      cleanedOutput: cleaned,
      dehydrated: false,
      omittedLines: 0,
    };
  }

  const hasTrailingNewline = cleaned.endsWith("\n");
  const trimmedBody = hasTrailingNewline ? cleaned.slice(0, -1) : cleaned;
  const rawLines = trimmedBody.split("\n");
  const pass1 = collapseRepeatedLines(rawLines);
  const deduped = pass1.lines;
  let omittedLines = pass1.omittedLines;

  const succeeded = !input.running && input.exitCode === 0 && !input.signal;

  if (succeeded && deduped.length > PASSING_LINE_THRESHOLD) {
    const midStart = PASSING_HEAD_KEEP;
    const midEnd = deduped.length - PASSING_TAIL_KEEP;
    const signals: string[] = [];

    for (let index = midStart; index < midEnd && signals.length < PASSING_MAX_SIGNALS; index += 1) {
      const line = deduped[index]!;

      if (PASSING_SIGNAL_PATTERN.test(line)) {
        signals.push(line);
      }
    }

    const skipped = (midEnd - midStart) - signals.length;

    if (skipped > PASSING_MIN_SKIPPED) {
      const folded = [
        ...deduped.slice(0, midStart),
        `... [dehydrated ${skipped} passing lines; rerun or poll with raw_output=true for full output] ...`,
        ...signals,
        ...deduped.slice(midEnd),
      ];

      return {
        output: withTrailingNewline(folded, hasTrailingNewline),
        cleanedOutput: cleaned,
        dehydrated: true,
        omittedLines: omittedLines + skipped,
      };
    }
  }

  const failed = !input.running && ((input.exitCode !== undefined && input.exitCode !== 0) || Boolean(input.signal));

  if (failed && deduped.length > FAILURE_LINE_THRESHOLD) {
    const midStart = FAILURE_HEAD_KEEP;
    const midEnd = deduped.length - FAILURE_TAIL_KEEP;
    const keepMiddle = new Uint8Array(deduped.length);
    let keptCount = 0;

    for (let index = midStart; index < midEnd; index += 1) {
      if (!FAILURE_SIGNAL_PATTERN.test(deduped[index]!)) continue;

      const low = Math.max(midStart, index - FAILURE_CONTEXT_RADIUS);
      const high = Math.min(midEnd - 1, index + FAILURE_CONTEXT_RADIUS);

      for (let cursor = low; cursor <= high && keptCount < FAILURE_MAX_MID_LINES; cursor += 1) {
        if (keepMiddle[cursor] === 0) {
          keepMiddle[cursor] = 1;
          keptCount += 1;
        }
      }
    }

    const skipped = (midEnd - midStart) - keptCount;

    if (skipped > FAILURE_MIN_SKIPPED) {
      const folded: string[] = deduped.slice(0, midStart);
      let gapStart = -1;

      for (let index = midStart; index < midEnd; index += 1) {
        if (keepMiddle[index] === 1) {
          if (gapStart >= 0) {
            folded.push(`... [${index - gapStart} non-error lines omitted] ...`);
            gapStart = -1;
          }

          folded.push(deduped[index]!);
        } else if (gapStart < 0) {
          gapStart = index;
        }
      }

      if (gapStart >= 0) {
        folded.push(`... [${midEnd - gapStart} non-error lines omitted] ...`);
      }

      folded.push(...deduped.slice(midEnd));

      return {
        output: withTrailingNewline(folded, hasTrailingNewline),
        cleanedOutput: cleaned,
        dehydrated: true,
        omittedLines: omittedLines + skipped,
      };
    }
  }

  if (omittedLines > 0) {
    return {
      output: withTrailingNewline(deduped, hasTrailingNewline),
      cleanedOutput: cleaned,
      dehydrated: true,
      omittedLines,
    };
  }

  return {
    output: cleaned,
    cleanedOutput: cleaned,
    dehydrated: false,
    omittedLines: 0,
  };
}
