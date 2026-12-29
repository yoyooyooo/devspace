// oxlint-disable-next-line no-control-regex -- Intentional ANSI CSI/OSC escape sequence matcher.
const ANSI_ESCAPE_PATTERN = /\x1b\[[0-9:;<=>?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]/g;

const HIGH_PRIORITY_PASSING_PATTERN = /\b(warn|warning|deprecated|summary|coverage|error)\b|err!/i;

const ROUTINE_PASSING_STATUS_PATTERN = /\b(passed|failed|total|built|bundle|listening|ready in)\b/i;

const BOILERPLATE_RUNNER_LINE_PATTERN =
  /^(?:\s*(?:✔|✓|PASS\b|ok\b|﹣|·|•|\[\d+\/\d+\]|#\s*(?:Subtest|tests|pass|fail|duration_ms)\b|ℹ\s+|Compiling\s+\S+|Downloading\s+\S+|Downloaded\s+\S+|Fetched\s+\S+|Building\s+\S+|transforming\.\.\.|rendering chunks|computing gzip size|Progress:\s+resolved|Packages:\s+\+|dist\/\S+\s+[\d.]+\s*[kMG]?B\b)|.*\btest(?:_case)?\b.*\b(?:\d+(?:\.\d+)?\s*m?s|ok|passed)\b)/i;

const FAILURE_SIGNAL_PATTERN = /(\berror\b|\bfail\b|\bfailed\b|\bpanic\b|\bfatal\b|\bexception\b|traceback|undefined:|cannot |syntax|--- FAIL|FAIL\t|\bERR_[A-Z0-9_]+|\bE(?:ACCES|ADDRINUSE|CONNREFUSED|NOENT|PERM|TIMEDOUT)\b)/i;

const XML_HEADER_PATTERN = /^(?:<\?xml\b|<!DOCTYPE\s+plist\b|<svg\b)/i;

const DECLARATION_FREE_XML_PATTERN = /^<([A-Za-z_][\w:.-]*)(?:\s[^<>]*)?>[\s\S]*<\/\1>$/;

const OVERSIZED_JSON_OBJECT_PREFIX = /^\{\s*"(?:[^"\\]|\\.)*"\s*:/;

const OVERSIZED_JSON_ARRAY_PREFIX = /^\[\s*(?:\{|\[|"(?:[^"\\]|\\.)*"|-?\d|true\b|false\b|null\b)/;

const UNIFIED_DIFF_PATTERN = /(?:^|\n)(?:diff --git |\*\*\* Begin Patch\b|@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@)/m;

const MIN_DEHYDRATE_CHARS = 1_200;
const MAX_STRUCTURED_JSON_BYTES = 512 * 1024;
const REPEAT_RUN_THRESHOLD = 3;

const PASSING_LINE_THRESHOLD = 64;
const PASSING_HEAD_KEEP = 14;
const PASSING_TAIL_KEEP = 24;
const PASSING_MAX_PRIORITY_SIGNALS = 64;
const PASSING_MAX_ROUTINE_SIGNALS = 16;
const PASSING_MIN_SKIPPED = 16;
const PASSING_MIN_BOILERPLATE_LINES = 12;
const PASSING_MIN_BOILERPLATE_RATIO = 0.35;

const FAILURE_LINE_THRESHOLD = 120;
const FAILURE_HEAD_KEEP = 12;
const FAILURE_TAIL_KEEP = 48;
const FAILURE_CONTEXT_RADIUS = 3;
const FAILURE_MAX_ERROR_LINES = 256;
const FAILURE_MAX_CONTEXT_LINES = 90;
const FAILURE_MIN_SKIPPED = 20;

export interface DehydrateInput {
  readonly raw: string;
  readonly running: boolean;
  readonly exitCode?: number;
  readonly signal?: string;
  readonly rawOutput?: boolean;
  readonly enabled?: boolean;
  readonly isPartialDrain?: boolean;
  readonly structuredStreamActive?: boolean;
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
    const isObjectRecord = sample.startsWith("{") && sample.endsWith("}");
    const isArrayRecord = sample.startsWith("[") && sample.endsWith("]");

    if (!isObjectRecord && !isArrayRecord) return false;

    if (!isValidJsonDocument(sample)) return false;
  }

  return true;
}

export function hasStructuredPrefix(cleaned: string): boolean {
  const trimmedStart = cleaned.trimStart();

  if (!trimmedStart) return false;

  if (XML_HEADER_PATTERN.test(trimmedStart)) return true;

  if (/^<[A-Za-z_][\w:.-]*(?:\s[^<>]*)?>/.test(trimmedStart)) return true;

  if (UNIFIED_DIFF_PATTERN.test(cleaned)) return true;

  if (trimmedStart.startsWith("{") || trimmedStart.startsWith("[")) return true;

  return false;
}

export function isStructuredPayload(cleaned: string): boolean {
  const trimmed = cleaned.trim();

  if (!trimmed) return false;

  if (XML_HEADER_PATTERN.test(trimmed)) return true;

  if (DECLARATION_FREE_XML_PATTERN.test(trimmed)) return true;

  if (UNIFIED_DIFF_PATTERN.test(cleaned)) return true;

  if (/(?:^|\n)--- a\//m.test(cleaned) && /(?:^|\n)\+\+\+ b\//m.test(cleaned)) {
    return true;
  }

  const isObjectEnvelope = trimmed.startsWith("{") && trimmed.endsWith("}");
  const isArrayEnvelope = trimmed.startsWith("[") && trimmed.endsWith("]");

  if (trimmed.length <= MAX_STRUCTURED_JSON_BYTES) {
    if ((isObjectEnvelope || isArrayEnvelope) && isValidJsonDocument(trimmed)) {
      return true;
    }

    if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && isJsonLinesPayload(trimmed)) {
      return true;
    }
  } else {
    if (isObjectEnvelope && OVERSIZED_JSON_OBJECT_PREFIX.test(trimmed.slice(0, 512))) {
      return true;
    }

    if (isArrayEnvelope && OVERSIZED_JSON_ARRAY_PREFIX.test(trimmed.slice(0, 512))) {
      return true;
    }

    if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && isJsonLinesPayload(trimmed)) {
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
      omittedLines += runLength - 1;
    } else {
      for (let cursor = index; cursor < nextIndex; cursor += 1) {
        deduped.push(rawLines[cursor]!);
      }
    }

    index = nextIndex;
  }

  return { lines: deduped, omittedLines };
}

function hasBoilerplateDensity(lines: readonly string[], midStart: number, midEnd: number): boolean {
  const span = midEnd - midStart;

  if (span < PASSING_MIN_BOILERPLATE_LINES) return false;

  let matches = 0;

  for (let index = midStart; index < midEnd; index += 1) {
    if (BOILERPLATE_RUNNER_LINE_PATTERN.test(lines[index]!)) {
      matches += 1;
    }
  }

  const requiredMatches = Math.max(
    PASSING_MIN_BOILERPLATE_LINES,
    Math.ceil(span * PASSING_MIN_BOILERPLATE_RATIO),
  );

  return matches >= requiredMatches;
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

  if (
    cleaned.length < MIN_DEHYDRATE_CHARS
    || input.structuredStreamActive === true
    || isStructuredPayload(cleaned)
  ) {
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
  const omittedLines = pass1.omittedLines;

  const succeeded =
    !input.running
    && input.isPartialDrain !== true
    && input.exitCode === 0
    && !input.signal;

  if (succeeded && deduped.length > PASSING_LINE_THRESHOLD) {
    const midStart = PASSING_HEAD_KEEP;
    const midEnd = deduped.length - PASSING_TAIL_KEEP;

    if (hasBoilerplateDensity(deduped, midStart, midEnd)) {
      const signals: string[] = [];
      let priorityCount = 0;
      let routineCount = 0;

      for (let index = midStart; index < midEnd; index += 1) {
        const line = deduped[index]!;

        if (HIGH_PRIORITY_PASSING_PATTERN.test(line)) {
          if (priorityCount < PASSING_MAX_PRIORITY_SIGNALS) {
            signals.push(line);
            priorityCount += 1;
          }
        } else if (
          ROUTINE_PASSING_STATUS_PATTERN.test(line)
          && routineCount < PASSING_MAX_ROUTINE_SIGNALS
        ) {
          signals.push(line);
          routineCount += 1;
        }
      }

      const skipped = (midEnd - midStart) - signals.length;

      if (skipped > PASSING_MIN_SKIPPED) {
        const folded = [
          ...deduped.slice(0, midStart),
          `... [dehydrated ${skipped} passing lines; rerun with raw_output=true for full output] ...`,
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
  }

  const failed = !input.running && ((input.exitCode !== undefined && input.exitCode !== 0) || Boolean(input.signal));

  if (failed && deduped.length > FAILURE_LINE_THRESHOLD) {
    const midStart = FAILURE_HEAD_KEEP;
    const midEnd = deduped.length - FAILURE_TAIL_KEEP;
    const keepMiddle = new Uint8Array(deduped.length);
    const isErrorLine = new Uint8Array(deduped.length);
    let keptCount = 0;
    let keptErrors = 0;
    const matchedErrorIndices: number[] = [];

    for (let index = midStart; index < midEnd; index += 1) {
      if (!FAILURE_SIGNAL_PATTERN.test(deduped[index]!)) continue;

      isErrorLine[index] = 1;
      matchedErrorIndices.push(index);

      if (keptErrors < FAILURE_MAX_ERROR_LINES && keepMiddle[index] === 0) {
        keepMiddle[index] = 1;
        keptErrors += 1;
        keptCount += 1;
      }
    }

    let contextKept = 0;

    for (const errorIndex of matchedErrorIndices) {
      if (contextKept >= FAILURE_MAX_CONTEXT_LINES) break;

      const low = Math.max(midStart, errorIndex - FAILURE_CONTEXT_RADIUS);
      const high = Math.min(midEnd - 1, errorIndex + FAILURE_CONTEXT_RADIUS);

      for (let cursor = low; cursor <= high && contextKept < FAILURE_MAX_CONTEXT_LINES; cursor += 1) {
        if (keepMiddle[cursor] === 0 && isErrorLine[cursor] === 0) {
          keepMiddle[cursor] = 1;
          contextKept += 1;
          keptCount += 1;
        }
      }
    }

    const skipped = (midEnd - midStart) - keptCount;

    if (skipped > FAILURE_MIN_SKIPPED) {
      const folded: string[] = deduped.slice(0, midStart);
      let gapStart = -1;
      let gapHasOmittedError = false;

      for (let index = midStart; index < midEnd; index += 1) {
        if (keepMiddle[index] === 1) {
          if (gapStart >= 0) {
            const label = gapHasOmittedError ? "lines omitted" : "non-error lines omitted";
            folded.push(`... [${index - gapStart} ${label}] ...`);
            gapStart = -1;
            gapHasOmittedError = false;
          }

          folded.push(deduped[index]!);
        } else {
          if (gapStart < 0) gapStart = index;

          if (isErrorLine[index] === 1) gapHasOmittedError = true;
        }
      }

      if (gapStart >= 0) {
        const label = gapHasOmittedError ? "lines omitted" : "non-error lines omitted";
        folded.push(`... [${midEnd - gapStart} ${label}] ...`);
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
