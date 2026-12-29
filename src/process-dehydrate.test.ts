import assert from "node:assert/strict";
import test from "node:test";
import {
  cleanTerminalStream,
  dehydrateProcessOutput,
  isStructuredPayload,
} from "./process-dehydrate.js";

test("cleanTerminalStream strips ANSI sequences and collapses carriage-return progress overwrites", () => {
  const raw =
    "\u001b[38:2:255:0:0mDownloading 10%\u001b[0m\rDownloading 55%\r\u001b[1mDownloading 100%\u001b[0m\r\n"
    + "\u001b]0;build-title\u0007Spinner frame 1\rSpinner frame 2\r\n"
    + "Done.\n";

  const cleaned = cleanTerminalStream(raw);

  assert.equal(cleaned, "Downloading 100%\nSpinner frame 2\nDone.\n");
});

test("passing output over 64 lines folds boilerplate while keeping warnings and summary", () => {
  const lines: string[] = [];

  for (let index = 1; index <= 300; index += 1) {
    if (index >= 30 && index <= 50) {
      lines.push(`ok ${index} - subtarget check passed`);
    } else if (index === 95) {
      lines.push("WARN deprecated package-foo@1.0.0: upgrade soon");
    } else if (index === 180) {
      lines.push("warning: unused configuration key in workspace");
    } else if (index === 300) {
      lines.push("Test Summary: 298 passed, 0 failed (total 298)");
    } else {
      lines.push(`ok test_case_${index} (4ms) - routine module verification line`);
    }
  }

  const raw = `${lines.join("\n")}\n`;

  const result = dehydrateProcessOutput({
    raw,
    running: false,
    exitCode: 0,
  });

  assert.equal(result.dehydrated, true);
  assert.ok(result.omittedLines > 200);

  const outputLines = result.output.trim().split("\n");
  assert.ok(outputLines.length < 70);
  assert.match(result.output, /WARN deprecated package-foo@1\.0\.0/);
  assert.match(result.output, /warning: unused configuration key/);
  assert.match(result.output, /Test Summary: 298 passed/);
  assert.match(result.output, /dehydrated \d+ passing lines/);
  assert.doesNotMatch(result.output, /or poll/);
});

test("unique grep and file-search matches on exitCode=0 are never folded as boilerplate", () => {
  const matches: string[] = [];

  for (let index = 1; index <= 100; index += 1) {
    matches.push(`src/module_${index}.ts:${index * 3}: export const value_${index} = ${index};`);
  }

  const raw = `${matches.join("\n")}\n`;

  const result = dehydrateProcessOutput({
    raw,
    running: false,
    exitCode: 0,
  });

  assert.equal(result.dehydrated, false);
  assert.equal(result.output, raw);
});

test("failing output over 120 KB preserves middle error hunks with context", () => {
  const lines: string[] = [];
  const filler = "compiling crate_module_item_with_verbose_diagnostics_output_padding_0123456789";

  for (let index = 1; index <= 1_600; index += 1) {
    if (index === 800) {
      lines.push("context before error -1");
      lines.push("error[E0308]: mismatched types in src/engine.rs:142:9");
      lines.push("  expected `Result<Frame, EngineError>`, found `Option<Frame>`");
    } else {
      lines.push(`[${index}] ${filler}`);
    }
  }

  const raw = `${lines.join("\n")}\n`;
  assert.ok(raw.length > 120_000);

  const result = dehydrateProcessOutput({
    raw,
    running: false,
    exitCode: 1,
  });

  assert.equal(result.dehydrated, true);
  assert.ok(result.output.length < 20_000);
  assert.match(result.output, /context before error -1/);
  assert.match(result.output, /error\[E0308\]: mismatched types in src\/engine\.rs:142:9/);
  assert.match(result.output, /expected `Result<Frame, EngineError>`/);
  assert.match(result.output, /non-error lines omitted/);
});

test("failing output retains all matched error lines even after optional context budget fills", () => {
  const lines: string[] = [];

  for (let index = 1; index <= 15; index += 1) {
    lines.push(`header line ${index} padding_0123456789`);
  }

  for (let errId = 1; errId <= 110; errId += 1) {
    lines.push(`info trace before ${errId}`);
    lines.push(`error: unique diagnostic ${errId} in compiler pass`);
    lines.push(`info trace after ${errId}`);
  }

  for (let index = 1; index <= 55; index += 1) {
    lines.push(`footer line ${index} padding_0123456789`);
  }

  const result = dehydrateProcessOutput({
    raw: `${lines.join("\n")}\n`,
    running: false,
    exitCode: 1,
  });

  assert.equal(result.dehydrated, true);
  assert.match(result.output, /error: unique diagnostic 1 in compiler pass/);
  assert.match(result.output, /error: unique diagnostic 110 in compiler pass/);
});

test("structured JSON, NDJSON, and unified diffs bypass middle-line dehydration", () => {
  const entries: Array<{ id: number; status: string; detail: string }> = [];

  for (let index = 0; index < 200; index += 1) {
    entries.push({
      id: index,
      status: "ok",
      detail: `structured record payload entry number ${index}`,
    });
  }

  const jsonText = `${JSON.stringify(entries, null, 2)}\n`;
  assert.equal(isStructuredPayload(jsonText), true);

  const jsonResult = dehydrateProcessOutput({
    raw: jsonText,
    running: false,
    exitCode: 0,
  });

  assert.equal(jsonResult.dehydrated, false);
  assert.deepEqual(JSON.parse(jsonResult.output), entries);

  const ndjsonText = `${entries.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
  assert.equal(isStructuredPayload(ndjsonText), true);

  const arrayNdjsonLines: string[] = [];

  for (let index = 0; index < 80; index += 1) {
    arrayNdjsonLines.push(JSON.stringify([1, "same structured array record padding"]));
  }

  const arrayNdjson = `${arrayNdjsonLines.join("\n")}\n`;
  assert.equal(isStructuredPayload(arrayNdjson), true);
  assert.equal(dehydrateProcessOutput({ raw: arrayNdjson, running: true }).output, arrayNdjson);

  const xmlItems: string[] = ["<catalog>"];

  for (let index = 0; index < 80; index += 1) {
    xmlItems.push("  <item>identical-structured-xml-record</item>");
  }

  xmlItems.push("</catalog>");
  const declarationFreeXml = `${xmlItems.join("\n")}\n`;
  assert.equal(isStructuredPayload(declarationFreeXml), true);
  assert.equal(
    dehydrateProcessOutput({ raw: declarationFreeXml, running: true }).output,
    declarationFreeXml,
  );

  const diffLines = [
    "diff --git a/src/example.ts b/src/example.ts",
    "index 1111111..2222222 100644",
    "--- a/src/example.ts",
    "+++ b/src/example.ts",
    "@@ -1,120 +1,120 @@",
  ];

  for (let index = 0; index < 150; index += 1) {
    diffLines.push(`+export const line_${index} = "preserved diff line content ${index}";`);
  }

  const diffText = `${diffLines.join("\n")}\n`;

  const diffResult = dehydrateProcessOutput({
    raw: diffText,
    running: false,
    exitCode: 0,
  });

  assert.equal(diffResult.dehydrated, false);
  assert.equal(diffResult.output, diffText);
});

test("rawOutput=true preserves raw bytes including ANSI codes and repeated lines", () => {
  const repeated: string[] = [];

  for (let index = 0; index < 100; index += 1) {
    repeated.push("\u001b[33midentical-line-with-ansi-padding-0123456789\u001b[0m");
  }

  const raw = `${repeated.join("\n")}\r\ntrailing\rprogress\n`;

  const bypassed = dehydrateProcessOutput({
    raw,
    running: false,
    exitCode: 0,
    rawOutput: true,
  });

  assert.equal(bypassed.dehydrated, false);
  assert.equal(bypassed.omittedLines, 0);
  assert.equal(bypassed.output, raw);
});

test("running output collapses consecutive duplicate lines without dropping distinct middle lines", () => {
  const lines: string[] = [];

  for (let index = 0; index < 40; index += 1) {
    lines.push("polling worker heartbeat...");
  }

  for (let index = 0; index < 60; index += 1) {
    lines.push(`distinct progress step ${index}: compiling subtarget`);
  }

  const raw = `${lines.join("\n")}\n`;

  const runningResult = dehydrateProcessOutput({
    raw,
    running: true,
  });

  assert.equal(runningResult.dehydrated, true);
  assert.equal(runningResult.omittedLines, 39);
  assert.match(runningResult.output, /repeated 39 times/);
  assert.match(runningResult.output, /distinct progress step 30/);
});
