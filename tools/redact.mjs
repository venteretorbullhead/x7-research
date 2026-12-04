#!/usr/bin/env node
/**
 * redact — shrink a recovered stage-two source down to its logic.
 *
 * The original carries the two payloads inline as multi-megabyte base64 strings,
 * which means publishing it publishes the malware in an encoded form. Replacing
 * each body with its length and hash keeps the code readable and verifiable
 * while leaving the binaries where they are.
 *
 *   node redact.mjs <stage2.py> <output.py>
 */

import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error("usage: node redact.mjs <stage2.py> <output.py>");
  process.exit(1);
}

const source = readFileSync(input, "latin1");
console.log(`input:  ${source.length} chars`);
console.log(`sha256: ${createHash("sha256").update(Buffer.from(source, "latin1")).digest("hex")}`);

// Line-by-line: two of the lines are tens of megabytes, and running one global
// replace over the whole buffer overflows the host's stack.
const lines = source.split("\n");
const out = [];
for (const line of lines) {
  if (/^content\d*\s*=\s*"/.test(line) && line.length > 4096) {
    const match = line.match(/^(content\d*\s*=\s*")([A-Za-z0-9+/=]+)("\s*)$/);
    if (match) {
      const [, prefix, body, suffix] = match;
      const bytes = Buffer.from(body, "base64");
      const digest = createHash("sha256").update(bytes).digest("hex");
      out.push(`${prefix}<redacted: ${body.length} base64 chars -> ${bytes.length} bytes, sha256 ${digest}>${suffix}`);
      continue;
    }
  }
  out.push(line);
}
const redacted = out.join("\n");

writeFileSync(output, redacted);
console.log(`output: ${output} (${redacted.length} chars)`);
