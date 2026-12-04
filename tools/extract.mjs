#!/usr/bin/env node
/**
 * extract — inflate one member out of a packed image by its byte offset.
 *
 * Used once the inventory names the member that matters. The output is the raw
 * inflated buffer, not an extracted archive, so the analysis stays on the code
 * object and nothing gets written into an import path.
 *
 *   node extract.mjs <path> <hexOffset> <outFile>
 */

import { readFileSync, writeFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { createHash } from "node:crypto";

const [path, offsetArg, outPath] = process.argv.slice(2);
if (!path || !offsetArg || !outPath) {
  console.error("usage: node extract.mjs <path> <hexOffset> <outFile>");
  process.exit(1);
}
const buf = readFileSync(path);
const at = Number.parseInt(offsetArg.replace(/^0x/i, ""), 16);
const out = inflateSync(buf.subarray(at), { maxOutputLength: 256 * 1024 * 1024 });
writeFileSync(outPath, out);
console.log(`offset: 0x${at.toString(16)}`);
console.log(`size:   ${out.length}`);
console.log(`sha256: ${createHash("sha256").update(out).digest("hex")}`);
console.log(`head:   ${out.subarray(0, 32).toString("hex")}`);
const runs = [];
// Chunk the scan: a single global match over a 60 MB buffer blows the stack.
for (let offset = 0; offset < out.length; offset += 4 * 1024 * 1024) {
  const chunk = out.subarray(offset, Math.min(offset + 4 * 1024 * 1024 + 4096, out.length)).toString("latin1");
  for (const match of chunk.matchAll(/[\x20-\x7e]{6,}/g)) runs.push(match[0]);
}
console.log(`runs:   ${runs.length}`);
for (const run of runs.slice(0, 80)) {
  console.log(`  ${run.length > 160 ? run.slice(0, 160) + "…" : run}`);
}
