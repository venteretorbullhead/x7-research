#!/usr/bin/env node
/**
 * payloads — recover the executables a decrypted dropper writes to disk.
 *
 * The stage-two script carries each binary as a base64 string next to the name
 * it will be given. This reads those pairs out of the source and writes them
 * under their intended names, so the analysis names the artefact the victim
 * actually receives rather than an anonymous buffer.
 *
 *   node payloads.mjs <stage2.py> <outDir>
 */

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

const [source, outDir] = process.argv.slice(2);
if (!source || !outDir) {
  console.error("usage: node payloads.mjs <stage2.py> <outDir>");
  process.exit(1);
}
const text = readFileSync(source, "latin1");
mkdirSync(outDir, { recursive: true });

const results = [];
for (const match of text.matchAll(/filename\d*\s*=\s*"([^"]+)"\s*\ncontent\d*\s*=\s*"([A-Za-z0-9+/=]+)"/g)) {
  const [, name, body] = match;
  const bytes = Buffer.from(body, "base64");
  const safe = name.replace(/[^\w.-]/g, "_");
  const path = join(outDir, safe);
  writeFileSync(path, bytes);
  const record = {
    name,
    path,
    base64Chars: body.length,
    bytes: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    magic: bytes.subarray(0, 2).toString("latin1"),
    headerHex: bytes.subarray(0, 16).toString("hex"),
  };
  results.push(record);
  console.log(`${name}`);
  console.log(`  path:   ${path}`);
  console.log(`  size:   ${bytes.length}`);
  console.log(`  sha256: ${record.sha256}`);
  console.log(`  magic:  ${record.headerHex}`);
  console.log("");
}

// Fallback: some variants keep the name and body on separate assignments with an
// index, so pair them positionally if the first pass found nothing.
if (!results.length) {
  const names = [...text.matchAll(/filename\d*\s*=\s*"([^"]+)"/g)].map((m) => m[1]);
  const bodies = [...text.matchAll(/content\d*\s*=\s*"([A-Za-z0-9+/=]+)"/g)].map((m) => m[1]);
  for (let i = 0; i < Math.min(names.length, bodies.length); i++) {
    const bytes = Buffer.from(bodies[i], "base64");
    const safe = names[i].replace(/[^\w.-]/g, "_");
    const path = join(outDir, safe);
    writeFileSync(path, bytes);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    results.push({ name: names[i], path, bytes: bytes.length, sha256, headerHex: bytes.subarray(0, 16).toString("hex") });
    console.log(`${names[i]}  ${bytes.length}  ${sha256}  ${bytes.subarray(0, 16).toString("hex")}`);
  }
}

writeFileSync(join(outDir, "manifest.json"), JSON.stringify(results, null, 2));
console.log(JSON.stringify(results, null, 2));
