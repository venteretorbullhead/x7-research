#!/usr/bin/env node
/**
 * scripts — list the compiled Python modules inside a packed image by the
 * filename recorded in each code object.
 *
 * A PyInstaller bundle names every bundled module in its own bytecode, so the
 * filenames are the inventory. This walks the inflatable members, keeps the ones
 * that are marshal code objects, and prints the co_filename each one carries.
 *
 *   node scripts.mjs <path>
 */

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";

const path = process.argv[2];
if (!path) {
  console.error("usage: node scripts.mjs <path>");
  process.exit(1);
}
const buf = readFileSync(path);
const VALID = new Set([0x01, 0x5e, 0x9c, 0xda]);
const rows = [];

for (let at = 0; at + 2 < buf.length; at++) {
  if (buf[at] !== 0x78 || !VALID.has(buf[at + 1])) continue;
  if (((buf[at] << 8) | buf[at + 1]) % 31 !== 0) continue;
  let out;
  try {
    out = inflateSync(buf.subarray(at), { maxOutputLength: 64 * 1024 * 1024 });
  } catch {
    continue;
  }
  if (out.length < 200) continue;
  // Marshal code objects start with 'c' (0x63) or its ref-flagged form 0xe3.
  if (out[0] !== 0x63 && out[0] !== 0xe3) continue;
  rows.push({ at, size: out.length, data: out });
}

console.log(`code members: ${rows.length}\n`);
for (const row of rows) {
  const text = row.data.toString("latin1");
  const names = [...new Set(text.match(/[\w./\\-]{3,80}\.pyc?\b/g) ?? [])];
  const label = names.length ? names.slice(0, 4).join(" | ") : "(no filename)";
  console.log(`0x${row.at.toString(16).padStart(8, "0")}  ${String(row.size).padStart(7)}  ${label}`);
}
