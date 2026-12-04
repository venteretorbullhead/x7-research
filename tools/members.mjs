#!/usr/bin/env node
/**
 * members — inventory the compressed members inside a packed executable.
 *
 * Prints each inflatable member's offset, size, leading bytes and any readable
 * text, so the one member that is not standard library stands out. A PyInstaller
 * bundle carries hundreds of members; the entry script is the odd one, and it is
 * usually small.
 *
 *   node members.mjs <path> [--max 200000]
 */

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { createHash } from "node:crypto";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node members.mjs <path> [--max N]");
  process.exit(1);
}
const maxAt = args.indexOf("--max");
const maxSize = maxAt !== -1 ? Number(args[maxAt + 1]) : 200_000;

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
  if (out.length < 256) continue;
  rows.push({ at, size: out.length, data: out });
}

console.log(`members: ${rows.length}`);
const small = rows.filter((r) => r.size <= maxSize);
console.log(`under ${maxSize}: ${small.length}\n`);

for (const row of small) {
  const head = row.data.subarray(0, 8).toString("hex");
  const text = row.data.toString("latin1");
  const runs = text.match(/[\x20-\x7e]{8,}/g) ?? [];
  const sample = runs
    .filter((r) => !/^[A-Za-z0-9+/=_\-]{40,}$/.test(r))
    .slice(0, 6)
    .map((r) => (r.length > 70 ? r.slice(0, 70) + "…" : r));
  console.log(`0x${row.at.toString(16).padStart(8, "0")}  ${String(row.size).padStart(8)}  ${head}  ${createHash("sha1").update(row.data).digest("hex").slice(0, 10)}`);
  for (const line of sample) console.log(`            ${line}`);
}

console.log("\n--- all member sizes ---");
console.log(rows.map((r) => `${r.at}:${r.size}`).join(", "));
