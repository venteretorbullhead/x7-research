#!/usr/bin/env node
/**
 * pyi-scan — recover a PyInstaller bundle inventory by structure, not by
 * guessing at offsets.
 *
 * Different PyInstaller generations place the table of contents differently and
 * some builds marshal it instead of writing a flat record list. Rather than
 * depend on one layout, this scans the whole image for records that satisfy the
 * CArchive shape and keeps the ones whose offsets, lengths and type byte are
 * mutually consistent. The result is the module inventory: what Python code and
 * which native libraries the executable carries.
 *
 *   node pyi-scan.mjs <pe path>
 */

import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const TYPES = new Set(["s", "m", "b", "z", "x", "d", "a"]);

const path = process.argv[2];
if (!path) {
  console.error("usage: node pyi-scan.mjs <pe path>");
  process.exit(1);
}
const buf = readFileSync(path);
const total = buf.length;

/// A CArchive record: u32 length, u32 offset, u32 compressed, u32 uncompressed,
/// u8 compression flag, ascii type, NUL-terminated name, padded. Offsets are
/// relative to the archive base, which we derive as (record position - offset)
/// and require to be identical for every record we keep.
const found = [];
const seen = new Set();
for (let at = 0; at + 26 < total; at++) {
  const entryLength = buf.readUInt32BE(at);
  if (entryLength < 18 || entryLength > 4096) continue;
  const dataOffset = buf.readUInt32BE(at + 4);
  const compressed = buf.readUInt32BE(at + 8);
  const uncompressed = buf.readUInt32BE(at + 12);
  const flag = buf[at + 16];
  const typeChar = String.fromCharCode(buf[at + 17]);
  if (flag > 1) continue;
  if (!TYPES.has(typeChar)) continue;
  if (compressed > total || uncompressed > 1 << 30) continue;
  if (dataOffset > total) continue;

  let nameEnd = at + 18;
  const limit = Math.min(at + 4 + entryLength, at + 300);
  while (nameEnd < limit && buf[nameEnd] !== 0) nameEnd++;
  if (nameEnd === limit) continue;
  const name = buf.toString("latin1", at + 18, nameEnd);
  if (!name || name.length < 2) continue;
  if (!/^[\w./\\:@$()\[\]{}<>+-]+$/.test(name)) continue;

  const base = at - dataOffset;
  const key = `${base}:${name}`;
  if (seen.has(key)) continue;
  seen.add(key);
  found.push({ at, base, name, typeChar, flag, compressed, uncompressed });
}

// Keep the base that explains the most records: that is the real archive origin,
// not a coincidental alignment somewhere in the code section.
const byBase = new Map();
for (const record of found) {
  if (!byBase.has(record.base)) byBase.set(record.base, []);
  byBase.get(record.base).push(record);
}
const ranked = [...byBase.entries()].sort((a, b) => b[1].length - a[1].length);
console.log(`file:      ${total} bytes`);
console.log(`sha256:    ${createHash("sha256").update(buf).digest("hex")}`);
console.log(`candidates: ${ranked.length} bases, best carries ${ranked[0]?.[1].length ?? 0} records`);

if (!ranked.length) process.exit(3);

const archive = ranked[0][1].sort((a, b) => a.at - b.at);
const base = ranked[0][0];
console.log(`archive base: 0x${(base < 0 ? 0 : base).toString(16)}`);
console.log(`records:   ${archive.length}`);

const kind = { s: "script", m: "module", b: "binary", z: "pyz", x: "data", d: "dep", a: "asset" };
const buckets = new Map();
for (const record of archive) {
  const key = kind[record.typeChar] ?? record.typeChar;
  if (!buckets.has(key)) buckets.set(key, []);
  buckets.get(key).push(record);
}
for (const [key, list] of [...buckets].sort((a, b) => b[1].length - a[1].length)) {
  console.log(`\n${key} (${list.length}):`);
  for (const record of list) {
    console.log(`  ${record.name}   ${record.uncompressed} bytes${record.flag ? " (deflate)" : ""}`);
  }
}

console.log("\n--- json ---");
console.log(
  JSON.stringify(
    archive.map((r) => ({ name: r.name, type: r.typeChar, offset: r.at, bytes: r.uncompressed })),
    null,
    2
  )
);
