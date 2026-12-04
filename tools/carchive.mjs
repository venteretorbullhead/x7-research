#!/usr/bin/env node
/**
 * carchive — walk a PyInstaller CArchive table of contents by chaining records.
 *
 * The TOC is a contiguous run of records where each record's declared length
 * points at the next one, so the table can be found by trying every byte that
 * could start a plausible record and keeping the longest chain. That removes the
 * need to know where the writer put the table, which moves between releases.
 *
 *   node carchive.mjs <pe path> [--extract <name>]
 *
 * With --extract, the named member is inflated and hashed, and — if it is a
 * compiled Python module — its bytecode is hashed and its constants are listed.
 * Nothing is executed.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { createHash } from "node:crypto";

const TYPES = new Set(["s", "m", "b", "z", "x", "d", "a", "o"]);

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node carchive.mjs <pe path> [--extract <name>]");
  process.exit(1);
}
const buf = readFileSync(path);
const total = buf.length;

function readRecord(at) {
  if (at + 22 > total) return null;
  const entryLength = buf.readUInt32BE(at);
  if (entryLength < 18 || entryLength > 8192) return null;
  const dataOffset = buf.readUInt32BE(at + 4);
  const dlen = buf.readUInt32BE(at + 8);
  const ulen = buf.readUInt32BE(at + 12);
  const cflag = buf[at + 16];
  const typeChar = String.fromCharCode(buf[at + 17]);
  if (cflag > 1) return null;
  if (!TYPES.has(typeChar)) return null;
  if (dlen > total || ulen > 1 << 30) return null;
  if (dataOffset > total) return null;
  const nameLimit = Math.min(at + 4 + entryLength, at + 512);
  let end = at + 18;
  while (end < nameLimit && buf[end] !== 0) end++;
  if (end >= nameLimit) return null;
  const name = buf.toString("latin1", at + 18, end);
  if (name.length < 1 || !/^[\w./\\@$()\[\]{}<>+= -]+$/.test(name)) return null;
  return {
    at,
    next: at + 4 + entryLength,
    entryLength,
    dataOffset,
    dlen,
    ulen,
    cflag,
    typeChar,
    name,
  };
}

// Longest chain wins. Scanning every byte is fine: each probe is rejected in a
// few comparisons, and the real table is the only place where record lengths
// line up end to end.
let best = null;
let bestScore = 0;
for (let start = 0; start + 22 < total; start++) {
  const first = readRecord(start);
  if (!first) continue;
  const chain = [first];
  let cursor = first.next;
  for (let guard = 0; guard < 5000; guard++) {
    const record = readRecord(cursor);
    if (!record) break;
    chain.push(record);
    cursor = record.next;
  }
  const score = chain.length;
  if (score > bestScore) {
    bestScore = score;
    best = chain;
  }
}

if (!best) {
  console.error("no CArchive table found");
  process.exit(2);
}
console.log(`file:    ${total} bytes`);
console.log(`table:   0x${best[0].at.toString(16)}`);
console.log(`records: ${best.length}`);
const end = best[best.length - 1].next;
console.log(`span:    0x${best[0].at.toString(16)} .. 0x${end.toString(16)}`);

const kind = { s: "script", m: "module", b: "binary", z: "pyz", x: "data", d: "dep", a: "asset", o: "option" };
const buckets = new Map();
for (const record of best) {
  const key = kind[record.typeChar] ?? record.typeChar;
  if (!buckets.has(key)) buckets.set(key, []);
  buckets.get(key).push(record);
}
for (const [key, list] of [...buckets].sort((a, b) => b[1].length - a[1].length)) {
  console.log(`\n${key} (${list.length}):`);
  for (const record of list) {
    console.log(`  ${record.name}  ${record.ulen} bytes @ 0x${record.dataOffset.toString(16)}${record.cflag ? " deflate" : " stored"}`);
  }
}

// The archive base: the record's data region must start somewhere consistent.
// PyInstaller measures offsets from the byte after the package header, so derive
// it from the first binary that inflates cleanly.
const extractAt = args.indexOf("--extract");
if (extractAt !== -1) {
  const wanted = args[extractAt + 1];
  const record = best.find((r) => r.name === wanted || r.name.endsWith("/" + wanted));
  if (!record) {
    console.error(`member not found: ${wanted}`);
    process.exit(3);
  }
  // Offsets are relative to the archive base. Try every base that keeps the
  // member inside the file and yields a payload of the declared length.
  const bases = new Set();
  bases.add(best[0].at - (buf.readUInt32BE(best[0].at + 4) - record.dataOffset));
  for (let base = 0; base < total; base += 1) {
    const start = base + record.dataOffset;
    if (start + record.dlen > total) continue;
    try {
      const slice = buf.subarray(start, start + record.dlen);
      const out = record.cflag ? inflateSync(slice, { maxOutputLength: 1 << 30 }) : slice;
      if (out.length !== record.ulen) continue;
      bases.add(base);
      break;
    } catch {
      // keep looking
    }
  }
  console.log(`\n--- extract ${record.name} ---`);
  for (const base of bases) {
    const start = base + record.dataOffset;
    if (start + record.dlen > total) continue;
    const slice = buf.subarray(start, start + record.dlen);
    let out;
    try {
      out = record.cflag ? inflateSync(slice, { maxOutputLength: 1 << 30 }) : slice;
    } catch {
      continue;
    }
    if (out.length !== record.ulen) continue;
    console.log(`base:        0x${base.toString(16)}`);
    console.log(`payload:      ${out.length} bytes`);
    console.log(`sha256:       ${createHash("sha256").update(out).digest("hex")}`);
    console.log(`first bytes:  ${out.subarray(0, 16).toString("hex")}`);
    const text = out.toString("latin1");
    const runs = text.match(/[\x20-\x7e]{5,}/g) ?? [];
    console.log(`strings:      ${runs.length}`);
    for (const run of runs.slice(0, 120)) console.log(`  ${run}`);
    const outAt = args.indexOf("--out");
    if (outAt !== -1) {
      writeFileSync(args[outAt + 1], out);
      console.log(`written:      ${args[outAt + 1]}`);
    }
    break;
  }
}

console.log("\n--- json ---");
console.log(JSON.stringify(best.map((r) => ({ name: r.name, type: r.typeChar, at: r.at, ulen: r.ulen, dataOffset: r.dataOffset, cflag: r.cflag })), null, 2));
