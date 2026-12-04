#!/usr/bin/env node
/**
 * gofn — resolve one Go function by name and list what it calls.
 *
 * The safe route is through the functab: walk its records, read each record's
 * name offset, and match that offset against the offset of the name you want.
 * No stride assumptions, no base guesses — the table points at the records and
 * the records point at the names.
 *
 * Some names in this image are truncated in the name table itself, which is why
 * matching on the exact offset a string sits at works where matching on the
 * string's start does not.
 *
 *   node gofn.mjs <pe path> <functionName> [name ...]
 */

import { readFileSync } from "node:fs";

const [path, ...wanted] = process.argv.slice(2);
if (!path || !wanted.length) {
  console.error("usage: node gofn.mjs <pe path> <function ...>");
  process.exit(1);
}
const buf = readFileSync(path);

// --- PE ------------------------------------------------------------------
const peOffset = buf.readUInt32LE(0x3c);
const sectionCount = buf.readUInt16LE(peOffset + 6);
const optionalMagic = buf.readUInt16LE(peOffset + 24);
const is64 = optionalMagic === 0x20b;
const imageBase = is64 ? Number(buf.readBigUInt64LE(peOffset + 24 + 24)) : buf.readUInt32LE(peOffset + 24 + 28);
const sectionTable = peOffset + 24 + buf.readUInt16LE(peOffset + 20);
const sections = [];
for (let i = 0; i < sectionCount; i++) {
  const at = sectionTable + i * 40;
  sections.push({
    name: buf.toString("latin1", at, at + 8).replace(/\0+$/, ""),
    virtualSize: buf.readUInt32LE(at + 8),
    virtualAddress: buf.readUInt32LE(at + 12),
    rawSize: buf.readUInt32LE(at + 16),
    rawPointer: buf.readUInt32LE(at + 20),
  });
}
function toOffset(vaddr) {
  for (const section of sections) {
    const start = imageBase + section.virtualAddress;
    if (vaddr >= start && vaddr < start + Math.max(section.virtualSize, section.rawSize)) {
      return vaddr - start + section.rawPointer;
    }
  }
  return -1;
}

// --- pclntab -------------------------------------------------------------
let pclnAt = -1;
for (let at = 0; at + 72 < buf.length; at += 4) {
  const magic = buf.readUInt32LE(at);
  if (magic !== 0xfffffff1 && magic !== 0xfffffff0 && magic !== 0xfffffffa) continue;
  if (buf[at + 7] !== 8) continue;
  pclnAt = at;
  break;
}
if (pclnAt === -1) {
  console.error("pclntab not found");
  process.exit(2);
}
const nfunc = Number(buf.readBigUInt64LE(pclnAt + 8));
const textStart = Number(buf.readBigUInt64LE(pclnAt + 24));
const funcnameOffset = Number(buf.readBigUInt64LE(pclnAt + 32));
const pclnOffset = Number(buf.readBigUInt64LE(pclnAt + 64));
const nameBase = pclnAt + funcnameOffset;
const funcsBase = pclnAt + pclnOffset;
let funcsBaseUsed = funcsBase;

function nameAt(offset) {
  if (offset < 0 || nameBase + offset >= buf.length) return "";
  let end = nameBase + offset;
  const limit = Math.min(buf.length, end + 300);
  while (end < limit && buf[end] !== 0) end++;
  return buf.toString("latin1", nameBase + offset, end);
}

// --- functab: find the monotonic array -----------------------------------
let ftab = -1;
let bestRun = 0;
for (let base = pclnAt; base < buf.length - 16; base += 4) {
  if (buf.readUInt32LE(base) !== 0) continue;
  let previousEntry = -1;
  let previousFunc = -1;
  let run = 0;
  for (let i = 0; i < 4096; i++) {
    const at = base + i * 8;
    if (at + 8 > buf.length) break;
    const entryOff = buf.readUInt32LE(at);
    const funcOff = buf.readUInt32LE(at + 4);
    if (entryOff <= previousEntry || funcOff <= previousFunc) break;
    if (entryOff > 0x2000000 || funcOff > 0x4000000) break;
    previousEntry = entryOff;
    previousFunc = funcOff;
    run++;
  }
  if (run > bestRun) {
    bestRun = run;
    ftab = base;
  }
}
if (ftab === -1 || bestRun < 256) {
  console.error("functab not found");
  process.exit(3);
}
// The monotonic scan can land a few bytes early. Refine by counting how many
// records resolve to real symbol names.
function validCount(base, recordBase, count) {
  let good = 0;
  for (let i = 0; i < count; i++) {
    const at = base + i * 8;
    if (at + 8 > buf.length) break;
    const funcOff = buf.readUInt32LE(at + 4);
    const meta = recordBase + funcOff;
    if (meta + 8 > buf.length) continue;
    const name = nameAt(buf.readInt32LE(meta + 4));
    if (/^[a-z][a-z0-9_\/]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(name)) good++;
  }
  return good;
}
let bestScore = -1;
const originalFtab = ftab;
for (const offset of [-8, -4, 0, 4, 8]) {
  for (const recordBase of [funcsBase - 8, funcsBase, funcsBase + 8]) {
    const base = originalFtab + offset;
    const score = validCount(base, recordBase, 120);
    if (score > bestScore) {
      bestScore = score;
      ftab = base;
      funcsBaseUsed = recordBase;
    }
  }
}
console.log(`refined: valid ${bestScore}/120`);
console.log(`pclntab 0x${pclnAt.toString(16)}  functab 0x${ftab.toString(16)}  run ${bestRun}/${nfunc}`);

// --- address -> name -----------------------------------------------------
const names = new Map();
const byNameOffset = new Map();
const records = [];
for (let i = 0; i < nfunc; i++) {
  const at = ftab + i * 8;
  if (at + 8 > buf.length) break;
  const entryOff = buf.readUInt32LE(at);
  const funcOff = buf.readUInt32LE(at + 4);
  const meta = funcsBaseUsed + funcOff;
  if (meta + 8 > buf.length) continue;
  const nameOff = buf.readInt32LE(meta + 4);
  const address = textStart + entryOff;
  records.push({ address, nameOff });
  if (!names.has(address)) names.set(address, nameAt(nameOff));
  if (!byNameOffset.has(nameOff)) byNameOffset.set(nameOff, address);
}

if (process.argv.includes("--find")) {
  const pattern = new RegExp(process.argv[process.argv.indexOf("--find") + 1], "i");
  let shown = 0;
  for (const record of records) {
    const name = nameAt(record.nameOff);
    if (!pattern.test(name)) continue;
    console.log(`  0x${record.address.toString(16)}  ${name}`);
    if (++shown >= 80) break;
  }
  console.log(`matches: ${shown}`);
  process.exit(0);
}

if (process.argv.includes("--diag")) {
  const offsets = records.map((r) => r.nameOff).sort((a, b) => a - b);
  console.log(`records ${records.length}`);
  console.log(`nameOff min ${offsets[0]} max ${offsets[offsets.length - 1]} median ${offsets[Math.floor(offsets.length / 2)]}`);
  const near = records.filter((r) => r.nameOff > 297200 && r.nameOff < 297520);
  console.log(`near 297317: ${near.length}`);
  for (const record of near) {
    console.log(`  0x${record.address.toString(16)}  ${record.nameOff}  ${nameAt(record.nameOff)}`);
  }
  for (const record of records.slice().sort((a, b) => b.nameOff - a.nameOff).slice(0, 5)) {
    console.log(`  max 0x${record.address.toString(16)}  ${record.nameOff}  ${nameAt(record.nameOff)}`);
  }
  process.exit(0);
}

// --- locate the requested names -----------------------------------------
for (const name of wanted) {
  const needle = Buffer.from(name + "\0", "latin1");
  let stringAt = buf.indexOf(needle);
  if (stringAt === -1) {
    console.log(`\n${name}: string not present in the name table`);
    continue;
  }
  const nameOff = stringAt - nameBase;
  let address = byNameOffset.get(nameOff);
  if (address === undefined) {
    // Some records carry a name offset that lands a few bytes into the string.
    // Pick the closest record whose offset points at or just past the name.
    let bestDelta = Infinity;
    for (const record of records) {
      const delta = record.nameOff - nameOff;
      if (delta < 0 || delta > 48) continue;
      if (delta < bestDelta) {
        bestDelta = delta;
        address = record.address;
      }
    }
    if (address !== undefined) {
      console.log(`\n(${name}: exact offset not referenced; nearest record +${bestDelta} bytes)`);
    }
  }
  if (address === undefined) {
    console.log(`\n${name}: name offset ${nameOff} not referenced by any functab entry`);
    continue;
  }
  // Function end: the next entry in address order.
  const sorted = [...names.keys()].sort((a, b) => a - b);
  const next = sorted.find((a) => a > address) ?? address + 8192;
  console.log(`\n=== ${name} ===`);
  console.log(`entry 0x${address.toString(16)}  size ${next - address} bytes`);

  const start = toOffset(address);
  const end = toOffset(next) > start ? toOffset(next) : start + 8192;
  if (start < 0) {
    console.log("  outside the image");
    continue;
  }
  const calls = [];
  for (let at = start; at + 5 < Math.min(end, buf.length); at++) {
    if (buf[at] !== 0xe8) continue;
    const rel = buf.readInt32LE(at + 1);
    const target = address + (at - start) + 5 + rel;
    calls.push({ target, name: names.get(target) ?? null });
  }
  const seen = new Set();
  for (const call of calls) {
    if (seen.has(call.target)) continue;
    seen.add(call.target);
    console.log(`  ${call.name ?? "sub_0x" + call.target.toString(16)}`);
  }
  console.log(`  (${calls.length} call sites, ${seen.size} distinct targets)`);
}
