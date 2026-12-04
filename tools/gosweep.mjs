#!/usr/bin/env node
/**
 * gosweep — resolve a Go function's direct calls without trusting the functab.
 *
 * The functab's base moves between releases and an obfuscated build can defeat a
 * straight walk. The `_func` records themselves are still readable: each carries
 * its entry offset and a name offset into the function-name table. Reading those
 * records gives an address→name map that does not depend on where the table of
 * contents sits.
 *
 *   node gosweep.mjs <pe path> <hexAddress> [byteWindow]
 *
 * Prints every direct CALL in the window, resolving targets through the map.
 */

import { readFileSync } from "node:fs";

const [path, addressArg, windowArg] = process.argv.slice(2);
if (!path || !addressArg) {
  console.error("usage: node gosweep.mjs <pe path> <hexAddress> [byteWindow]");
  process.exit(1);
}
const startAddress = Number.parseInt(addressArg.replace(/^0x/i, ""), 16);
const windowSize = Number(windowArg ?? 4096);

const buf = readFileSync(path);

function peInfo(file) {
  const peOffset = file.readUInt32LE(0x3c);
  const sectionCount = file.readUInt16LE(peOffset + 6);
  const optionalMagic = file.readUInt16LE(peOffset + 24);
  const is64 = optionalMagic === 0x20b;
  const imageBase = is64 ? Number(file.readBigUInt64LE(peOffset + 24 + 24)) : file.readUInt32LE(peOffset + 24 + 28);
  const sectionTable = peOffset + 24 + file.readUInt16LE(peOffset + 20);
  const sections = [];
  for (let i = 0; i < sectionCount; i++) {
    const at = sectionTable + i * 40;
    sections.push({
      name: file.toString("latin1", at, at + 8).replace(/\0+$/, ""),
      virtualAddress: file.readUInt32LE(at + 12),
      virtualSize: file.readUInt32LE(at + 8),
      rawSize: file.readUInt32LE(at + 16),
      rawPointer: file.readUInt32LE(at + 20),
    });
  }
  return { imageBase, sections };
}

const pe = peInfo(buf);
function toOffset(vaddr) {
  for (const section of pe.sections) {
    const start = pe.imageBase + section.virtualAddress;
    if (vaddr >= start && vaddr < start + Math.max(section.virtualSize, section.rawSize)) {
      return vaddr - start + section.rawPointer;
    }
  }
  return -1;
}

// --- locate pclntab and build the map -------------------------------------
const MAGICS = [0xfffffff1, 0xfffffff0, 0xfffffffa];
let pclnAt = -1;
for (let at = 0; at + 72 < buf.length; at += 4) {
  if (!MAGICS.includes(buf.readUInt32LE(at))) continue;
  if (buf[at + 7] !== 8) continue;
  pclnAt = at;
  break;
}
if (pclnAt === -1) {
  console.error("pclntab not found");
  process.exit(2);
}
const pclnOffset = Number(buf.readBigUInt64LE(pclnAt + 64));
const funcnameOffset = Number(buf.readBigUInt64LE(pclnAt + 32));
const textStart = Number(buf.readBigUInt64LE(pclnAt + 24));
const nameBase = pclnAt + funcnameOffset;
const funcsBase = pclnAt + pclnOffset;

function nameAt(offset) {
  if (offset < 0 || nameBase + offset >= buf.length) return "";
  let end = nameBase + offset;
  const limit = Math.min(buf.length, end + 300);
  while (end < limit && buf[end] !== 0) end++;
  return buf.toString("latin1", nameBase + offset, end);
}

// The `_func` records are laid out contiguously at a fixed stride starting from
// pclnOffset; walking that stride reads real records instead of arbitrary
// 4-byte windows, which is what produced garbage pairings.
const SYMBOL = /^[a-z][a-z0-9_\/]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/;
const map = new Map();
const RECORD = 44;
let records = 0;
let good = 0;
let lastEntry = -1;
for (let i = 0; i < 20000; i++) {
  const at = funcsBase + i * RECORD;
  if (at + 44 > buf.length) break;
  const entryOff = buf.readUInt32LE(at);
  const nameOff = buf.readInt32LE(at + 4);
  if (entryOff > 0x2000000) break;
  records++;
  const name = nameOff > 0 && nameOff < 0x400000 ? nameAt(nameOff) : "";
  if (!SYMBOL.test(name)) continue;
  if (entryOff < lastEntry) continue;
  lastEntry = entryOff;
  good++;
  const address = textStart + entryOff;
  if (!map.has(address)) map.set(address, name);
}
console.log(`records:      ${records} (${good} named, stride ${RECORD})`);
console.log(`textStart:   0x${textStart.toString(16)}`);

// --- sweep ----------------------------------------------------------------
const start = toOffset(startAddress);
if (start < 0) {
  console.error("start address not inside the image");
  process.exit(3);
}
const end = Math.min(buf.length, start + windowSize);
console.log(`sweep:       0x${startAddress.toString(16)} .. 0x${(startAddress + (end - start)).toString(16)}\n`);

const calls = [];
for (let at = start; at + 5 <= end; at++) {
  if (buf[at] !== 0xe8) continue;
  const rel = buf.readInt32LE(at + 1);
  const target = startAddress + (at - start) + 5 + rel;
  calls.push({ at: startAddress + (at - start), target, name: map.get(target) ?? null });
}

const seen = new Set();
for (const call of calls) {
  const key = `${call.target}`;
  const label = call.name ?? `sub_${call.target.toString(16)}`;
  if (seen.has(key)) continue;
  seen.add(key);
  console.log(`  0x${call.at.toString(16)}  ->  ${label}`);
}
console.log(`\ntotal calls: ${calls.length}, distinct targets: ${seen.size}, named: ${calls.filter((c) => c.name).length}`);
