#!/usr/bin/env node
/**
 * gocall — read a Go function's call graph from the binary.
 *
 * Go binaries keep a function table (pclntab) mapping every entry point to a
 * name, and call instructions are plain `E8 rel32`. Between the two, a function's
 * direct calls can be listed by name without a disassembler and without running
 * anything. This is what turns "the symbols suggest" into "the code calls".
 *
 *   node gocall.mjs <pe path> [function ...]
 *
 * Default target is main.main.
 */

import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node gocall.mjs <pe path> [function ...]");
  process.exit(1);
}
const targets = args.slice(1);
if (!targets.length) targets.push("main.main");

const buf = readFileSync(path);

// --- PE sections, so a virtual address can become a file offset -------------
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
  return { is64, imageBase, sections };
}

const pe = peInfo(buf);

function vaddrToOffset(vaddr) {
  for (const section of pe.sections) {
    const start = pe.imageBase + section.virtualAddress;
    if (vaddr >= start && vaddr < start + Math.max(section.virtualSize, section.rawSize)) {
      return vaddr - start + section.rawPointer;
    }
  }
  return -1;
}

// --- locate pclntab -------------------------------------------------------
// Go 1.20+ magic is 0xFFFFFFF1; older builds use 0xFFFFFFF0/0xFFFFFFFA.
const MAGICS = [0xfffffff1, 0xfffffff0, 0xfffffffa, 0xfffffffb];
let pclnAt = -1;
let magic = 0;
for (let at = 0; at + 8 < buf.length; at += 4) {
  const value = buf.readUInt32LE(at);
  if (!MAGICS.includes(value)) continue;
  const ptrSize = buf[at + 7];
  if (ptrSize !== 8 && ptrSize !== 4) continue;
  pclnAt = at;
  magic = value;
  break;
}
if (pclnAt === -1) {
  console.error("pclntab not found");
  process.exit(2);
}

const ptr = 8;
const readPtr = (at) => Number(buf.readBigUInt64LE(at));

const nfunc = readPtr(pclnAt + 8);
const nfiles = readPtr(pclnAt + 16);
const textStart = readPtr(pclnAt + 24);
const funcnameOffset = readPtr(pclnAt + 32);
const pclnOffset = readPtr(pclnAt + 64);

console.log(`pclntab:  0x${pclnAt.toString(16)} magic 0x${magic.toString(16)}`);
console.log(`functions:${nfunc}  files: ${nfiles}`);
console.log(`textStart:0x${textStart.toString(16)}`);
console.log(`funcname: 0x${funcnameOffset.toString(16)}  pcln: 0x${pclnOffset.toString(16)}`);

const funcnameBase = pclnAt + funcnameOffset;
const pclnBase = pclnAt + pclnOffset;

function nameAt(offset) {
  if (offset < 0 || funcnameBase + offset >= buf.length) return "";
  let end = funcnameBase + offset;
  while (end < buf.length && buf[end] !== 0) end++;
  return buf.toString("latin1", funcnameBase + offset, end);
}

/// The functab sits after the pcHeader, but the header size differs between
/// generations, so try each plausible base and keep the one whose entries
/// resolve to real Go identifiers.
const VALID_NAME = /^[\w.*()[\]\/<> -]+(\.[\w*()\[\]]+)+$/;
function build(base) {
  const list = [];
  let good = 0;
  for (let i = 0; i < nfunc; i++) {
    const at = base + i * 8;
    if (at + 8 > buf.length) break;
    const entryOff = buf.readUInt32LE(at);
    const funcOff = buf.readUInt32LE(at + 4);
    const meta = pclnBase + funcOff;
    if (meta + 8 > buf.length) break;
    const nameOff = buf.readInt32LE(meta + 4);
    const name = nameAt(nameOff);
    if (VALID_NAME.test(name) && name.includes(".")) good++;
    list.push({ entry: textStart + entryOff, name });
  }
  return { list, good };
}

/// The functab is a contiguous array of (entryOff, funcOff) pairs that rises
/// monotonically in both fields. That shape is distinctive enough to find by
/// scanning, and it does not depend on where a particular release puts it.
function findFtab() {
  const end = buf.length - 8;
  let bestBase = -1;
  let bestRun = 0;
  for (let base = pclnAt; base < end; base += 4) {
    if (buf.readUInt32LE(base) !== 0) continue;
    let previousEntry = -1;
    let previousFunc = -1;
    let good = 0;
    for (let i = 0; i < 4096; i++) {
      const at = base + i * 8;
      if (at + 8 > end) break;
      const entryOff = buf.readUInt32LE(at);
      const funcOff = buf.readUInt32LE(at + 4);
      if (entryOff <= previousEntry || funcOff <= previousFunc) break;
      if (entryOff > 0x2000000 || funcOff > 0x4000000) break;
      previousEntry = entryOff;
      previousFunc = funcOff;
      good++;
    }
    if (good > bestRun) {
      bestRun = good;
      bestBase = base;
    }
  }
  return { base: bestBase, run: bestRun };
}

const found = findFtab();
if (found.base === -1 || found.run < 64) {
  console.error(`functab not found (best run ${found.run})`);
  process.exit(3);
}
const ftabBase = found.base;
console.log(`functab:  0x${ftabBase.toString(16)}  run ${found.run} of ${nfunc}`);

const functions = [];
for (let i = 0; i < nfunc; i++) {
  const at = ftabBase + i * 8;
  if (at + 8 > buf.length) break;
  const entryOff = buf.readUInt32LE(at);
  const funcOff = buf.readUInt32LE(at + 4);
  const meta = pclnBase + funcOff;
  if (meta + 8 > buf.length) break;
  functions.push({ entry: textStart + entryOff, name: nameAt(buf.readInt32LE(meta + 4)) });
}
functions.sort((a, b) => a.entry - b.entry);
for (let i = 0; i < functions.length; i++) {
  functions[i].end = i + 1 < functions.length ? functions[i + 1].entry : functions[i].entry + 1;
}
functions.sort((a, b) => a.entry - b.entry);
for (let i = 0; i < functions.length; i++) {
  functions[i].end = i + 1 < functions.length ? functions[i + 1].entry : functions[i].entry + 1;
}

console.log(`resolved: ${functions.length}`);
console.log(`first:    ${functions[0]?.name}   last: ${functions[functions.length - 1]?.name}`);

function find(name) {
  return functions.find((f) => f.name === name) ?? functions.find((f) => f.name.endsWith("." + name));
}

// --- walk calls -----------------------------------------------------------
function callsOf(fn) {
  const start = vaddrToOffset(fn.entry);
  const end = vaddrToOffset(fn.end) > start ? vaddrToOffset(fn.end) : start + 4096;
  if (start < 0) return null;
  const calls = [];
  for (let at = start; at + 5 < Math.min(end, buf.length); at++) {
    if (buf[at] !== 0xe8) continue;
    const rel = buf.readInt32LE(at + 1);
    const target = fn.entry + (at - start) + 5 + rel;
    const callee = functions.find((f) => f.entry === target);
    if (callee) calls.push({ at, target, name: callee.name });
  }
  return calls;
}

for (const target of targets) {
  const fn = find(target);
  if (!fn) {
    console.log(`\n${target}: not found`);
    continue;
  }
  const calls = callsOf(fn);
  console.log(`\n=== ${fn.name} ===`);
  console.log(`entry 0x${fn.entry.toString(16)}  size ${fn.end - fn.entry} bytes  calls ${calls?.length ?? "n/a"}`);
  if (!calls) continue;
  const seen = new Set();
  for (const call of calls) {
    const key = `${call.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    console.log(`  ${call.name}`);
  }
}
