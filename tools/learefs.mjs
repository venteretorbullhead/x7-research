#!/usr/bin/env node
/**
 * learefs — find the code that reads a given string.
 *
 * A Go binary addresses its string data with RIP-relative LEA. Given the bytes of
 * a string, this locates the string in the image, converts its position to a
 * virtual address, and scans the code section for LEA instructions whose target
 * is that address. A hit is proof the program reads that value at run time, which
 * is a stronger statement than the value merely existing in the build metadata.
 *
 *   node learefs.mjs <pe path> "<string>"
 */

import { readFileSync } from "node:fs";

const [path, needle] = process.argv.slice(2);
if (!path || !needle) {
  console.error('usage: node learefs.mjs <pe path> "<string>"');
  process.exit(1);
}
const buf = readFileSync(path);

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

function offsetToVaddr(offset) {
  for (const section of sections) {
    if (offset >= section.rawPointer && offset < section.rawPointer + section.rawSize) {
      return imageBase + section.virtualAddress + (offset - section.rawPointer);
    }
  }
  return -1;
}

// --- locate every copy of the string -------------------------------------
const target = Buffer.from(needle, "latin1");
const occurrences = [];
for (let at = buf.indexOf(target); at !== -1; at = buf.indexOf(target, at + 1)) {
  occurrences.push(at);
  if (occurrences.length > 32) break;
}
if (!occurrences.length) {
  console.log(`string not present: ${needle}`);
  process.exit(2);
}
console.log(`string:      ${needle.length} chars`);
console.log(`occurrences: ${occurrences.length}`);

const targets = occurrences
  .map((offset) => ({ offset, vaddr: offsetToVaddr(offset) }))
  .filter((item) => item.vaddr > 0);
for (const item of targets) {
  console.log(`  file 0x${item.offset.toString(16)}  vaddr 0x${item.vaddr.toString(16)}`);
}

// --- a Go string is a (pointer, length) header: find the headers too ------
const interesting = new Set(targets.map((t) => t.vaddr));
for (const item of targets) {
  const pattern = Buffer.alloc(8);
  pattern.writeBigUInt64LE(BigInt(item.vaddr));
  for (let at = buf.indexOf(pattern); at !== -1; at = buf.indexOf(pattern, at + 1)) {
    const headerVaddr = offsetToVaddr(at);
    if (headerVaddr > 0) interesting.add(headerVaddr);
  }
}
console.log(`\naddresses the code may load: ${interesting.size}`);
for (const address of interesting) console.log(`  0x${address.toString(16)}`);

// --- scan .text for RIP-relative LEA to those addresses ------------------
const text = sections.find((s) => s.name === ".text");
if (!text) {
  console.error("no .text section");
  process.exit(3);
}
const textStart = text.rawPointer;
const textEnd = Math.min(buf.length, text.rawPointer + text.rawSize);
const textBase = imageBase + text.virtualAddress;

console.log(`\nscanning .text: 0x${textBase.toString(16)} .. 0x${(textBase + (textEnd - textStart)).toString(16)}`);

const hits = [];
for (let at = textStart; at + 7 < textEnd; at++) {
  // REX.W prefix (0x48/0x49/0x4C/0x4D) then 8D /r with mod=00 reg=rip.
  if (buf[at + 1] !== 0x8d) continue;
  if ((buf[at] & 0xfc) !== 0x48 && (buf[at] & 0xfc) !== 0x4c) continue;
  const modrm = buf[at + 2];
  if ((modrm & 0xc7) !== 0x05) continue;
  const disp = buf.readInt32LE(at + 3);
  const instructionEnd = textBase + (at - textStart) + 7;
  const address = instructionEnd + disp;
  if (interesting.has(address)) {
    hits.push({ at: textBase + (at - textStart), fileOffset: at, address });
  }
}

console.log(`\nLEA references: ${hits.length}`);
for (const hit of hits) {
  const window = buf.subarray(hit.fileOffset - 16, hit.fileOffset + 32);
  console.log(`  0x${hit.at.toString(16)}  ->  0x${hit.address.toString(16)}`);
  console.log(`    context: ${window.toString("hex").replace(/(..)/g, "$1 ")}`);
}

// Some Windows builds address data with an absolute 64-bit immediate instead of
// a RIP-relative displacement; scan for those too.
const immediates = [];
for (const address of interesting) {
  const pattern = Buffer.alloc(8);
  pattern.writeBigUInt64LE(BigInt(address));
  for (let at = buf.indexOf(pattern); at !== -1; at = buf.indexOf(pattern, at + 1)) {
    if (at < textStart || at >= textEnd) continue;
    const opcode = buf[at - 2];
    immediates.push({
      at: textBase + (at - textStart) - 2,
      fileOffset: at - 2,
      address,
      prefix: opcode === 0xb8 || opcode === 0xb9 || opcode === 0xba ? `mov r64, imm64` : "imm64",
    });
  }
}
console.log(`\nabsolute-immediate references in .text: ${immediates.length}`);
for (const hit of immediates) {
  const window = buf.subarray(Math.max(0, hit.fileOffset - 8), hit.fileOffset + 24);
  console.log(`  0x${hit.at.toString(16)}  ${hit.prefix}  ->  0x${hit.address.toString(16)}`);
  console.log(`    context: ${window.toString("hex").replace(/(..)/g, "$1 ")}`);
}
