#!/usr/bin/env node
/**
 * gosearch — find the functab and the function-record base together.
 *
 * Two unknowns move independently between Go releases: where the function table
 * lives and what base its record offsets are measured from. Scoring them as a
 * pair, by how many records resolve to real symbol names, finds both at once.
 *
 *   node gosearch.mjs <pe path>
 */

import { readFileSync } from "node:fs";

const path = process.argv[2];
if (!path) {
  console.error("usage: node gosearch.mjs <pe path>");
  process.exit(1);
}
const buf = readFileSync(path);

let pclnAt = -1;
for (let at = 0; at + 72 < buf.length; at += 4) {
  const magic = buf.readUInt32LE(at);
  if (magic !== 0xfffffff1 && magic !== 0xfffffff0 && magic !== 0xfffffffa) continue;
  if (buf[at + 7] !== 8) continue;
  pclnAt = at;
  break;
}
const nfunc = Number(buf.readBigUInt64LE(pclnAt + 8));
const funcnameOffset = Number(buf.readBigUInt64LE(pclnAt + 32));
const pclnOffset = Number(buf.readBigUInt64LE(pclnAt + 64));
const nameBase = pclnAt + funcnameOffset;

function nameAt(offset) {
  if (offset < 0 || nameBase + offset >= buf.length) return "";
  let end = nameBase + offset;
  const limit = Math.min(buf.length, end + 200);
  while (end < limit && buf[end] !== 0) end++;
  return buf.toString("latin1", nameBase + offset, end);
}

const SYMBOL = /^[a-z][a-z0-9_\/]*(\.[A-Za-z_][A-Za-z0-9_]*)+$/;

const ftabCandidates = [];
for (let base = pclnAt; base < buf.length - 16; base += 4) {
  if (buf.readUInt32LE(base) !== 0) continue;
  let previousEntry = -1;
  let previousFunc = -1;
  let run = 0;
  for (let i = 0; i < 1024; i++) {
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
  if (run >= 256) ftabCandidates.push({ base, run });
}

console.log(`ftab candidates: ${ftabCandidates.length}`);
const recordBases = [pclnAt, pclnAt + pclnOffset, pclnAt + 72, pclnAt + pclnOffset + 0x40];

let best = { score: -1 };
for (const candidate of ftabCandidates.slice(0, 40)) {
  for (const recordBase of recordBases) {
    let valid = 0;
    for (let i = 0; i < 200; i++) {
      const at = candidate.base + i * 8;
      if (at + 8 > buf.length) break;
      const funcOff = buf.readUInt32LE(at + 4);
      const meta = recordBase + funcOff;
      if (meta + 8 > buf.length) continue;
      const name = nameAt(buf.readInt32LE(meta + 4));
      if (SYMBOL.test(name)) valid++;
    }
    if (valid > best.score) {
      best = { score: valid, ftab: candidate.base, run: candidate.run, recordBase };
    }
  }
}

console.log(`best: ftab 0x${best.ftab.toString(16)} recordBase 0x${best.recordBase.toString(16)} valid ${best.score}/200 (run ${best.run})`);

// Sample the winner.
const samples = [];
for (let i = 0; i < 200 && samples.length < 12; i++) {
  const at = best.ftab + i * 8;
  const entryOff = buf.readUInt32LE(at);
  const funcOff = buf.readUInt32LE(at + 4);
  const meta = best.recordBase + funcOff;
  const name = nameAt(buf.readInt32LE(meta + 4));
  if (SYMBOL.test(name)) samples.push(`0x${entryOff.toString(16)}  ${name}`);
}
for (const sample of samples) console.log(`  ${sample}`);
