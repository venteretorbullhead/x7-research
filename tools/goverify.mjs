#!/usr/bin/env node
/**
 * goverify — test a functab against both plausible pclntable bases and report
 * which one produces real symbol names.
 *
 * Two bases are possible in a Go image: the start of the pclntab blob, or the
 * start of the function-record region the header points at. Trying both against
 * the same functional table answers the question in one run instead of guessing.
 *
 *   node goverify.mjs <pe path> <ftabHex> <pclnAtHex> <pclnOffsetHex> <nameBaseHex> <count>
 */

import { readFileSync } from "node:fs";

const [path, ftabArg, pclnAtArg, pclnOffsetArg, nameBaseArg, countArg] = process.argv.slice(2);
const buf = readFileSync(path);
const ftab = Number.parseInt(ftabArg, 16);
const pclnAt = Number.parseInt(pclnAtArg, 16);
const pclnOffset = Number.parseInt(pclnOffsetArg, 16);
const nameBase = Number.parseInt(nameBaseArg, 16);
const count = Number(countArg ?? 40);

function nameAt(offset) {
  if (offset < 0 || nameBase + offset >= buf.length) return "";
  let end = nameBase + offset;
  const limit = Math.min(buf.length, end + 200);
  while (end < limit && buf[end] !== 0) end++;
  return buf.toString("latin1", nameBase + offset, end);
}

const bases = [
  { label: "pclnAt", value: pclnAt },
  { label: "pclnAt+pclnOffset", value: pclnAt + pclnOffset },
  { label: "ftab+8*nfunc", value: ftab + 6783 * 8 },
];

for (const base of bases) {
  let valid = 0;
  const samples = [];
  for (let i = 0; i < count; i++) {
    const at = ftab + i * 8;
    if (at + 8 > buf.length) break;
    const entryOff = buf.readUInt32LE(at);
    const funcOff = buf.readUInt32LE(at + 4);
    const meta = base.value + funcOff;
    if (meta + 8 > buf.length) continue;
    const name = nameAt(buf.readInt32LE(meta + 4));
    const ok = /^[a-z][a-z0-9_\/]*\.[A-Za-z_]/.test(name);
    if (ok) valid++;
    if (samples.length < 8) samples.push(`0x${entryOff.toString(16)}  ${name}`);
  }
  console.log(`\nbase ${base.label} = 0x${base.value.toString(16)}  valid ${valid}/${count}`);
  for (const sample of samples) console.log(`  ${sample}`);
}
