#!/usr/bin/env node
/**
 * zsweep — inflate every zlib stream in a binary and index what comes out.
 *
 * Packed bundles store most of their text inside compressed members, so a plain
 * strings pass over the file sees the runtime and nothing else. This walks the
 * image, tries each plausible zlib header, keeps every member that inflates,
 * and then reports the readable text across all of them.
 *
 *   node zsweep.mjs <path> [--grep regex] [--min N]
 *
 * Nothing is written to disk and nothing is executed.
 */

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node zsweep.mjs <path> [--grep regex] [--min N]");
  process.exit(1);
}
const minAt = args.indexOf("--min");
const min = minAt !== -1 ? Number(args[minAt + 1]) : 8;
const grepAt = args.indexOf("--grep");
const grep = grepAt !== -1 ? new RegExp(args[grepAt + 1], "i") : null;

const buf = readFileSync(path);
const VALID = new Set([0x01, 0x5e, 0x9c, 0xda]);
const members = [];

for (let at = 0; at + 2 < buf.length; at++) {
  if (buf[at] !== 0x78) continue;
  if (!VALID.has(buf[at + 1])) continue;
  // (buf[at] << 8 | buf[at+1]) % 31 === 0 is the zlib header checksum.
  if (((buf[at] << 8) | buf[at + 1]) % 31 !== 0) continue;
  try {
    const out = inflateSync(buf.subarray(at), { maxOutputLength: 64 * 1024 * 1024 });
    if (out.length >= 512) members.push({ at, data: out });
  } catch {
    // A truncated or non-stream 78 xx pair is common; moving on is the point.
  }
}

console.log(`file:    ${path}  size ${buf.length}`);
console.log(`members: ${members.length}`);
let totalInflated = 0;
for (const m of members) totalInflated += m.data.length;
console.log(`inflated: ${totalInflated} bytes across all members`);

const combined = Buffer.concat(members.map((m) => m.data));
const runPattern = new RegExp(`[\\x20-\\x7e]{${min},}`, "g");
const runs = [];
// Chunk the scan: a single global match over 85 MB blows the stack.
for (let offset = 0; offset < combined.length; offset += 4 * 1024 * 1024) {
  const slice = combined.subarray(offset, Math.min(offset + 4 * 1024 * 1024 + 4096, combined.length));
  const chunk = slice.toString("latin1");
  for (const match of chunk.matchAll(runPattern)) runs.push(match[0]);
}
console.log(`runs:    ${runs.length}`);

const buckets = {
  urls: new Set(),
  ipc: new Set(),
  credential: new Set(),
  crypto: new Set(),
  wallet: new Set(),
  pythonModule: new Set(),
};
for (const run of runs) {
  if (/^https?:\/\//i.test(run)) buckets.urls.add(run);
  else if (/discord|webhook|telegram|api\.telegram/i.test(run)) buckets.ipc.add(run);
  else if (/Login Data|Local State|wallet|Cookies|cookies|key4\.db|logins\.json|passwords/i.test(run)) buckets.credential.add(run);
  else if (/encrypt|decrypt|AES|ChaCha|Ed25519|secp256k1/i.test(run)) buckets.crypto.add(run);
  else if (/0x[a-f0-9]{40}|bc1[a-z0-9]{25,62}/i.test(run)) buckets.wallet.add(run);
  else if (/^[a-z_][a-z0-9_]{2,40}$/.test(run)) buckets.pythonModule.add(run);
}

for (const [key, set] of Object.entries(buckets)) {
  if (!set.size) continue;
  console.log(`\n${key} (${set.size}):`);
  for (const value of [...set].slice(0, 80)) console.log(`  ${value}`);
}

if (grep) {
  console.log(`\nmatching /${grep.source}/i:`);
  let shown = 0;
  for (const run of runs) {
    if (!grep.test(run)) continue;
    console.log(`  ${run}`);
    if (++shown >= 250) break;
  }
}

console.log("\n--- python-ish names (first 400) ---");
console.log([...buckets.pythonModule].slice(0, 400).join(" "));
