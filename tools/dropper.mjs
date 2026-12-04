#!/usr/bin/env node
/**
 * dropper — recover the second stage from a self-decrypting Python dropper.
 *
 * A PyInstaller bundle whose entry module is a single large code object holding
 * a base64 string, an AES key and an IV is a stager. The second stage is not
 * hidden behind execution: it is a static constant. This reads the constant,
 * applies the cipher the code names, and reports what falls out.
 *
 *   node dropper.mjs <marshal file>
 *
 * Several key derivations are tried because the code chooses one at runtime:
 * raw bytes, and SHA-256 of the raw bytes. The first block that decrypts to a
 * recognisable header wins.
 */

import { readFileSync } from "node:fs";
import { createDecipheriv, createHash } from "node:crypto";

const path = process.argv[2];
if (!path) {
  console.error("usage: node dropper.mjs <marshal file>");
  process.exit(1);
}
const buf = readFileSync(path);

// --- collect readable runs, chunked to stay away from the regex stack limit ---
const runs = [];
for (let offset = 0; offset < buf.length; offset += 4 * 1024 * 1024) {
  const chunk = buf.subarray(offset, Math.min(offset + 4 * 1024 * 1024 + 4096, buf.length)).toString("latin1");
  for (const match of chunk.matchAll(/[\x20-\x7e]{16,}/g)) runs.push(match[0]);
}

// --- the base64 body is the longest run of base64 alphabet ---
const BASE64 = /^[A-Za-z0-9+/=]+$/;
const blobs = runs.filter((r) => r.length > 1024 && BASE64.test(r.slice(0, 512)));
blobs.sort((a, b) => b.length - a.length);
if (!blobs.length) {
  console.error("no base64 body found");
  process.exit(2);
}
const body = blobs[0];
console.log(`base64 body: ${body.length} chars -> ${Math.floor(body.length * 0.75)} bytes`);

// Marshal stores the string as one constant, but the run scanner can trip over a
// boundary. Rebuild from the file directly: take the longest contiguous stretch
// of base64 characters containing the body's first 64 characters.
let start = buf.indexOf(body.slice(0, 64), 0, "latin1");
if (start < 0) start = buf.indexOf(body.slice(0, 32), 0, "latin1");
let begin = start;
while (begin > 0 && BASE64.test(String.fromCharCode(buf[begin - 1]))) begin--;
let end = start;
while (end < buf.length && BASE64.test(String.fromCharCode(buf[end]))) end++;
const contiguous = buf.toString("latin1", begin, end);
console.log(`contiguous:  ${contiguous.length} chars from 0x${begin.toString(16)}`);

const cleaned = contiguous.replace(/[^A-Za-z0-9+/=]/g, "");
const ciphertext = Buffer.from(cleaned, "base64");
console.log(`ciphertext:  ${ciphertext.length} bytes (mod 16 = ${ciphertext.length % 16})`);
console.log(`ct sha256:   ${createHash("sha256").update(ciphertext).digest("hex")}`);

// --- candidate keys and IVs: printable constants short enough to be them ---
const candidates = runs
  .filter((r) => r.length >= 8 && r.length <= 80 && /^[\x21-\x7e]+$/.test(r))
  .filter((r) => !/^(decrypt|unpad|b64decode|sha256|dropper|Crypto|base64|hashlib|MODE_|block_size|decode|MZ)/.test(r));
console.log(`string constants: ${candidates.length}`);
for (const candidate of candidates.slice(0, 40)) console.log(`  ${candidate.length}\t${candidate}`);

const keys = candidates;
const ivs = candidates;

function deriveKeys(source) {
  const raw = Buffer.from(source, "latin1");
  const out = [];
  out.push({ label: `raw16 ${source}`, key: raw.subarray(0, 16) });
  out.push({ label: `raw24 ${source}`, key: raw.subarray(0, 24) });
  out.push({ label: `raw32 ${source}`, key: raw.subarray(0, 32) });
  out.push({ label: `sha256 ${source}`, key: createHash("sha256").update(source).digest() });
  out.push({ label: `sha256x2 ${source}`, key: createHash("sha256").update(createHash("sha256").update(source).digest()).digest() });
  out.push({ label: `md5 ${source}`, key: createHash("md5").update(source).digest() });
  out.push({ label: `sha1-16 ${source}`, key: createHash("sha1").update(source).digest().subarray(0, 16) });
  if (raw.length === 32 || raw.length === 24 || raw.length === 16) {
    out.push({ label: `exact ${source}`, key: raw });
  }
  return out.filter((k) => [16, 24, 32].includes(k.key.length));
}

function deriveIvs(source) {
  const raw = Buffer.from(source, "latin1");
  const out = [
    { label: `raw16 ${source}`, iv: raw.subarray(0, 16) },
    { label: `sha256 ${source}`, iv: createHash("sha256").update(source).digest().subarray(0, 16) },
    { label: `md5 ${source}`, iv: createHash("md5").update(source).digest() },
    { label: `zero16`, iv: Buffer.alloc(16) },
  ];
  if (raw.length === 16) out.push({ label: `exact ${source}`, iv: raw });
  return out;
}

console.log(`key derivations: ${keys.length * 8}, iv derivations: ${ivs.length * 5}`);

const HEADERS = [
  { name: "PE", magic: Buffer.from("MZ", "latin1") },
  { name: "ZIP", magic: Buffer.from([0x50, 0x4b, 0x03, 0x04]) },
  { name: "ELF", magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
  { name: "gzip", magic: Buffer.from([0x1f, 0x8b]) },
  { name: "zlib", magic: Buffer.from([0x78, 0x9c]) },
  { name: "bplist", magic: Buffer.from("bplist", "latin1") },
  { name: "pyc", magic: Buffer.from([0xa7, 0x0d, 0x0d, 0x0a]) },
];

let found = 0;
for (const keySource of keys) {
  const keyVariants = deriveKeys(keySource);
  for (const ivSource of ivs) {
    const ivVariants = deriveIvs(ivSource);
    for (const keyVariant of keyVariants) {
      for (const ivVariant of ivVariants) {
        let plain;
        try {
          const decipher = createDecipheriv(`aes-${keyVariant.key.length * 8}-cbc`, keyVariant.key, ivVariant.iv);
          decipher.setAutoPadding(false);
          plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        } catch {
          continue;
        }
        for (const header of HEADERS) {
          if (plain.subarray(0, header.magic.length).equals(header.magic)) {
            console.log(`\n*** DECRYPTED ***`);
            console.log(`key:      ${keyVariant.label}`);
            console.log(`iv:       ${ivVariant.label}`);
            console.log(`type:     ${header.name}`);
            console.log(`size:     ${plain.length}`);
            console.log(`sha256:   ${createHash("sha256").update(plain).digest("hex")}`);
            console.log(`head:     ${plain.subarray(0, 32).toString("hex")}`);
            found++;
          }
        }
      }
    }
  }
}
console.log(`\nmatches: ${found}`);
