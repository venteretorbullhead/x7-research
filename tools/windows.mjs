#!/usr/bin/env node
/**
 * windows — brute the key and IV windows inside the strings a dropper carries.
 *
 * A string constant recovered from a packed module often carries a stray byte
 * from the marshal header next to it, so the key and IV are windows inside the
 * recovered text rather than the whole of it. Every window of a legal cipher
 * length is tried, and a hit is reported when the plaintext opens with a format
 * signature or a pure ASCII block.
 *
 *   node windows.mjs <marshal file> [<keyText> <ivText>]
 */

import { readFileSync } from "node:fs";
import { createDecipheriv, createHash } from "node:crypto";

const args = process.argv.slice(2);
const path = args[0];
if (!path) {
  console.error("usage: node windows.mjs <marshal file> [keyText ivText]");
  process.exit(1);
}
const buf = readFileSync(path);

// Rebuild the base64 body from the file: the longest contiguous base64 stretch
// that is at least a megabyte.
const BASE64 = /[A-Za-z0-9+/=]/;
let bestStart = -1;
let bestLength = 0;
let cursor = 0;
while (cursor < buf.length) {
  if (!BASE64.test(String.fromCharCode(buf[cursor]))) {
    cursor++;
    continue;
  }
  let end = cursor;
  while (end < buf.length && BASE64.test(String.fromCharCode(buf[end]))) end++;
  if (end - cursor > bestLength) {
    bestLength = end - cursor;
    bestStart = cursor;
  }
  cursor = end;
}
if (bestStart < 0 || bestLength < 100_000) {
  console.error("no base64 body");
  process.exit(2);
}
const body = buf.toString("latin1", bestStart, bestStart + bestLength).replace(/[^A-Za-z0-9+/=]/g, "");
const ciphertext = Buffer.from(body, "base64");
console.log(`body:       ${body.length} chars -> ${ciphertext.length} bytes`);

const keyText = args[1] ?? "i5SOlPsXL5ejS09l9D436WeCm1VjeNsQs";
const ivText = args[2] ?? "tqiyLafpL7iufx2za";
console.log(`key text:   ${JSON.stringify(keyText)} (${keyText.length})`);
console.log(`iv text:    ${JSON.stringify(ivText)} (${ivText.length})`);

function windows(text, size) {
  const out = [];
  for (let i = 0; i + size <= text.length; i++) out.push(text.slice(i, i + size));
  return out;
}

const keySources = new Set([keyText, ...windows(keyText, 32), ...windows(keyText, 16), ...windows(keyText, 24)]);
const ivSources = new Set([ivText, ...windows(ivText, 16)]);

function keyVariants(source) {
  const raw = Buffer.from(source, "latin1");
  const out = [{ label: `raw:${source}`, key: raw }];
  out.push({ label: `sha256:${source}`, key: createHash("sha256").update(source).digest() });
  out.push({ label: `md5:${source}`, key: createHash("md5").update(source).digest() });
  // The cipher module in these droppers is often fed the key through PBKDF2 or
  // a hex digest; cover the common spellings.
  out.push({ label: `hexsha256:${source}`, key: Buffer.from(createHash("sha256").update(source).digest("hex")).subarray(0, 32) });
  return out.filter((v) => [16, 24, 32].includes(v.key.length));
}

const HEADERS = [
  { name: "PE", magic: Buffer.from("MZ", "latin1") },
  { name: "ZIP", magic: Buffer.from([0x50, 0x4b, 0x03, 0x04]) },
  { name: "gzip", magic: Buffer.from([0x1f, 0x8b]) },
  { name: "zlib", magic: Buffer.from([0x78, 0x9c]) },
  { name: "7z", magic: Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
  { name: "RAR", magic: Buffer.from("Rar!", "latin1") },
  { name: "python", magic: Buffer.from([0x63, 0x00, 0x00, 0x00]) },
];

let hits = 0;
let tried = 0;
for (const keySource of keySources) {
  for (const keyVariant of keyVariants(keySource)) {
    for (const ivSource of ivSources) {
      const iv = Buffer.from(ivSource, "latin1").subarray(0, 16);
      if (iv.length !== 16) continue;
      tried++;
      let plain;
      try {
        const decipher = createDecipheriv(`aes-${keyVariant.key.length * 8}-cbc`, keyVariant.key, iv);
        decipher.setAutoPadding(false);
        plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } catch {
        continue;
      }
      const head = plain.subarray(0, 64);
      const printable = [...head].filter((b) => b >= 0x20 && b < 0x7f).length;
      const match = HEADERS.find((h) => head.subarray(0, h.magic.length).equals(h.magic));
      if (match || printable > 60) {
        console.log(`\n*** HIT ***`);
        console.log(`key:   ${keyVariant.label}`);
        console.log(`iv:    ${ivSource}`);
        console.log(`head:  ${head.toString("hex")}`);
        console.log(`ascii: ${head.toString("latin1").replace(/[^\x20-\x7e]/g, ".")}`);
        if (match) console.log(`type:  ${match.name}`);
        console.log(`full:  ${plain.length} bytes, sha256 ${createHash("sha256").update(plain).digest("hex")}`);
        hits++;
      }
    }
  }
}
console.log(`\ntried ${tried}, hits ${hits}`);
