#!/usr/bin/env node
/**
 * cascade — decrypt the second stage carried by the dropper and write it out.
 *
 * The dropper's own constants are the whole key material. Once the windows are
 * known, decryption is deterministic and reproducible: same archive, same key,
 * same plaintext, same hash. That is what makes the output evidence rather than
 * a claim.
 *
 *   node cascade.mjs <marshal file> <outFile> [keyText] [ivText]
 */

import { readFileSync, writeFileSync } from "node:fs";
import { createDecipheriv, createHash } from "node:crypto";

const [path, outPath, keyText = "i5SOlPsXL5ejS09l9D436WeCm1VjeNsQ", ivText = "tqiyLafpL7iufx2za"] = process.argv.slice(2);
if (!path || !outPath) {
  console.error("usage: node cascade.mjs <marshal file> <outFile> [keyText] [ivText]");
  process.exit(1);
}

const buf = readFileSync(path);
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
if (bestStart < 0) {
  console.error("no base64 body");
  process.exit(2);
}

const body = buf.toString("latin1", bestStart, bestStart + bestLength).replace(/[^A-Za-z0-9+/=]/g, "");
const ciphertext = Buffer.from(body, "base64");

const key = Buffer.from(keyText, "latin1");
const iv = Buffer.from(ivText, "latin1").subarray(0, 16);
if (![16, 24, 32].includes(key.length) || iv.length !== 16) {
  console.error(`bad key/iv length: ${key.length}/${iv.length}`);
  process.exit(3);
}

const decipher = createDecipheriv(`aes-${key.length * 8}-cbc`, key, iv);
decipher.setAutoPadding(false);
let plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

// PKCS#7 is applied by the dropper; strip it when the tail is consistent.
const pad = plain[plain.length - 1];
if (pad >= 1 && pad <= 16 && plain.subarray(plain.length - pad).every((b) => b === pad)) {
  plain = plain.subarray(0, plain.length - pad);
  console.log(`padding:  stripped ${pad} bytes of PKCS#7`);
}

writeFileSync(outPath, plain);
console.log(`key:      ${keyText} (${key.length} bytes, used as-is)`);
console.log(`iv:       ${ivText} (${iv.length} bytes)`);
console.log(`out:      ${outPath}`);
console.log(`size:     ${plain.length}`);
console.log(`sha256:   ${createHash("sha256").update(plain).digest("hex")}`);
console.log(`head:     ${plain.subarray(0, 48).toString("latin1").replace(/[^\x20-\x7e]/g, ".")}`);
