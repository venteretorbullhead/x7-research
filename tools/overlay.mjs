#!/usr/bin/env node
/**
 * overlay — inflate the compressed payload appended to a native bootstrapper.
 *
 * Executors ship as a small native stub with a zlib-compressed application
 * stuffed in the overlay. `pepeek` reports the overlay; this walks it and
 * reports what the payload actually is: size, entropy, and the readable strings
 * that name it.
 *
 *   node overlay.mjs <pe path>
 *
 * Nothing is executed. The inflated buffer stays in memory and is hashed.
 */

import { readFileSync } from "node:fs";
import { inflateSync, inflateRawSync } from "node:zlib";
import { createHash } from "node:crypto";

function overlayBounds(buf) {
  const peOffset = buf.readUInt32LE(0x3c);
  const sectionCount = buf.readUInt16LE(peOffset + 6);
  const sectionTable = peOffset + 24 + buf.readUInt16LE(peOffset + 20);
  let end = 0;
  for (let i = 0; i < sectionCount; i++) {
    const at = sectionTable + i * 40;
    const rawSize = buf.readUInt32LE(at + 16);
    const rawPointer = buf.readUInt32LE(at + 20);
    end = Math.max(end, rawPointer + rawSize);
  }
  return end;
}

function entropy(buf) {
  const counts = new Float64Array(256);
  for (const byte of buf) counts[byte]++;
  let value = 0;
  for (const count of counts) {
    if (!count) continue;
    const p = count / buf.length;
    value -= p * Math.log2(p);
  }
  return value;
}

const path = process.argv[2];
if (!path) {
  console.error("usage: node overlay.mjs <pe path>");
  process.exit(1);
}

const file = readFileSync(path);
const start = overlayBounds(file);
const overlay = file.subarray(start);
console.log(`file:      ${file.length} bytes`);
console.log(`overlay:   ${overlay.length} bytes at 0x${start.toString(16)}`);
console.log(`marker:    ${overlay.subarray(0, 2).toString("hex")}`);

let inflated = null;
for (const [label, attempt] of [
  ["zlib", () => inflateSync(overlay, { maxOutputLength: 512 * 1024 * 1024 })],
  ["raw deflate", () => inflateRawSync(overlay, { maxOutputLength: 512 * 1024 * 1024 })],
]) {
  try {
    inflated = attempt();
    console.log(`inflated:  ${inflated.length} bytes via ${label}`);
    break;
  } catch (error) {
    console.log(`inflate ${label} failed: ${String(error.message).slice(0, 120)}`);
  }
}

if (!inflated) process.exit(1);

console.log(`entropy:   ${entropy(inflated).toFixed(3)} bits/byte`);
console.log(`sha256:    ${createHash("sha256").update(inflated).digest("hex")}`);
console.log(`magic:     ${inflated.subarray(0, 16).toString("hex")}`);
console.log(`readable:  ${inflated.subarray(0, 200).toString("latin1").replace(/[^\x20-\x7e]/g, ".")}`);

// Which of the names that matter appear anywhere inside the payload.
const markers = [
  "Solara", "solara", "getsolara", "Hyperion", "Byfron", "Roblox",
  "luau", "Lua", "UNC", "sUNC", "ScriptHub", "Electron", "node.dll",
  "package.json", "app.asar", "stealer", "webhook", "discord",
  "wallet", "Login Data", "Local State", "AppData", "Startup",
  "schtasks", "Run\\", "miner", "xmrig", "stratum", "ransom",
];
const text = inflated.toString("latin1");
for (const marker of markers) {
  const count = text.split(marker).length - 1;
  if (count) console.log(`marker:    ${marker} x${count}`);
}

// A short window of strings that look like paths or URLs, for naming the app.
const urls = [...new Set(text.match(/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>]{0,60}/gi) ?? [])].slice(0, 25);
if (urls.length) {
  console.log("urls:");
  for (const url of urls) console.log(`  ${url}`);
}
const paths = [...new Set(text.match(/[A-Za-z]:\\\\?[A-Za-z0-9 ._$()-]{2,80}/g) ?? [])].slice(0, 25);
if (paths.length) {
  console.log("paths:");
  for (const p of paths) console.log(`  ${p}`);
}
