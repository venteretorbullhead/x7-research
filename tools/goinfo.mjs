#!/usr/bin/env node
/**
 * goinfo — recover the identity of a Go binary from its own metadata.
 *
 * Go does not strip function names by default: the pclntab keeps every package,
 * type and method name in plain text. That makes the list of `main.*` symbols a
 * direct answer to "what was this program written to do", and it costs nothing
 * to read.
 *
 *   node goinfo.mjs <pe path>
 *
 * Also carves the embedded PE images a dropper carries, so each one can be
 * hashed and named. Nothing is executed.
 */

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

const path = process.argv[2];
const outDir = process.argv[3];
if (!path) {
  console.error("usage: node goinfo.mjs <pe path> [outDir]");
  process.exit(1);
}
const buf = readFileSync(path);
const text = buf.toString("latin1");

// --- symbol names ---------------------------------------------------------
const mainSymbols = [...new Set(text.match(/\bmain\.[A-Za-z0-9_.]{2,60}/g) ?? [])].sort();

// --- imports that describe behaviour -------------------------------------
const behaviour = {
  network: ["net/http", "net.Dial", "net.Listen", "websocket", "tls.Client", "socks5", "proxy"],
  process: ["os/exec", "StartProcess", "CreateProcess", "ShellExecute", "exec.Command"],
  memory: ["VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory", "WriteProcessMemory", "CreateRemoteThread"],
  filesystem: ["os.Remove", "os.Rename", "WriteFile", "CreateFile", "os.Chmod"],
  registry: ["registry.OpenKey", "registry.SetValue", "HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"],
  crypto: ["chacha20poly1305", "aes.NewCipher", "rsa.Encrypt", "sha256.New"],
  system: ["GetComputerName", "GetUserName", "GetVolumeInformation", "wmi", "EnumProcesses"],
};

// --- endpoints ------------------------------------------------------------
const urls = [...new Set(text.match(/(?:wss?|https?):\/\/[^\x00-\x20\x7f"'<>\\]{4,140}/g) ?? [])]
  .filter((u) => !/golang\.org|go\.dev|github\.com\/(golang|spf13|sirupsen|hashicorp|gorilla)|w3\.org|ietf\.org|iana\.org|apache\.org|opensource\.org|creativecommons/.test(u));

const ipv4 = [...new Set(text.match(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g) ?? [])]
  .filter((ip) => !/^(0\.|127\.|255\.|10\.|192\.168\.|169\.254\.)/.test(ip));

const domains = [...new Set(text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|xyz|top|ru|cn|su|cc|to|me|gg|app|site|online|shop|store|fun|live|club)\b/g) ?? [])]
  .filter((d) => !/golang|github|google|microsoft|windows|schemas|w3\.org|ietf|iana|apache|opensource|creativecommons|gstatic|cloudflare\.com|letsencrypt|digicert|sectigo|verisign|example\.(com|org)/.test(d));

console.log(`file:    ${path}`);
console.log(`size:    ${buf.length}`);
console.log(`sha256:  ${createHash("sha256").update(buf).digest("hex")}`);
console.log(`\nmain symbols (${mainSymbols.length}):`);
for (const symbol of mainSymbols) console.log(`  ${symbol}`);

console.log(`\nbehaviour imports:`);
for (const [group, needles] of Object.entries(behaviour)) {
  const hits = needles.filter((n) => text.includes(n));
  if (hits.length) console.log(`  ${group.padEnd(12)} ${hits.join(", ")}`);
}

if (urls.length) {
  console.log(`\nendpoints (${urls.length}):`);
  for (const url of urls.slice(0, 40)) console.log(`  ${url}`);
}
if (ipv4.length) {
  console.log(`\nipv4 (${ipv4.length}):`);
  for (const ip of ipv4.slice(0, 40)) console.log(`  ${ip}`);
}
if (domains.length) {
  console.log(`\ndomains (${domains.length}):`);
  for (const domain of domains.slice(0, 60)) console.log(`  ${domain}`);
}

// --- carve embedded PE images --------------------------------------------
if (outDir) {
  mkdirSync(outDir, { recursive: true });
  console.log(`\nembedded PE images:`);
  const seen = new Set();
  let count = 0;
  for (let at = 0; at + 0x40 < buf.length; at++) {
    if (buf[at] !== 0x4d || buf[at + 1] !== 0x5a) continue;
    const peOffset = buf.readUInt32LE(at + 0x3c);
    if (peOffset < 0x40 || peOffset > 0x400) continue;
    if (buf.toString("latin1", at + peOffset, at + peOffset + 4) !== "PE\0\0") continue;
    // Size the image from its section table so the carve is bounded.
    const sectionCount = buf.readUInt16LE(at + peOffset + 6);
    const sectionTable = at + peOffset + 24 + buf.readUInt16LE(at + peOffset + 20);
    let end = 0;
    for (let i = 0; i < sectionCount; i++) {
      const entry = sectionTable + i * 40;
      if (entry + 40 > buf.length) break;
      const rawSize = buf.readUInt32LE(entry + 16);
      const rawPointer = buf.readUInt32LE(entry + 20);
      end = Math.max(end, rawPointer + rawSize);
    }
    if (end < 0x200 || at + end > buf.length) continue;
    const image = buf.subarray(at, at + end);
    const digest = createHash("sha256").update(image).digest("hex");
    if (seen.has(digest)) continue;
    seen.add(digest);
    count++;
    const name = `embedded-${count}-0x${at.toString(16)}.exe`;
    writeFileSync(join(outDir, name), image);
    console.log(`  ${name}  ${image.length} bytes  ${digest}`);
  }
  console.log(`  total: ${count}`);
}
