#!/usr/bin/env node
/**
 * pepeek — static-only inspection of an archive served over HTTP.
 *
 * Fetches the URL into memory, inflates a single-file ZIP, parses the PE
 * headers, and prints: signature state, section table, imports, and a set of
 * strings that tell you what a binary is for. Nothing is written to disk and
 * nothing is executed. No emulator, no unpacker, no dynamic call.
 *
 *   node pepeek.mjs <url>
 *
 * The strings pass is deliberately narrow: it answers "does this talk to a
 * wallet, a webhook, a credential store, or a persistence key" and stops. A
 * verdict still needs a sandbox; this is triage to decide whether a sandbox is
 * worth the time.
 */

import { inflateRawSync } from "node:zlib";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

const CEILING = 256 * 1024 * 1024;

function readZipSingle(buf) {
  // Single-entry zip written by a normal archiver: local header, deflate data.
  if (buf.readUInt32LE(0) !== 0x04034b50) throw new Error("not a zip local header");
  const method = buf.readUInt16LE(8);
  const compressedSize = buf.readUInt32LE(18);
  const nameLength = buf.readUInt16LE(26);
  const extraLength = buf.readUInt16LE(28);
  const name = buf.subarray(30, 30 + nameLength).toString("utf8");
  const start = 30 + nameLength + extraLength;
  const data = buf.subarray(start, start + compressedSize);
  const raw = method === 0 ? data : inflateRawSync(data, { maxOutputLength: CEILING });
  return { name, method, raw };
}

function parsePe(buf) {
  if (buf.toString("latin1", 0, 2) !== "MZ") return { error: "no MZ" };
  const peOffset = buf.readUInt32LE(0x3c);
  if (buf.toString("latin1", peOffset, peOffset + 4) !== "PE\0\0") return { error: "no PE" };
  const machine = buf.readUInt16LE(peOffset + 4);
  const sectionCount = buf.readUInt16LE(peOffset + 6);
  const characteristics = buf.readUInt16LE(peOffset + 22);
  const optionalMagic = buf.readUInt16LE(peOffset + 24);
  const is64 = optionalMagic === 0x20b;
  const imageBase = is64
    ? Number(buf.readBigUInt64LE(peOffset + 24 + 24))
    : buf.readUInt32LE(peOffset + 24 + 28);
  const sizeOfImage = buf.readUInt32LE(peOffset + 24 + 56);
  const entryPoint = buf.readUInt32LE(peOffset + 24 + 16);
  const subsystem = buf.readUInt16LE(peOffset + 24 + 68);

  const dataDirOffset = peOffset + 24 + (is64 ? 112 : 96);
  const importRva = buf.readUInt32LE(dataDirOffset + 8);
  const importSize = buf.readUInt32LE(dataDirOffset + 12);
  const resourceRva = buf.readUInt32LE(dataDirOffset + 16);
  const debugRva = buf.readUInt32LE(dataDirOffset + 24);
  const tlsRva = buf.readUInt32LE(dataDirOffset + 40);

  const sections = [];
  const sectionTable = peOffset + 24 + buf.readUInt16LE(peOffset + 20);
  for (let i = 0; i < sectionCount; i++) {
    const at = sectionTable + i * 40;
    sections.push({
      name: buf.toString("latin1", at, at + 8).replace(/\0+$/, ""),
      virtualSize: buf.readUInt32LE(at + 8),
      virtualAddress: buf.readUInt32LE(at + 12),
      rawSize: buf.readUInt32LE(at + 16),
      rawPointer: buf.readUInt32LE(at + 20),
      flags: buf.readUInt32LE(at + 36),
    });
  }

  function rvaToOffset(rva) {
    for (const s of sections) {
      if (rva >= s.virtualAddress && rva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)) {
        return rva - s.virtualAddress + s.rawPointer;
      }
    }
    return rva < buf.length ? rva : -1;
  }

  const imports = [];
  if (importRva && importRva < buf.length) {
    let at = rvaToOffset(importRva);
    while (at > 0 && at + 20 < buf.length) {
      const nameRva = buf.readUInt32LE(at + 12);
      const firstThunk = buf.readUInt32LE(at + 16);
      if (!nameRva) break;
      const nameOff = rvaToOffset(nameRva);
      if (nameOff < 0) break;
      let end = nameOff;
      while (end < buf.length && buf[end] !== 0) end++;
      const library = buf.toString("latin1", nameOff, end);
      const functions = [];
      let thunk = rvaToOffset(firstThunk);
      const step = is64 ? 8 : 4;
      let guard = 0;
      while (thunk > 0 && thunk + step <= buf.length && guard++ < 4096) {
        if (is64) {
          const wide = buf.readBigUInt64LE(thunk);
          if (wide === 0n) break;
          if ((wide & 0x8000000000000000n) === 0n) {
            const hintOff = rvaToOffset(Number(wide & 0x7fffffffn));
            if (hintOff > 0) {
              let fatal = hintOff + 2;
              while (fatal < buf.length && buf[fatal] !== 0) fatal++;
              functions.push(buf.toString("latin1", hintOff + 2, fatal));
            }
          }
          thunk += step;
          continue;
        }
        const value = buf.readUInt32LE(thunk);
        if (value === 0) break;
        const isOrdinal = (value & 0x80000000) !== 0;
        if (!isOrdinal) {
          const hintOff = rvaToOffset(value & 0x7fffffff);
          if (hintOff > 0) {
            let fatal = hintOff + 2;
            while (fatal < buf.length && buf[fatal] !== 0) fatal++;
            functions.push(buf.toString("latin1", hintOff + 2, fatal));
          }
        }
        thunk += step;
      }
      imports.push({ library, functions });
      at += 20;
      if (imports.length > 400) break;
    }
  }

  return {
    is64,
    machine: "0x" + machine.toString(16),
    characteristics: "0x" + characteristics.toString(16),
    imageBase: "0x" + imageBase.toString(16),
    entryPoint: "0x" + entryPoint.toString(16),
    sizeOfImage,
    subsystem,
    hasTls: tlsRva !== 0,
    hasResources: resourceRva !== 0,
    hasDebug: debugRva !== 0,
    sectionCount,
    sections,
    imports,
  };
}

/// Narrow, evidence-shaped string classes. Each one maps to a question a
/// report has to answer, not to a broad keyword soup.
const CLASSES = [
  { key: "wallet", re: /\b(0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})\b/g, limit: 12 },
  { key: "webhook", re: /https?:\/\/(?:discord|discordapp)\.com\/api\/webhooks\/\d+\/[\w-]+/g, limit: 8 },
  { key: "telegram", re: /https?:\/\/api\.telegram\.org\/bot\d+:[A-Za-z0-9_-]+/g, limit: 8 },
  { key: "pastebin", re: /https?:\/\/(?:pastebin\.com|paste\.ee|ghostbin\.[a-z]+|controlc\.com)\/\S+/g, limit: 8 },
  { key: "url", re: /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>]{0,80})?/gi, limit: 60 },
  { key: "credentialPath", re: /(?:Login Data|Cookies|Local State|web data|key4\.db|logins\.json|cookies\.sqlite|wallet\.dat|Electron Wallet|Exodus[\\/]|Ledger Live)/gi, limit: 12 },
  { key: "browserName", re: /\b(?:Chrome|Chromium|BraveSoftware|Microsoft[\\/]Edge|Opera Software|Vivaldi|Firefox|YandexBrowser)\b/g, limit: 12 },
  { key: "persistence", re: /\b(?:CurrentVersion[\\/]Run|schtasks|CreateService|Winlogon|StartupApproved|TaskScheduler)\b/gi, limit: 12 },
  { key: "injection", re: /\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|SetWindowsHookEx|RtlMoveMemory|LoadLibraryA|GetProcAddress)\b/g, limit: 12 },
  { key: "antiAnalysis", re: /\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|vmware|VirtualBox|sandboxie|wine_get_unix_file_name)\b/gi, limit: 12 },
  { key: "crypto", re: /\b(?:AES|ChaCha20|RSA|bcrypt|CryptEncrypt|CryptGenKey)\b/g, limit: 12 },
  { key: "executor", re: /\b(?:RobloxPlayerBeta|RobloxStudio|Hyperion|Byfron|sUNC|UNC|luau|LuaState|getgenv|syn\.request)\b/gi, limit: 12 },
  { key: "pdb", re: /[A-Za-z]:\\[^\0\r\n]{4,120}\.pdb/g, limit: 8 },
];

function scanStrings(buf) {
  // Slice into latin1 chunks and let regexes run over readable runs only.
  const text = buf.toString("latin1");
  const result = {};
  for (const cls of CLASSES) {
    const seen = new Set();
    for (const match of text.matchAll(cls.re)) {
      const value = match[0];
      if (value.length < 6) continue;
      seen.add(value);
      if (seen.size >= cls.limit) break;
    }
    result[cls.key] = [...seen];
  }
  return result;
}

const { readFileSync } = await import("node:fs");

const source = process.argv[2];
if (!source) {
  console.error("usage: node pepeek.mjs <url|path>");
  process.exit(1);
}

let archive;
if (/^https?:\/\//i.test(source)) {
  const response = await fetch(source, { headers: { "user-agent": UA }, redirect: "follow" });
  if (!response.ok) {
    console.error(`fetch failed: ${response.status}`);
    process.exit(1);
  }
  archive = Buffer.from(await response.arrayBuffer());
} else {
  archive = readFileSync(source);
}
if (archive.length > CEILING) {
  console.error("archive over ceiling");
  process.exit(1);
}
const url = source;

const { name, method, raw } = readZipSingle(archive);
const pe = parsePe(raw);
const strings = scanStrings(raw);

const summary = {
  source: url,
  archiveBytes: archive.length,
  entry: { name, compression: method === 0 ? "store" : "deflate", bytes: raw.length },
  sha256OfInner: (await import("node:crypto")).createHash("sha256").update(raw).digest("hex"),
  pe,
  strings,
};

console.log(JSON.stringify(summary, null, 2));
