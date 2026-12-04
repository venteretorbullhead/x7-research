#!/usr/bin/env node
/**
 * hashurl — fetch a URL into memory, hash it, list ZIP entries, never write it
 * to disk and never execute it.
 *
 * The whole point is chain-of-custody without exposure: the analyst needs the
 * SHA-256 to look a file up, cross-reference it and cite it in a report, and
 * needs nothing else. Bytes stay in the process and die with it.
 *
 *   node hashurl.mjs <url> [<url> ...]
 *
 * Output per URL: status, size, content headers, SHA-256, MD5, and the entry
 * names of a ZIP (central directory only, no extraction).
 */

import { createHash } from "node:crypto";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36";

const CEILING = 256 * 1024 * 1024; // refuse anything above 256 MB

function zipEntries(buf) {
  // Walk local file headers. Enough to name what is inside a zip without
  // handing the archive to a decompressor.
  const names = [];
  let offset = 0;
  while (offset < buf.length - 30) {
    if (buf.readUInt32LE(offset) !== 0x04034b50) {
      offset += 1;
      continue;
    }
    const flags = buf.readUInt16LE(offset + 6);
    const compressed = buf.readUInt32LE(offset + 18);
    const nameLength = buf.readUInt16LE(offset + 26);
    const extraLength = buf.readUInt16LE(offset + 28);
    const name = buf.subarray(offset + 30, offset + 30 + nameLength).toString("latin1");
    if (name) names.push(name);
    // Bit 3 set means sizes sit in the data descriptor, so stop guessing.
    if (flags & 0x08) break;
    offset += 30 + nameLength + extraLength + compressed;
  }
  return [...new Set(names)];
}

async function inspect(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 45000);
  try {
    const response = await fetch(url, {
      headers: { "user-agent": UA, accept: "*/*" },
      redirect: "follow",
      signal: controller.signal,
    });
    if (!response.ok) {
      return { url, status: response.status, ok: false };
    }
    const declared = Number(response.headers.get("content-length") ?? "0");
    if (declared > CEILING) {
      return { url, status: response.status, ok: false, error: `declared ${declared} bytes over ceiling` };
    }
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > CEILING) {
      return { url, status: response.status, ok: false, error: `body ${bytes.length} bytes over ceiling` };
    }
    const record = {
      url,
      finalUrl: response.url,
      status: response.status,
      ok: true,
      size: bytes.length,
      server: response.headers.get("server"),
      contentType: response.headers.get("content-type"),
      contentDisposition: response.headers.get("content-disposition"),
      lastModified: response.headers.get("last-modified"),
      sha256: createHash("sha256").update(bytes).digest("hex"),
      md5: createHash("md5").update(bytes).digest("hex"),
      sha1: createHash("sha1").update(bytes).digest("hex"),
      magic: bytes.subarray(0, 4).toString("hex"),
    };
    if (bytes[0] === 0x50 && bytes[1] === 0x4b) {
      record.zipEntries = zipEntries(bytes);
    }
    return record;
  } catch (error) {
    return { url, ok: false, error: String(error.message ?? error) };
  } finally {
    clearTimeout(timer);
  }
}

const targets = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (targets.length === 0) {
  console.error("usage: node hashurl.mjs <url> [url...]");
  process.exit(1);
}

const results = [];
for (const url of targets) {
  process.stderr.write(`hashing ${url}\n`);
  const record = await inspect(url);
  results.push(record);
  if (record.ok) {
    console.log(`${record.url}`);
    console.log(`  final:   ${record.finalUrl}`);
    console.log(`  size:    ${record.size} bytes`);
    console.log(`  server:  ${record.server ?? "?"}   ct: ${record.contentType ?? "?"}`);
    if (record.contentDisposition) console.log(`  disp:    ${record.contentDisposition}`);
    if (record.lastModified) console.log(`  lastmod: ${record.lastModified}`);
    console.log(`  sha256:  ${record.sha256}`);
    console.log(`  sha1:    ${record.sha1}`);
    console.log(`  md5:     ${record.md5}`);
    console.log(`  magic:   ${record.magic}`);
    if (record.zipEntries?.length) {
      console.log(`  zip entries (${record.zipEntries.length}):`);
      for (const name of record.zipEntries.slice(0, 40)) console.log(`    ${name}`);
    }
  } else {
    console.log(`${record.url}  -> ${record.error ?? "status " + record.status}`);
  }
  console.log("");
}

console.log(JSON.stringify(results, null, 2));
