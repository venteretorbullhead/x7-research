# X7

Expose. Explain. Expel.

> **TL;DR** — `getsolara.site` is not the official Solara site. It copies the vendor's
> branding, contact addresses and legal entity, then serves a 57 MB archive that is not
> the vendor's build. Inside: an encrypted dropper that installs a working cheat next to a
> Go implant. Detonated once in a sandbox, the implant disables Windows Defender with
> fifteen policy keys, excludes `C:\WINDOWS` from scanning, loads a DLL into Task Manager,
> and compiles a .NET payload on the victim. It stops only because the endpoint compiled
> into it returns 404.
>
> **Report:** [PDF](reports/X7-2026-01.pdf) · [Markdown](reports/X7-2026-01.md) ·
> **Verify it yourself:** hashes and the decryption key are in the report.

X7 maps fraud infrastructure and publishes what the files say. No claims without
evidence, no infrastructure published without verification. We work on servers, not
on people.

---

## X7-2026-01 — Sold under a stolen name

A domain registered in September 2026 presents itself as the official home of a free
Roblox executor, reproduces the vendor's site and legal identity, and serves a 57 MB
archive that decrypts to two executables: a working copy of the product, and a Go
implant with a compiled-in remote payload URL.

**Read the report:** [`reports/X7-2026-01.md`](reports/X7-2026-01.md) ·
[PDF](reports/X7-2026-01.pdf)

### The chain

```
https://getsolara.site/SolaraV3.zip        55ffb337…9a8adae0   57,050,020 bytes
  └─ SolaraV3.exe                          817beeee…4ba345f    57,209,031 bytes   PyInstaller, Python 3.14
      └─ dropper.py                        f04031e6…d37bc2     60,537,810 bytes   AES-256-CBC, key stored beside it
          └─ stage two (decrypted)         ec35f4f2…c63631     45,402,757 bytes   29 lines of Python
              ├─ %TEMP%\SolaraV3.exe       4f0effff…fc48515d   19,735,920 bytes   a genuine Solara build
              └─ %TEMP%\SolaraInstaller.exe f966b52c…e414fe3b  14,315,520 bytes   Go implant
```

Stage two writes both files into `%TEMP%`, sets the hidden attribute on both, and
launches them with `os.startfile`. The user gets a cheat that works, so the process
beside it never gets questioned.

### Decryption constants

Published so the result can be checked without trusting us, and without running anything.

```
key   i5SOlPsXL5ejS09l9D436WeCm1VjeNsQ     (32 bytes, AES-256)
iv    tqiyLafpL7iufx2za                     (first 16 bytes)
mode  AES-256-CBC
```

### The implant

`SolaraInstaller.exe` is a Go 1.25.3 binary. Its build string still contains the values
injected at link time:```
-X main.vm=true
-X main.pass=7ae36fbca87d0cd13b33af1dc0de74a9a9a3050b159fb745c959d4ab51e2d404
-X main.url=aHR0cHM6Ly9naXRodWIuY29tL0VtcHJlc3NSZWNvZ25pemUyMi9BaS9yZWxlYXNlcy9kb3dubG9hZC9BaS9zZXJ2aWNlLmV4ZQ==
```

`main.url` decodes to
`https://github.com/EmpressRecognize22/Ai/releases/download/Ai/service.exe`.

Symbols: `main.url`, `main.pass`, `main.vm`, `main._decode`, `main.PayloadContainer`.
Linked packages: `gorilla/websocket`, `x/crypto/chacha20poly1305`, `fxamacker/cbor`,
`x/net/proxy` with `socks5`, `VirtualAlloc`, `WriteProcessMemory`, `os/exec`.

The endpoint returns 404 and the account no longer resolves. The binary is unchanged.

### Detonation

Run once in a third-party sandbox (Hybrid Analysis, Windows 11 64-bit). Threat score
**100/100**, 9 of 24 engines malicious, 106 ATT&CK techniques. What it does, in order:

1. Writes fifteen Defender policy values that disable antivirus, realtime protection,
   behaviour monitoring, IOAV, script scanning and signature updates.
2. Adds `C:\WINDOWS` and `%LOCALAPPDATA%\Microsoft` as scan exclusions.
3. Loads `defendnot.dll` into a running `Taskmgr.exe` — twice.
4. Compiles a .NET payload on the victim with `csc.exe`, output to `%TEMP%\RES488.tmp`.
5. Runs hidden PowerShell, then `net1 session`.

Network: nothing. The endpoint returns 404, so the compiled payload had nothing to
fetch. That is the only reason the chain stops.

Full detail: [`evidence/detonation.md`](evidence/detonation.md)

### What we did not do

No sample was executed. No account was accessed. No system belonging to the operator was
touched. Everything above was read from files — hashes, headers, an archive layout and a
build string.

### Verification

```bash
node tools/hashurl.mjs https://getsolara.site/SolaraV3.zip
node tools/markers.mjs SolaraV3.exe
node tools/dropper.mjs dropper.marshal
node tools/cascade.mjs dropper.marshal stage2.py
node tools/payloads.mjs stage2.py out
node tools/goinfo.mjs SolaraInstaller.exe
```

A differing archive hash means the payload has been rotated and the report describes a
past state. The decryption constants are specific to this build.

---

## Reporting

| Recipient | Address |
|---|---|
| Hosting (AS965, 193.108.130.12) | abuse@frantech.ca |
| Registrar (Namecheap) | abuse@namecheap.com |
| Vendor (CMD Softworks) | contact@getsolara.dev |

## Rules

- Passive collection only. Nothing is exploited, probed or brute-forced.
- Infrastructure, not people. We name servers and domains, not individuals.
- Two-person verification before anything is published.
- Evidence archived before publication. Every claim carries a file or a hash.
- If a claim cannot be reproduced by a reader, it does not go in the report.

## Contact

Open an issue. Do not send samples.
