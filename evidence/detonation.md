# Detonation — X7-2026-01

Third-party sandbox, not X7. Hybrid Analysis (CrowdStrike Falcon Sandbox).
Guest: Windows 11 64-bit. Submitted 2026-12-04 21:44 UTC.

Report: https://www.hybrid-analysis.com/sample/f966b52c8b1db9c4c821094cf52b911ad75dbd73d98bc6e4bbefcffee414fe3b

## Scores

- Threat score 100 / 100
- 9 of 24 engines malicious
- 226 indicators (13 malicious, 14 suspicious, 199 informational)
- 106 ATT&CK techniques across 12 tactics

## Process tree

```
SolaraInstaller.exe (4772)
├─ powershell.exe  -Command Add-MpPreference -ExclusionPath C:\WINDOWS
├─ powershell.exe  -Command Add-MpPreference -ExclusionPath %LOCALAPPDATA%\Microsoft
├─ defendnot-loader.exe --silent
│    └─ Taskmgr.exe (8120)
└─ powershell.exe -WindowStyle Hidden -Command %TEMP%\dn-1518847030.ps1
     ├─ csc.exe /noconfig /fullpaths @"%TEMP%\eiccpble\eiccpble.cmdline"
     │    └─ cvtrs.exe /NOLOGO /READONLY /MACHINE:X86 /OUT:"%TEMP%\RES488.tmp"
     ├─ defendnot-loader.exe --silent --name pnk2tiVo
     │    └─ Taskmgr.exe (424)
     └─ cmd.exe /c "%WINDIR%\…\extra-strip.bat"
          └─ net1.exe session
```

## Defender policy values written

```
HKLM\SOFTWARE\Policies\Microsoft\Windows Defender

DisableAntiSpyware            DisableAntiVirus
DisableRealtimeMonitoring     DisableBehaviorMonitoring
DisableIOAVProtection         DisableOnAccessProtection
DisableScriptScanning         DisableBlockAtFirstSeen
DisableSignatureUpdates       DisableRoutinelyTakingAction
DisableUpdateOnStartupWithoutReboot
ServiceKeepAlive
SpyNetReporting
```

Exclusions added via Add-MpPreference:

```
C:\WINDOWS
%LOCALAPPDATA%\Microsoft
```

## Injected components

| File | Path | Size | MD5 |
|---|---|---|---|
| defendnot-loader.exe | `%WINDIR%\tz\w1s\T\` | 581,024 | aa636642fb9c479c7a9763d18862b12e |
| defendnot.dll | `%WINDIR%\tz\w1s\T\` | 436,736 | a9283ba8a7afa573b616856fc00d4597 |

`defendnot.dll` runtime process as recorded by the sandbox: `Taskmgr.exe (PID 424)`.

## Network

```
DNS    no relevant requests
Hosts  no hosts contacted
HTTP   no HTTP requests
```

The endpoint compiled into the binary returns HTTP 404. The .NET payload was
compiled on the guest and had nothing to fetch. The chain stops there.

## Engine verdicts

| Engine | Name |
|---|---|
| ESET | a variant of WinGo/TrojanDropper.Agent.NU |
| Sophos | Troj/Mdrop-KLE |
| Zillya | DropperAgent.Win32.754379 |
| Varist | W64/WinGo_Gen!Eldorado |
| Bitdefender | Trojan.GenericKD.81583197 |
| Emsisoft | Trojan.GenericKD.81583197 (B) |
| Antiy | Trojan/Win32.Agent |
| K7 | Trojan (005d750a1) |

## Correction to an earlier reading

The string index lists `screen_1.png`, `screen_3.png`, `screen_6.png`. These are
the sandbox's own desktop captures, not artefacts produced by the sample. No
screenshot capability is claimed for the implant.
