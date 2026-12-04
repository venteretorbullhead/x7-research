# Analysis notes — what resolved and what did not

Recorded so that a reader can see the boundary between what this report proves and
what it does not. Nothing here changes a finding; it documents the work behind them.

## Working

- The archive, the dropper module and the decrypted stage-two source all resolve
  cleanly and reproduce from the published constants.
- The two dropped executables are extracted by hash and named.
- The Go binary's build string is plain text and yields the endpoint, the key and
  the build flags.
- Function table located at file offset `0x5a7de0`: 6,783 entries, entry offsets
  monotonic, entry points inside `.text`.

## Partial

- Roughly 61% of function records resolve to complete symbol names
  (`internal/abi.NoEscape`, `internal/cpu.Initialize`, `syscall.loadsystemlibrary`,
  and so on). The rest resolve to fragments or nothing.
- The `main` package's own records are in the unresolved set. No record in the
  table resolves to `main.main`, `main._decode` or `main.PayloadContainer`, even
  though those names are present in the name table as strings.

## Not established

- Whether the endpoint variable is read by code. The URL string appears three
  times in the image, and a `(pointer, length)` header exists at
  `0x140d6a5d0` pointing at it. A scan of `.text` for RIP-relative `LEA` to that
  header — validated against the 21,657 such instructions the section does
  contain — finds no reference. Two readings are possible: the variable is
  reached indirectly, or the record for the function that reads it is one of the
  unresolved ones. This note does not choose between them.

## What this means for the verdict

The concealment, the hidden execution, the decoy and the compiled-in endpoint do
not depend on the unresolved symbols. The endpoint is in the build string; that is
a fact about the file, not an inference from it.

The statement "the implant retrieves and decrypts a remote payload" rests on the
build flags, the symbol names, and the linked capability set together. It is not
demonstrated by a call trace, because none was produced.

Closing that gap needs either a full disassembler on this build, or a controlled
execution with network capture. X7 used neither.
