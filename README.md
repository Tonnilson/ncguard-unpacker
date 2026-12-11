# ncguard-unpacker

Static unpacker for ncguard-packed AMD64 executables (e.g. Blade & Soul's `BNSR.exe`). It reads the
packed file, decrypts and decompresses the embedded modules, and writes the main module back out as
a loadable PE. Nothing is executed and nothing but the final binary is written to disk.

Four generations are detected automatically:

| Generation | Slot table | Record 0 | Code-block entries |
|---|---|---|---|
| legacy (BNSR) | plain | XOR48 + LZSS | none |
| ChaCha, g38 (2026-11) | per-slot XOR keys | two fixed ChaCha layers + raw DEFLATE | clear, under one more ChaCha layer |
| ChaCha, 2026-12 | masked labels, key block | outer ChaCha layer + an inner stream built from the carrier itself | AES-128-CTR under a per-entry key |
| ChaCha, 2026-12-09 | masked slots behind the relocation directory (a full mask per slot) | outer layer from the loader's inline parameter records + a derived inner stream (counter 1) | AES-128-CTR, the length field counting a 4-byte decrypted prefix |

## Usage

```
ncguard-unpacker <packed.exe> [outdir]
```

- `outdir` defaults to the folder containing `ncguard-unpacker.exe`.
- The output is named after the input and its ProductVersion string, e.g.
  `AION2_2.0.14.0.2026120201.exe` or `BNSR_0.5.10702.1.exe` (commas become dots). The fixed
  version block is used if there is no string, and `_unpacked` if there is no version resource.
- Progress and a sanity check of the rebuilt headers are printed to the console.

## Building

Unicorn is linked statically through vcpkg (`x64-windows-static-md`), so the exe has no
`unicorn.dll` dependency. Unicorn's static build creates a symlink, which fails on Windows without
Developer Mode; `vcpkg-ports/unicorn` is an overlay port that copies the file instead:

```
vcpkg install unicorn:x64-windows-static-md --overlay-ports=vcpkg-ports
```

Then build `ncguard-unpacker.sln` (Release | x64).

## How it works

1. Locate the records table that describes each packed payload. Older carriers are scanned for
   their rows. The 2026-12 generation masks the row bytes, so its envelope is found through a
   `call $+5; pop rax; add rax, 8; ret` locator and read with its 0x128-byte key block. The
   2026-12-09 generation anchors its table at the Base Relocation directory: the one DIR64 slot
   holding the image base bounds the search, the TLS runtime state (behind the single import's IAT)
   mirrors every descriptor 13 times and thereby identifies the descriptor array, and each slot is
   unmasked with its own 33-byte mask from a table after the array.
2. Detect the generation and the payload codec.
   - Legacy: extract `KEY0`/`KEYN` from the stub's stack-built key bytes, validated against the records.
   - ChaCha, g38: try the built-in key set; record 0 has two fixed layers or the outer one only.
   - ChaCha, 2026-12: nothing is built in. The stub assembles the parameters of a stream (constants,
     key, nonce, counter) in a stack frame right before it decrypts with them, so the unpacker runs
     every `movabs` of the stub for a few instructions under Unicorn, collects the values that land in
     a frame, and keeps the parameter set under which the carrier's own containers decode. Record 0's
     inner layer is not stored anywhere: its key material is bytes of the carrier's own first section,
     at two offsets the envelope names, and its counter is found the same way. The 2026-12 key set in
     `chacha.cpp` is only a fallback for a carrier whose stub cannot be read; the report says when it
     was used.
   - ChaCha, 2026-12-09: nothing is built in either. The loader reads its ChaCha inputs from inline
     data records in its own code, each pointed at by a backward `call rel32` whose return address is
     the data: two 200-byte records hold the outer streams (counter 1), and a pair of records between
     the descriptor array and the slot masks - paired through complementary high words - names the
     offsets of record 0's inner material. The inner stream is derived from those bytes (rotating
     accumulators seeded through `0x9e3779b1`); every candidate is validated against the containers.
3. Strip each payload's outer layer (XOR or ChaCha) and decompress its regions (LZSS or raw DEFLATE).
4. Reassemble module images from their sections; the largest module is the game itself. For
   ChaCha carriers, restore the function entries from the `code-block` record. Its table sits under
   one more ChaCha layer whose key the bbt module installs at run time; the unpacker emulates that
   routine to get it. Since 2026-12 each entry is also AES-128-CTR encrypted under a key derived
   from its own metadata bytes with a keyed BLAKE2s; since 2026-12-09 the record's length field
   counts a 4-byte prefix that is decrypted but discarded, and the table layout differs accordingly
   (both layouts are tried, decided by record 0). The 32-byte BLAKE2s key of the 2026-12 layout is
   read from the bbt module: its routine stores the key one immediate byte at a time, each XOR the
   same constant, so every such run of stores is tried and the decoded entries decide. The 2026-12-09
   module hides its keys differently (a derived keystream, no immediate stores), so that layout uses
   its built-in key for now and says so. The built-in values (`chacha.cpp`, `masked.cpp`) are
   fallbacks and are reported as such.
5. Read entry point, image base, characteristics and data directories from the module's compact
   header.
6. Write a normal file-aligned PE on top of the packed file's DOS stub, Rich header and NT headers,
   with section names from the linker's POGO debug record and a recomputed checksum. The output
   matches the reference Python unpacker byte for byte on the samples below.

## Source layout

| File | Contents |
|---|---|
| `common.*` | byte helpers, bounds-checked `View`, file I/O, `parallel_for` |
| `container.*` | records table and frame splitting (shared by all generations) |
| `legacy.*` | `ncg::legacy`: XOR key recovery, LZSS |
| `chacha.*` | `ncg::chacha`: ChaCha streams (constants and counter per key set), raw inflate, detection, code-block |
| `masked.*` | `ncg::masked`: the 2026-12 envelope (locator, key block, masked labels), record 0's inner stream, AES-CTR code-block entries in both record layouts and their key, recovered from the bbt module where possible |
| `stub.*` | `ncg::stub`: the 2026-12 outer ChaCha streams, recovered from the stub's stack frames and validated against the carrier's containers (Unicorn) |
| `fullslot.*` | `ncg::fullslot`: the 2026-12-09 "masked slots" carrier: TLS/import/relocation validation, descriptor table via the runtime-state mirrors, stream parameters from the loader's inline records |
| `crypto.*` | `ncg::crypto`: AES-128-CTR and keyed BLAKE2s |
| `bbt.*` | `ncg::bbt`: per-file code-block key derivation from the carrier's `bbt` module (both cipher ABIs) |
| `pe.*` | `ncg::pe`: module extraction, code-block patching, PE rebuild |
| `ncguard-unpacker.cpp` | generation detection and driver |

## Tested against
- BNSR.exe LIVE Client [0.5.10646.4] (Legacy)
- BNSR.exe NEO Client [0.8.10250.31] (Legacy)
- AION2.exe / Aion2_tw.exe [5.3.2.0] (ChaCha/raw-DEFLATE, layered)
- AION2.exe GLOBAL [2.0.14.0.2026120201], build 2026.12.04.60467 (2026-12: masked labels, constant set
  per stream, inner stream from the carrier, AES-CTR entries; 5,975 entries restored; every stream and
  key read from the file itself)
- bb64.dll [2026.12.04.301] (2026-12 DLL carrier of the same build: outer stream only, no inner layer)
- AION2.exe GLOBAL [2.0.15.0.2026120901], build 2026.12.09 (2026-12-09: masked slots, inline stream
  parameter records, derived inner stream, prefixed AES-CTR entries; 5,975 entries restored; every
  stream read from the file itself)
- AION2.exe, build 2026.12.10 (2026-12-11 micro update: same masked-slots generation, labels now
  NUL-terminated before the 0x90 padding)

## Disclaimer

This project is provided for educational and research purposes only, to study executable packing
and PE file structure. It is not affiliated with or endorsed by NCSOFT or the authors of ncguard.
Use it only on software you are permitted to analyze, and in accordance with the applicable terms
of service and laws. The author accepts no responsibility for misuse; the software is provided
as is, without warranty of any kind.