# ncguard-unpacker

Static unpacker for ncguard-packed AMD64 executables (e.g. Blade & Soul's `BNSR.exe`). It reads the
packed file, decrypts and decompresses the embedded modules, and writes the main module back out as
a loadable PE. Nothing is executed and nothing but the final binary is written to disk.

Three generations are detected automatically:

| Generation | Slot table | Record 0 | Code-block entries |
|---|---|---|---|
| legacy (BNSR) | plain | XOR48 + LZSS | none |
| ChaCha, g38 (2026-11) | per-slot XOR keys | two fixed ChaCha layers + raw DEFLATE | clear, under one more ChaCha layer |
| ChaCha, 2026-12 | masked labels, key block | outer ChaCha layer + an inner stream built from the carrier itself | AES-128-CTR under a per-entry key |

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
   `call $+5; pop rax; add rax, 8; ret` locator and read with its 0x128-byte key block.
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
3. Strip each payload's outer layer (XOR or ChaCha) and decompress its regions (LZSS or raw DEFLATE).
4. Reassemble module images from their sections; the largest module is the game itself. For
   ChaCha carriers, restore the function entries from the `code-block` record. Its table sits under
   one more ChaCha layer whose key the bbt module installs at run time; the unpacker emulates that
   routine to get it. Since 2026-12 each entry is also AES-128-CTR encrypted under a key derived
   from its own 50 metadata bytes with a keyed BLAKE2s. The 32-byte key of that BLAKE2s is read from
   the bbt module as well: its routine stores the key one immediate byte at a time, each XOR the same
   constant, so every such run of stores is tried and the decoded entries decide. The built-in
   values (`chacha.cpp`, `masked.cpp`) are fallbacks and are reported as such.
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
| `masked.*` | `ncg::masked`: the 2026-12 envelope (locator, key block, masked labels), record 0's inner stream, AES-CTR code-block entries and their key, recovered from the bbt module |
| `stub.*` | `ncg::stub`: the 2026-12 outer ChaCha streams, recovered from the stub's stack frames and validated against the carrier's containers (Unicorn) |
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

## Disclaimer

This project is provided for educational and research purposes only, to study executable packing
and PE file structure. It is not affiliated with or endorsed by NCSOFT or the authors of ncguard.
Use it only on software you are permitted to analyze, and in accordance with the applicable terms
of service and laws. The author accepts no responsibility for misuse; the software is provided
as is, without warranty of any kind.