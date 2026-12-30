# ncguard-unpacker

Static unpacker for ncguard-packed AMD64 executables (e.g. Blade & Soul's `BNSR.exe`). It reads the
packed file, decrypts and decompresses the embedded modules, and writes the main module back out as
a loadable PE. Nothing is executed and nothing but the final binary is written to disk.

Five generations are detected automatically:

| Generation | Slot table | Record 0 | Code-block entries |
|---|---|---|---|
| legacy (BNSR) | plain | XOR48 + LZSS | none |
| ChaCha, g38 (2026-11) | per-slot XOR keys | two fixed ChaCha layers + raw DEFLATE | clear, under one more ChaCha layer |
| ChaCha, 2026-12 | masked labels, key block | outer ChaCha layer + an inner stream built from the carrier itself | AES-128-CTR under a per-entry key |
| ChaCha, 2026-12-09 | masked slots behind the relocation directory (a full mask per slot) | outer layer from the loader's inline parameter records + a derived inner stream (counter 1) | AES-128-CTR, the length field counting a 4-byte decrypted prefix |
| ChaCha, 2026-12-16 | as 2026-12-09 (since 2026-12-11 the label is NUL-terminated before its 0x90 padding) | as 2026-12-09 | AES-128-CTR as 2026-12-09, but with 32 metadata bytes, a new table stream and a new entry key |
| NCGPE 261218 (2026-12-30) | none in the file: the descriptors are built by the loader's own record getter, which the unpacker calls under Unicorn | one ChaCha stream per record from a table of 100-byte stream records; the game image is nested one level deeper (see below) | as 2026-12-16 |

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
   - NCGPE 261218 (`NCGPE VER 261218 2026.12.18`): the file holds no descriptor table at all. The ten
     runtime-state mirrors are ChaCha20-encrypted blank records, so the TLS/import/relocation skeleton
     is checked as before but the descriptors come from the loader's code: its record getter (located
     by three unique byte patterns of its real instructions and the prologue before them) is called
     under Unicorn, `get_record(buffer, index)`, for every index until the records stop chaining. The
     stream parameters are a table of 20 records of 100 bytes (constants, key, nonce; counter 1),
     located by the oracle that its record `i` decrypts mirror `i` to zeros. The stream is a property
     of each record - the loader has one decrypt wrapper per stream record - so every record is decoded
     under the one stream record its container fits and really inflates under.
3. Strip each payload's outer layer (XOR or ChaCha) and decompress its regions (LZSS or raw DEFLATE).
   In an NCGPE 261218 carrier one compact module is the image carrier: a section record's raw data
   holds the packed game image, `[preface][directory record][section records][FFFFFFFF]`. Its records
   are `u32 a | u32 b | u32 c | body`: `k = rol32(a,11) ^ c ^ rol32(b,19)`,
   `csize = ror32(a,7) ^ k`, `usize = ror32(b,13) ^ k`; the body is XORed with a splitmix64 keystream
   seeded with `k` (`state += 0x9E3779B97F4A7C15`, the standard finalizer, one little-endian qword per
   block) and is then raw DEFLATE. Nothing in this layer is keyed at run time. The chain start is not
   stored: the first offset from which a record chain reaches the `FFFFFFFF` trailer behind a 0x9E-byte
   directory record is taken. Without an image carrier the tag-0 module is the main module (a
   sub-carrier such as `bb64.dll` is a carrier of the same type).
3. Strip each payload's outer layer (XOR or ChaCha) and decompress its regions (LZSS or raw DEFLATE).
4. Reassemble module images from their sections; the largest module is the game itself. For
   ChaCha carriers, restore the function entries from the `code-block` record. Its table sits under
   one more ChaCha layer whose key the bbt module installs at run time; the unpacker emulates that
   routine to get it. Since 2026-12 each entry is also AES-128-CTR encrypted under a key derived
   from its own metadata bytes with a keyed BLAKE2s; since 2026-12-09 the record's length field
   counts a 4-byte prefix that is decrypted but discarded, and the table layout differs accordingly.
   All record layouts are tried (2026-12: 50 metadata bytes; 2026-12-09: 48; 2026-12-16: 32) and
   the one the whole table fits is taken, record 0 deciding when more than one does. The table
   stream is emulated from the bbt module or taken from the built-in list in `chacha.cpp` (it
   changed with the 2026-12-16 build: same constants, new key and nonce); the first one the table
   parses under is taken. The 32-byte BLAKE2s key of the 2026-12 layout is
   read from the bbt module: its routine stores the key one immediate byte at a time, each XOR the
   same constant, so every such run of stores is tried and the decoded entries decide. The 2026-12-09
   and 2026-12-16 modules hide their keys differently (a derived keystream, no immediate stores), so
   those layouts use their built-in keys for now and say so. The built-in values (`chacha.cpp`,
   `masked.cpp`) are fallbacks and are reported as such. An NCGPE 261218 carrier has no slot names, so
   its records are told apart by content and the one record of no known kind must decode as the
   code-block table: anything else stops the unpacker instead of being dropped.
5. Read entry point, image base, characteristics and data directories from the module's compact
   header.
6. Write a normal file-aligned PE on top of the packed file's DOS stub, Rich header and NT headers,
   with section names from the linker's POGO debug record and a recomputed checksum. The output
   matches the reference Python unpacker byte for byte on the samples of the older generations below.

## Source layout

| File | Contents |
|---|---|
| `common.*` | byte helpers, bounds-checked `View`, file I/O, `parallel_for` |
| `container.*` | records table and frame splitting (shared by all generations) |
| `legacy.*` | `ncg::legacy`: XOR key recovery, LZSS |
| `chacha.*` | `ncg::chacha`: ChaCha streams (constants and counter per key set; the built-in code-block table streams), raw inflate, detection, code-block |
| `masked.*` | `ncg::masked`: the 2026-12 envelope (locator, key block, masked labels), record 0's inner stream, AES-CTR code-block entries in every record layout and their key, recovered from the bbt module where possible |
| `stub.*` | `ncg::stub`: the 2026-12 outer ChaCha streams, recovered from the stub's stack frames and validated against the carrier's containers (Unicorn) |
| `fullslot.*` | `ncg::fullslot`: the 2026-12-09 "masked slots" carrier: TLS/import/relocation validation, descriptor table via the runtime-state mirrors, stream parameters from the loader's inline records |
| `ncgpe.*` | `ncg::ncgpe`: the NCGPE 261218 carrier: skeleton validation, descriptor records from the loader's record getter (Unicorn), the stream record table and the per-record streams, slot kinds, and the packed image inside the image carrier (record headers, splitmix64 keystream) |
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
- AION2.exe GLOBAL [2.0.16.0.2026121636], build 2026.12.15 (2026-12-16: code-block records with
  32 metadata bytes under a new table stream and entry key; 6,068 entries restored; every stream
  read from the file itself)
- AION2.exe GLOBAL [2.0.18.0.2026123010], build 2026.12.24 (NCGPE 261218: descriptors from the
  loader's record getter, one stream per record, game image nested in the image-carrier DLL;
  6,068 entries restored; every stream read from the file itself)
- bb64.dll [2026.12.17.306] of that build (an NCGPE 261218 sub-carrier: its tag-0 module is the
  main module; no code-block)
- For the 2026-12-30 build there is no reference-unpacker output yet; the tool's output is
  byte-identical to an independent Python decoder written from the same analysis, and the sandbox
  image the loader itself builds was compared against it.

## Disclaimer

This project is provided for educational and research purposes only, to study executable packing
and PE file structure. It is not affiliated with or endorsed by NCSOFT or the authors of ncguard.
Use it only on software you are permitted to analyze, and in accordance with the applicable terms
of service and laws. The author accepts no responsibility for misuse; the software is provided
as is, without warranty of any kind.