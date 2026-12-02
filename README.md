# ncguard-unpacker

Static unpacker for ncguard-packed AMD64 executables (e.g. Blade & Soul's `BNSR.exe`). It reads the
packed file, decrypts and decompresses the embedded modules, and writes the main module back out as
a loadable PE. Nothing is executed and nothing but the final binary is written to disk.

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

1. Locate the obfuscated records table that describes each packed payload.
2. Detect the payload codec. For legacy carriers, extract `KEY0`/`KEYN` from the stub's
   stack-built key bytes, validated against the records.
3. Strip each payload's outer layer (XOR or ChaCha) and decompress its regions (LZSS or raw DEFLATE).
4. Reassemble module images from their sections; the largest module is the game itself. For
   ChaCha carriers, restore the function entries from the `code-block` record.
5. Read entry point, image base, characteristics and data directories from the module's compact
   header.
6. Write a normal file-aligned PE on top of the packed file's DOS stub, Rich header and NT headers,
   with section names from the linker's POGO debug record and a recomputed checksum. The output
   matches the reference Python unpacker byte for byte on the samples below.

## Source layout

| File | Contents |
|---|---|
| `common.*` | byte helpers, bounds-checked `View`, file I/O, `parallel_for` |
| `container.*` | records table and frame splitting (shared by both codecs) |
| `legacy.*` | `ncg::legacy`: XOR key recovery, LZSS |
| `chacha.*` | `ncg::chacha`: ChaCha layers, raw inflate, detection, code-block |
| `bbt.*` | `ncg::bbt`: per-file code-block key derivation from the carrier's `bbt` module |
| `pe.*` | `ncg::pe`: module extraction, code-block patching, PE rebuild |
| `ncguard-unpacker.cpp` | codec detection and driver |

## Tested against
- BNSR.exe LIVE Client [0.5.10646.4] (Legacy)
- BNSR.exe NEO Client [0.8.10250.31] (Legacy)
- AION2.exe / Aion2_tw.exe [5.3.2.0] (ChaCha/raw-DEFLATE, layered)

## Disclaimer

This project is provided for educational and research purposes only, to study executable packing
and PE file structure. It is not affiliated with or endorsed by NCSOFT or the authors of ncguard.
Use it only on software you are permitted to analyze, and in accordance with the applicable terms
of service and laws. The author accepts no responsibility for misuse; the software is provided
as is, without warranty of any kind.