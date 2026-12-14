# mh3u-decomp

[![Discord](https://img.shields.io/badge/Discord-Monster%20Hunter%20Decompilers-5865F2?logo=discord&logoColor=white)](https://discord.gg/Qe9FjRCTgR)
[![ByteMatch](https://img.shields.io/badge/ByteMatch-Progress-10b981)](https://bytematch.dev/LESISTIUS-MH/mh3u-decomp)

An open-source, clean-room **matching C++ decompilation** project for **Monster Hunter 3 Ultimate** on Nintendo 3DS (`CTR-P-AMHP`, EU v1.0, ExHeader codename `MH3U`).

> **Legal / Clean-Room Policy:** This repository contains **zero** copyrighted Capcom assets, game binaries (`code.bin` / `.cci`), ROMs, or proprietary compiler binaries (`armcc`). Contributors must supply their own legally dumped MH3U EU `code.bin` (or decrypted `.cci`) and toolchain locally.

## Target Binary (Verified)

| Field | Value |
|---|---|
| **Game** | Monster Hunter 3 Ultimate (Nintendo 3DS, EU v1.0) |
| **Title ID** | `00040000000B1D00` (`CTR-P-AMHP`) |
| **ExHeader Codename** | `MH3U` |
| **Architecture / Compiler** | ARM11 / ARMCC 4.1 (MT Framework Mobile) |
| **Decompressed `code.bin` Size** | `12,296,192` bytes (`11.73 MiB`) |
| **Decompressed `code.bin` SHA-256** | `fb60817c7dbc0c246f14c4525bfc5ff7fc14698b99781e3d9f77fdeec0e83b6d` |

### Section Layout (`ExHeader`)

| Section | Virtual Address | Size | Pages |
|---|---:|---:|---:|
| `.text` | `0x00100000` | `0x009FF5D0` (`10,483,152 B`) | `2,560` |
| `.rodata` | `0x00B00000` | `0x000834F0` (`537,840 B`) | `132` |
| `.data` | `0x00B84000` | `0x001351A8` (`1,266,088 B`) | `310` |
| `.bss` | `0x00CBA000` | `0x000E0A0C` (`920,076 B`) | — |

## Quick Start

1. Place your dumped MH3U EU `code.bin` at `orig/mh3u_eu/code.bin` **or** pass your legally dumped decrypted `.cci` directly:
   ```bash
   python tools/split_code.py --code orig/mh3u_eu/code.bin
   # or directly from a decrypted .cci (auto-decompresses 3DS BLZ .code in memory):
   python tools/split_code.py --cci path/to/your_mh3u_eu.cci
   ```
2. Compile matched `.cpp` units with `armcc` 4.1 into `build/mh3u_eu/src/*.o` and inspect diffs with [`objdiff`](https://github.com/encounter/objdiff):
   ```bash
   objdiff-cli report generate -o build/mh3u_eu/report.json
   ```

## Progress Tracking (`bytematch.dev`)

Structured for [`objdiff`](https://github.com/encounter/objdiff) and [`bytematch.dev`](https://bytematch.dev). Connect this repo on `bytematch.dev` and upload `build/mh3u_eu/report.json`.
