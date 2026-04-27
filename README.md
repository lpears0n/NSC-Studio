# NSC Studio

A minimal, fast desktop tool for verifying, extracting, analyzing, and
converting Nintendo Switch distribution files (NSP, XCI, NSZ, XCZ, NCA).
Built with Tauri 2 (Rust) and React. Ships as a single portable installer
of roughly 10 MB on Windows.

Current version: **0.4.0**

## What it does

### Verify
- PFS0 (NSP) and HFS0 (XCI) container validation
- HFS0 per-entry SHA-256 checks on every XCI partition
- NCA header decryption (AES-128-XTS) and RSA-2048-PSS-SHA256 signature
  verification against Nintendo's production public moduli
- NCA section FS-header hash verification
- Key-area decryption probing against the key ladder derived from your
  `keys.txt`
- Ticket parsing, with title-key decryption that handles the common
  `master_key_rev=0` bug in dumped tickets by falling back to
  `rights_id[15]`

### Deep verify
- Full NCA body SHA-256 matched against the hash declared in the Meta
  NCA's CNMT (the actual tampering check)
- HierarchicalSha256 (PFS0) hash tree validation for code sections
- IVFC hierarchical integrity hash tree validation for RomFs sections,
  with correct Nintendo-style block padding
- CNMT and NACP parsing for rich title info (name, publisher, title ID,
  version, content type)
- Persistent debug log at `%APPDATA%\NSC Studio\nsc-studio-debug.log`
  for diagnosing edge cases

### Extract
- NSP and XCI container extraction to a target folder

### Analyze (forensic)
- Auto-triggered when an NSP fails verification
- Scans extracted contents for suspicious extensions, magic-byte
  mismatches, embedded executables (PE, ELF, Mach-O), hidden archives,
  shebangs, PowerShell / JS snippets, XML injection patterns, and
  cross-container inconsistencies (missing NCAs, duplicate entries)
- Dismissable per-file so you can skip it once you have answered the
  question for yourself

### Convert
- XCI to NSP (streaming repack of the `secure` partition as PFS0)
- Trim XCI (removes trailing 0xFF padding using `ValidDataEndAddress`,
  with a reverse-scan fallback)
- Auto-rename (`Title Name [UPD|DLC][TitleID][vVersion].ext` from CNMT
  plus NACP)
- **NSZ to NSP (new in 0.2.0)**: walks the outer PFS0, zstd-decompresses
  every NCZ entry, re-encrypts the body with the NCZ-embedded AES-CTR
  key and counter, and rebuilds a byte-identical standard NSP
- **XCZ to NSP (new in 0.2.0)**: same idea for XCI's secure partition.
  Full XCZ to XCI rebuild is planned once the HFS0 and gamecard-header
  writer lands.

### Compare (new in 0.4.0)
- Side-by-side diff of two NSP / XCI / NCA containers
- Per-entry SHA-256 over the bytes-as-stored, with a size pre-check that
  skips hashing when verdict is already known
- Best-effort CNMT + NACP parse on each side surfaces Title ID, version,
  meta type, name, and publisher
- Verdict pill summarizes the outcome:
  - **Byte-identical**: every entry matches in name, size, and SHA-256
  - **Same title, same version, content differs**: strong tampering
    signal (red)
  - **Same title, different version**: base/update or two revisions
    (amber)
  - **Different titles**: unrelated content
  - **Inconclusive**: no `keys.txt`, structural diff only

### Sweep (blast-radius testing)
- Watch a folder for new Switch files in a sandboxed VM
- Quiet-period debounce: scanning begins automatically once the folder
  has been inactive for N seconds (default 30)
- Deep-verifies every NSP, XCI, NSZ, and XCZ found. NSZ and XCZ are
  auto-decompressed to a scratch directory, verified, then cleaned up
- Dense results grid with filters (valid, warn, invalid, errored) and
  per-row drill-down
- Export CSV for data crunching, or Save PDF using the platform's print
  dialog for a clean report
- Ships as a separate binary (`NSC Studio Sweep`) with the Sweep tab as
  the only surface, so it can run pinned on a test machine without the
  rest of the app getting in the way

### UI
- Drag-and-drop or file browser input
- Queue-based batch processing with live per-job progress
- Elaborate button on any verification result for a plain-language
  explanation of what each pill means

## Status and roadmap

NSC Studio is a clean-room reimplementation of the core file-format and
cryptographic logic from [NSC_BUILDER](https://github.com/julesontheroad/NSC_BUILDER)
(originally Python). The goal is parity with the reference tool's
day-to-day feature set, wrapped in a modern UI and a single portable
executable.

Roadmap, in priority order:

1. NSZ and XCZ support (shipped in 0.2.0)
2. Sweep mode (shipped in 0.3.0)
3. Compare mode (shipped in 0.4.0)
4. NSP to XCI conversion (HFS0 partition + gamecard header writer)
5. Batch / folder mode (drop a library, process everything)
6. Repack NSP from a folder of NCAs; NCA to decrypted `.decnca`
7. Title-key database export (walk a folder, dump `titlekeys.txt`)
8. Transparent auto-decompress for NSZ / XCZ in verify, extract, analyze
9. IVFC hash-tree verification for very large RomFs sections (currently
   skipped past 1.5 GB; CNMT body hash still catches tampering)

## Credits and references

NSC Studio stands on the work of the Switch reverse-engineering
community. None of this would exist without:

- [**NSC_BUILDER**](https://github.com/julesontheroad/NSC_BUILDER) by
  julesontheroad, the direct inspiration and Python reference
  implementation for nearly every feature shipped here. Parsers,
  conversion flows, and naming conventions were cross-checked against
  it throughout development.
- [**hactool**](https://github.com/SciresM/hactool) by SciresM, the
  canonical reference for NCA / PFS0 / HFS0 / RomFs layouts and AES
  key-ladder logic. When two specs disagreed, hactool won.
- [**nsz**](https://github.com/nicoboss/nsz) by nicoboss, the reference
  implementation of the NCZ / NSZ / XCZ compressed formats used for
  the v0.2.0 zstd pipeline.
- [**LibHac**](https://github.com/Thealexbarney/LibHac) by Thealexbarney,
  for IVFC and CTR counter conventions.
- [**nxdumptool**](https://github.com/DarkMatterCore/nxdumptool) by
  DarkMatterCore, for cross-referencing NCZ block headers and ticket
  layouts.
- [**Lockpick_RCM**](https://github.com/shchmue/Lockpick_RCM) by shchmue,
  the standard tool for producing a `keys.txt` on your own console.

Many of the format details are also documented on
[Switchbrew](https://switchbrew.org/wiki/Main_Page).

## Getting started (development)

### Prerequisites

- **Rust** 1.77 or later with the `stable-msvc` toolchain on Windows
- **Node.js** 18 or later plus **npm**
- On Windows: the **MSVC build tools** (Visual Studio Build Tools)
- On Linux: `webkit2gtk-4.1`, `libayatana-appindicator3-dev`
- On macOS: Xcode Command Line Tools

### Setup

```bash
npm install
npm run tauri dev
```

### Release build

```bash
npm run tauri build
```

Produces a portable `.exe` and NSIS installer on Windows, `.dmg` on
macOS, and `.AppImage` / `.deb` on Linux under
`src-tauri/target/release/bundle/`.

## keys.txt

Verification and deep verify both require a `keys.txt` (sometimes called
`prod.keys`), the same format used by hactool, nsz, and every other
Switch reverse-engineering tool. Dump your own with
[Lockpick_RCM](https://github.com/shchmue/Lockpick_RCM) on your own
console.

In the app, click **Keys** (top right) and point to the file. The path
is remembered between sessions in the app config directory. NSC Studio
does not ship any keys.

## NCA header signing moduli

The RSA-2048 public moduli Nintendo uses to sign NCA headers are public
information and are bundled with NSC Studio in
[`src-tauri/src/formats/nca_constants.rs`](src-tauri/src/formats/nca_constants.rs).
Signature verification is green by default on retail content.

## Architecture

```
src/                     React + TypeScript frontend
  components/            DropZone, FileCard, VerifyPanel, ConvertPanel,
                         ExtractPanel, AnalysisPanel, ComparePanel,
                         SweepPanel, KeysModal
  hooks/                 useKeysConfig, useVerifyQueue, useConvertQueue,
                         useExtractQueue, useAnalyze, useCompare,
                         useSweep
  lib/                   verdict + helpers

src-tauri/               Rust backend (Tauri 2)
  src/crypto/            AES-XTS, AES-CTR, AES-ECB, RSA-PSS primitives
  src/formats/
    pfs0.rs              PFS0 / NSP parser
    pfs0_build.rs        PFS0 writer (used by Convert)
    hfs0.rs              HFS0 / XCI parser
    nca.rs               NCA header verification (quick pass)
    nca_body.rs          On-the-fly NCA section decryption and hash trees
    ncz.rs               NCZ (zstd-compressed NCA) reader + writer
    nsz.rs               NSZ to NSP orchestrator
    cnmt.rs              Content meta parsing
    nacp.rs              Application control properties parsing
    romfs.rs             Minimal RomFs traversal for NACP lookup
    ticket.rs            .tik parsing and title-key decryption
    deep_verify.rs       Deep verify orchestration
    convert.rs           XCI to NSP, NSZ / XCZ decompression, trim,
                         auto-rename
    analyze.rs           Forensic scanner
    compare.rs           Side-by-side container diff (Compare mode)
  src/keys.rs            keys.txt parser + AES key ladder
  src/state.rs           app state + persisted config
  src/commands.rs        Tauri IPC surface
  src/debug_log.rs       Append-only persistent debug logger
```

## License

TBD. This repository does not vendor any third-party source. The
projects linked under Credits retain their own licenses.

## Legal

This software manipulates Nintendo Switch distribution-format files. Use
it only on content you have legally acquired or produced. The authors do
not condone piracy.
