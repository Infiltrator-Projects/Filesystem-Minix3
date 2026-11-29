# Minix source consolidation — 6 November 2026

> **Current repository boundary — MINIX filesystem version 3.** The intended independent provider is the V3 format (magic `0x4D5A`, 64-byte inode records, 32-bit directory inode numbers and 60-byte names). V1 and V2, including their short/long filename modes, belong to [Filesystem-Minix1](https://github.com/Infiltrator-Projects/Filesystem-Minix1) and [Filesystem-Minix2](https://github.com/Infiltrator-Projects/Filesystem-Minix2). The source presently retains the combined V1/V2/V3 implementation and legacy `minix` / `MINIX.so` identity. Code, package and Common V2 identity separation are outstanding; earlier combined-provider completion and qualification records are historical evidence, not proof of a separated V3 provider. Native V3 geometry remains a mode within this repository.

All 14 canonical Minix source files in the central `Filesystems` main source tree at `a253fb724ce1fd760a361219281effb6abd71367` are now represented in this independent repository. Its original 3 matching Minix source files were byte-identical and preserved; the other 11 original Linux VFS source files were imported verbatim with source attribution retained.

`standalone/kernel.json` now uses this repository's own `native/filesystems/minix` tree rather than downloading a pinned historical Filesystems revision. The `.so` module continues to use the repository's original canonical engine and regression suite; `minix.ko` is built locally from its source in this repository.

This is source-ownership consolidation, not proof of full runtime qualification. Continue independently checking the Linux module's ABI, disposable-media read/write/remount tests and native RUN package output. Do not remove the central tree until Filesystems' consumers and CI are detached and their replacement build passes.

## Common V2 native Minix zone bitmap accounting (1.0.11)
The Common V2 CORE mount now checks real on-media zone-allocation bits
using the canonical Minix first_data_zone/bit-1 convention. The verified
count of unallocated data zones, not a synthetic zero, is returned by
VOLUME.QUERY. The read-only scanner uses authenticated host I/O and
rejects truncated, invalid or reserved-bit-corrupt bitmaps. Existing
native Minix file mapping and bounded overwrites remain unchanged;
full transactional V2 DEFRAG.PLAN/EXECUTE/VERIFY/RECOVER remain absent.

## Common V2 reserved-zone bitmap fail-closed regression (1.0.12)
C regression test now corrupts the reserved first zmap bit on genuine
synthetic Minix V1/V2/V3 media and verifies the V2 mount rejects it
without manufacturing a free-space result; restoration must then pass.
The earlier real free data-zone measurement remains unchanged.

## Historical combined-provider implementation completion — 29 November 2026

The historical overwrite-only and V3-only limitations above have been superseded on main. V1/V2/V3 namespace mutation, native sparse data, truncate, links, special nodes, metadata, handles, five formatter selectors, allocation maps, sparse relocation, integrity verification and conservative orphan recovery are implemented through Common V2. Implementation complete — testing pending, within canonical Linux Minix scope. Retain the existing V3 redo identity and never introduce it to foreign media. Testing, release qualification and optional optimisation are separate.
