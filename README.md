# Filesystem-Minix3

> **Current repository boundary — MINIX filesystem version 3.** The intended independent provider is the V3 format (magic `0x4D5A`, 64-byte inode records, 32-bit directory inode numbers and 60-byte names). V1 and V2, including their short/long filename modes, belong to [Filesystem-Minix1](https://github.com/Infiltrator-Projects/Filesystem-Minix1) and [Filesystem-Minix2](https://github.com/Infiltrator-Projects/Filesystem-Minix2). The source presently retains the combined V1/V2/V3 implementation and legacy `minix` / `MINIX.so` identity. Code, package and Common V2 identity separation are outstanding; earlier combined-provider completion and qualification records are historical evidence, not proof of a separated V3 provider. Native V3 geometry remains a mode within this repository.

## 1. Purpose and format scope

Minix filesystem; variants are selected from native disk signatures. This repository owns the format-specific implementation of `MINIX.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

Superblock geometry, inode and zone bitmaps and direct/indirect zone mappings are format-specific. V1/V2/V3 share staged allocation and namespace mutation with version-specific inode, directory and pointer widths; sparse files retain native unallocated holes.

## 3. Common V2 implementation and capabilities

The hosted descriptor exposes the native core namespace, file data and truncation operations, inode-based handles, directory cursors, metadata and links, native format for all five signatures, allocation mapping, defragmentation, checking and unambiguous repair. Writable operations check exclusive durable host access. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

## 4. Integrity, mutation, allocation and recovery

V1/V2 use 14- or 30-byte names and V3 uses 60-byte names. Native sparse writes, truncation, rename replacement, links, metadata, special nodes, inode-based handles and directory operations are implemented. Repair reconstructs reachable ownership and link counts and reconnects disconnected valid subtrees. Ambiguous crosslinks and cycles are refused rather than destructively guessed. Native ordered relocation on foreign media preserves the original boot area; the pre-existing private redo record is used only on provider-formatted V3 media that already declare it. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success. Preserve original disk-format semantics; relocation and recovery are separate from ordinary file I/O.

## 5. Build, installation and release

The target installation is `/System/Filesystems/MINIX.so` and `/System/Resources/Documentation/Filesystem-Minix.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-Minix/actions/runs/45528280751) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-Minix/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/minix_common.c)
- [Native design or source provenance](native/filesystems/minix/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Original-format reference source](docs/Minix.pdfstreams) and [PDF](docs/Minix.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/Minix-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.

## Historical combined-provider implementation completion

**Historical combined-provider record: implementation complete within its then-defined scope — testing pending**, against the canonical Linux Minix V1/V2/V3 format profiles represented by this repository. All five native signatures, 1 KiB legacy geometry and supported V3 block sizes are implemented. The canonical Linux reader explicitly rejects nonzero zone shifts, so that unsupported historical geometry does not extend the present scope. Minix has no native ACL, volume label, snapshots, general journal or unrelated extended attributes. Firmware exposes the shared read engine; physical BOOT and independent original-media qualification remain separate. No new release is asserted here.
