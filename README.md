# Filesystem-Minix3

## Offline engineering handbook

The [MINIX version 3 handbook](docs/Minix.pdf) explores **Larger zones and directory entries**. Its 36 pages include a worked image, annotated source, field tables, I/O traces, recovery exercises and a linked index.

The lab pins the provider source at [1aa081c3ef3d](https://github.com/Infiltrator-Projects/Filesystem-Minix3/tree/1aa081c3ef3d3d667910a12ef0e0010bcf694fb2). It exercises the stated geometry. The project’s qualification limits still apply.

Save the original PDF and extract the attached `workshop.zip`. With the Linux development tools listed in the lab, run these commands from the checkout root using a fresh study directory.

```sh
mkdir study
pdfdetach -save 1 -o study/workshop.zip docs/Minix.pdf
cd study
unzip -q workshop.zip
sh run.sh
python3 construct.py empty
python3 construct.py example
cmp example.img specimen.img
```

The Python constructors use the recorded sector placements for this example. The separate compiled exercise calculates the layout through the formatter. Both work on new regular files without network access. See `START.txt` and `ORIGIN` in the attachment for prerequisites and source revisions.

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, geometry, exact source revision, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


> **Current repository boundary — MINIX filesystem version 3.** The production Common V2 identity is `minix3`, installed as `MINIX3.so`. Probe, mount and format reject independently assigned V1/V2 signatures and selectors. The inherited private parser and historical regressions retain shared source provenance; neither is exported as a separate ABI. Earlier combined-provider qualification and release evidence is historical, not a release of the new identity.

## 1. Purpose and format scope

MINIX V3 filesystem; its native geometry is selected from the V3 disk signature. This repository owns the format-specific implementation of `MINIX3.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

Superblock geometry, inode and zone bitmaps and direct/indirect zone mappings are format-specific. V1/V2/V3 share staged allocation and namespace mutation with version-specific inode, directory and pointer widths; sparse files retain native unallocated holes.

## 3. Common V2 implementation and capabilities

The hosted descriptor exposes the native core namespace, file data and truncation operations, inode-based handles, directory cursors, metadata and links, native V3 format, allocation mapping, defragmentation, checking and unambiguous repair. Writable operations check exclusive durable host access. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

## 4. Integrity, mutation, allocation and recovery

V3 uses 60-byte names; V1/V2 signatures are rejected by the public provider. Native sparse writes, truncation, rename replacement, links, metadata, special nodes, inode-based handles and directory operations are implemented. Repair reconstructs reachable ownership and link counts and reconnects disconnected valid subtrees. Ambiguous crosslinks and cycles are refused rather than destructively guessed. Native ordered relocation on foreign media preserves the original boot area; the pre-existing private redo record is used only on provider-formatted V3 media that already declare it. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success. Preserve original disk-format semantics; relocation and recovery are separate from ordinary file I/O.

## 5. Build, installation and release

The target installation is `/System/Libraries/Filesystems/Minix 3.so` and `/System/Resources/Manuals/Filesystems/Minix 3.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-Minix/actions/runs/45528280751) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-Minix3/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/minix_common.c)
- [Native design or source provenance](native/filesystems/minix/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Earlier compact edition drawing source](docs/Minix.pdfstreams) and [PDF](docs/Minix.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/Minix-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The PDF and editable reference contain one integrated manual.

## Historical combined-provider implementation completion

**Historical combined-provider record: implementation complete within its then-defined scope — testing pending**, against the canonical Linux Minix V1/V2/V3 format profiles represented by this repository. All five native signatures, 1 KiB legacy geometry and supported V3 block sizes are implemented. The canonical Linux reader explicitly rejects nonzero zone shifts, so that unsupported historical geometry does not extend the present scope. Minix has no native ACL, volume label, snapshots, general journal or unrelated extended attributes. Firmware exposes the shared read engine; physical BOOT and independent original-media qualification remain separate. No new release is asserted here.
