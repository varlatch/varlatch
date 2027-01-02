# VLTREP01 Frozen Test Vectors (v1)

This directory contains immutable cross-release test vectors for the `VLTREP01`
replication wire format (`go/lib/replica`, ADR-0075).

## Freeze Policy

- Do not modify committed files in `v1/` during ordinary changes or test runs.
- Breaking wire-format changes require a new format magic (`VLTREP02`) and a
  new versioned directory (`v2/`).
- No raw secret or key-shaped literals are stored in this directory. Keys are
  derived at generation and test runtime from plain ASCII seed labels or
  low-entropy test passphrases.

## Contents

- `chain-bek/`: Key-file BEK (`DeriveScrypt`) short chain:
  - `b.vltrep`: 1.25 MiB multi-chunk base (280 incompressible 4 KiB pages,
    crossing the 1 MiB streaming GCM chunk boundary).
  - `0000000001.vltrep`: 16 KiB segment (updates page 2, appends page 281).
  - `0000000002.vltrep`: 16 KiB empty heartbeat (`commits=0`, `changedPages=0`,
    explicit `FCS=0`).
  - `0000000003.vltrep`: 32 KiB multi-rung segment (6 incompressible 4 KiB
    pages, shrinks to 275 pages, updates `configuration.json`).
- `empty-base/b.vltrep`: 1 MiB 0-page base (`FCS=0`, `failedChainId` set),
  sealed with a raw 32-byte `ChainKey` (`NewChainKeyFromBytes`).
- `passphrase-seg/0000000001.vltrep`: 16 KiB segment sealed with a passphrase
  BEK (`DeriveScrypt`).
- `negative/`: Frozen invalid wire objects (`flipped-bit.vltrep`,
  `wrong-kind.vltrep`, `wrong-chain.vltrep`, `truncated.vltrep`,
  `nonzero-padding.vltrep`).
- `vectors.json`: Expected lengths, wire SHA-256 digests, headers, manifests,
  page digests, Merkle roots, `RestoreID` values, and prev-hash chain links.

## Generating a New Version

`v1/` is immutable: never overwrite committed files here. A new format version
gets a new empty directory (for example, `v2/`). The build-tagged generator
refuses to write inside `testdata/vectors/v1/` or any non-empty directory:

```sh
mkdir /tmp/vltrep-v2-candidates
cd go && VLTREP_GEN_OUT=/tmp/vltrep-v2-candidates go test -tags genvectors -run '^TestGenerateVLTREP01Vectors$' ./lib/replica
```
