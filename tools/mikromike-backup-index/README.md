# MikroMike Backup Index 0.1.0

A portable, read-only inventory and content-verification prototype for
Windows and Linux. It does not copy, restore, delete, synchronize or
modify source files. It never mounts a filesystem or retrieves credentials.

## Build and test

From the repository root, with a current stable Rust toolchain:

```sh
cargo build -p mikromike-backup-index
cargo test --workspace
```

GitHub Actions runs the synthetic test suite on Windows and Linux.

## Examples

Use an existing output directory **outside** the inspected tree. The tool
will not overwrite an existing manifest or create missing directories.

```sh
cargo run -p mikromike-backup-index -- scan ./sample ./sample.jsonl
cargo run -p mikromike-backup-index -- report ./sample.jsonl
cargo run -p mikromike-backup-index -- report ./sample.jsonl --json
cargo run -p mikromike-backup-index -- verify ./sample ./sample.jsonl
cargo run -p mikromike-backup-index -- compare ./before.jsonl ./after.jsonl --json
```

Windows PowerShell example with absolute paths (synthetic data):

```powershell
cargo run -p mikromike-backup-index -- scan 'D:\samples\tree' 'D:\samples\tree.jsonl'
cargo run -p mikromike-backup-index -- verify 'D:\samples\tree' 'D:\samples\tree.jsonl'
```

Record the manifest SHA-256 separately in a trustworthy place. Supply
`--expected-sha256 DIGEST` to `verify` or `report` to check that external
identity before relying on the manifest. The comparison defaults to
content and population matching: differences in observed metadata are
reported separately. Use `--strict-metadata` if those differences must
also cause a mismatch.

| Exit code | Meaning |
| --- | --- |
| 0 | Completed successfully; content matches where applicable |
| 1 | Missing, additional or changed content, or strict metadata mismatch |
| 2 | Invalid input, I/O error, unsafe object or incomplete observation |

## Manifest v1

UTF-8 JSON Lines, LF terminated, ordinal UTF-8 path ordering. The header
names the schema and algorithm. Each directory and regular file has a
relative path, object type, logical size, UTC modification timestamp
(signed decimal nanoseconds since Unix epoch, encoded as a string),
read-only flag, available Unix mode or Windows attributes, and SHA-256
for files. Directory size is zero and directory digest is null.
The root itself is not an entry. Empty directories are included.

The final record contains file and directory counts, logical byte total
and a SHA-256 of the intervening entry lines (including their LF bytes).
The reader rejects malformed paths, missing parents, duplicate or unordered
entries, truncated manifests, trailing records and inconsistent footers.
The whole manifest digest is separate from the internal footer digest.
The manifest is flushed, synchronized and read back immediately after
creation. On Unix the new manifest is created with mode 0600; on Windows
permissions depend on the destination ACL. A failed write is not reported as successful; a partial output
can remain and must be inspected by the operator.

The manifest is deterministic when the observed population and metadata
are identical. A manifest is a confidential inventory in real deployments:
paths and file fingerprints may disclose information. Do not commit real
manifests or comparison reports to this public repository.

## Limitations and safety boundary

- Use a quiescent, trusted source tree. The scanner checks regular-file
  metadata before/after hashing and repeats inventory metadata checks.
  This is not a filesystem snapshot or a guarantee against malicious
  concurrent renames, replacement or timestamp-preserving writes.
- Symbolic links, Windows reparse points, special files, inaccessible
  objects, non-Unicode names and ambiguous path components are rejected.
  The selected root is resolved first. It does not implement a mount
  allowlist or defend against alternate filesystem aliases; check the
  actual filesystem, share identity and mount before any use.
- Logical sizes count distinct directory entries, not physical allocation.
  Hard links, compression, sparse extents and deduplication are not measured.
- Metadata coverage is limited to observed timestamps, flags and mode.
  ACLs, ownership, ADS, xattrs and filesystem-specific state are not preserved.
  Cross-platform metadata differences are expected. This is not restoration
  assurance or independent technical qualification.
- All entries are kept in memory; file data is hashed in bounded chunks.
  Performance at large real-world scales, long Windows UNC paths and
  unattended network failure handling still require separate testing.
- A manifest footer detects accidental corruption, not an attacker who
  replaces both entries and footer. Use a separately retained digest.
- The utility requires an explicitly supplied output destination; it has
  no remote mount safety guard yet. Never use an unresolved mountpoint for
  the output. No automatic fallback, copy, pruning or repair is implemented.
- Dependency resolution is not yet pinned by a reviewed Cargo.lock.
  A reproducible release and packaged binaries are future work.

## Roadmap

1. Synthetic cross-platform correctness tests and first reviewed build.
2. Large-tree performance, Unicode/path and remote-filesystem fixtures.
3. Explicit destination/mount policy and stable generation identifiers.
4. Integration with independently retained reference manifests.
5. Richer metadata and optional local reporting UI.

No real backup data, addresses, user credentials or internal operational
documents are needed for development or CI.
