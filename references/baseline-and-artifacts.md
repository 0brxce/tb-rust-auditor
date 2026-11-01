# Baseline and artifact contract

## External run root

The run root must not be inside the target repository, a dependency cache, a toolchain directory, or another run's tree. Resolve and record both paths before creating files. Reject equal paths and either path nested under the other.

The parent is the only writer of shared canonical artifacts. Each delegated role receives a unique lowercase directory below `agents/` and writes only its own `scratch/`. Runtime-produced files remain untrusted.

Suggested layout:

```text
run.json
baseline.json
capabilities.json
source-units.jsonl
account-map.md
cpi-map.jsonl
token-policy.jsonl
coverage.jsonl
coverage-reviews.jsonl
candidates.jsonl
candidate-validations.jsonl
final-record-reviews.jsonl
findings.jsonl
patches.jsonl
patch-reviews.jsonl
runtime-results.jsonl
tool-runs/
agents/<id>/scratch/
REPORT.md
report.json
report.sarif
report-watermark.json
```

## Baseline identity

`baseline.json` records:

- schema version and generation time;
- resolved target root and repository identity;
- full HEAD commit and tree when available;
- branch/detached state and remotes without credentials;
- staged, unstaged, and untracked path sets;
- submodule commits;
- selected paths, exclusions, and reasons;
- per-file size and SHA-256;
- clone-location-independent source digest over selected paths, file bytes/modes, symlinks and Gitlinks;
- separate provenance digest over local path, revision/branch/remotes and dirty-state classification;
- manifests, lockfiles, IDLs, generated clients, build recipes, committed binaries and their hashes.

Use `scripts/baseline_snapshot.py`. It opens each path component and final file with descriptor-based no-follow checks, rejects hard links, and verifies identity/size/timestamps after reading. Symlinks are recorded with link text and are not followed. Reject selected paths that escape the target. Skip `.git`, build outputs, dependency caches, prior audit outputs, sockets, devices, and files above the configured bound. The immutable output is created exclusively and never overwritten.

`baseline_digest` binds selected source bytes and source-relevant metadata, so identical scoped bytes in another checkout have the same value. `provenance_digest` binds checkout-local Git/path context and therefore may differ. Finding fingerprints combine the stable repository identity with `baseline_digest`; they never use the absolute target path or remote configuration.

## Dirty worktrees and repairs

A dirty worktree is not equivalent to HEAD. The baseline digest binds the exact reviewed bytes. Record staged, unstaged, and untracked content separately.

After repairs:

- retain the original baseline unchanged;
- create `patches.jsonl` entries with baseline digest, diff hash, changed paths, finding fingerprints, fixer identity, and patch-review status;
- create a new overlay manifest for changed/untracked bytes;
- bind runtime checks to that overlay digest;
- never overwrite a baseline source location or finding because it was fixed.

## Canonical record envelope

Every JSON/JSONL record includes:

- `schema_version`;
- `run_id`;
- `baseline_digest`;
- `producer_role` and `producer_id`;
- `created_at`;
- stable record identifier;
- relevant source-unit/finding IDs;
- content or evidence hashes where applicable.

Do not repair malformed delegated JSON in place. Reassign once; otherwise record lost coverage.

The schemas in `schemas/` document core single-record shapes. `scripts/validate_run.py` is authoritative for cross-file coverage, identity, independence, hash-binding, runtime, patch-review, and report-freshness invariants.

## Artifact promotion

After a sandboxed process exits, trusted parent-side code may promote only predeclared scratch-relative regular files:

1. reject absolute, empty, dot, dot-dot, and symlinked components;
2. walk from retained directory descriptors without following links;
3. require a regular file, link count one, and declared size limits;
4. read exactly that size, recheck identity and size, and reject changes;
5. create the destination exclusively under the retained artifact descriptor;
6. never recursively copy, glob, extract archives, or promote links, FIFOs, sockets, devices, directories, hard-linked files, or changing files.

If these controls are unavailable, keep the result blocked.

## Freshness

The report watermark is a digest of the canonical input files and their byte lengths. Rendering writes `report-watermark.json`. Any later canonical-record change makes the report stale. Regenerate it or display a prominent stale banner; never silently publish old prose.
