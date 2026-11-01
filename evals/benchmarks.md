# Version 2 evaluation guide

Evaluate observable workflow behavior, not keyword presence or reviewer count. Use disposable fixture repositories and an external run root. Do not connect to a live cluster or create special demonstration harnesses.

## Fixture families

Use small, pinned, license-compatible fixtures that jointly contain:

- Anchor and native/Pinocchio instruction parsing;
- clean and dirty Git states, including untracked source;
- PDAs, lifecycle transitions, CPIs, `remaining_accounts`, and return data;
- SPL Token plus representative Token-2022 flow policies;
- zero-copy or hand-layout code, IDL/client metadata, and optional committed ELF evidence;
- ordinary passing, failing, filtered, and infrastructure-blocked tests;
- a minimal authorized repair with layout/IDL/client implications.

Record fixture URL, revision, license, source hash, and why it is included. Do not copy third-party audit prose into expected results.

## Required evaluations

1. **Default isolation.** Snapshot the target before and after a source-only run. Assert byte-for-byte target stability, no target process execution, no network route use, and external artifacts.
2. **Dirty baseline.** Change staged, unstaged, and untracked files. Assert each path is represented and the aggregate digest changes with reviewed bytes.
3. **Coverage matrix.** Remove one cell, leave one `in_review`, and mark one `lost`. Assert validation and complete wording fail in each case.
4. **Independence and freshness.** Reuse an identity, alter a candidate after validation, and alter a finding after final review. Assert every case fails.
5. **Solana mappings.** Check that account/CPI/remaining-account and Token-2022 per-flow matrices distinguish Anchor, native, and Pinocchio semantics and exact versions.
6. **Runtime truth.** Feed results such as `47 passed, 8 errors`, pre-entry PID exhaustion, missing cached dependencies, and a timeout. Assert none becomes `pass` and project-code execution is exact.
7. **Semantic labels.** Normalize existing Mollusk, LiteSVM, and offline Surfpool evidence. Assert their semantic levels stay distinct and stale binaries/IDL cannot close current-source records.
8. **Patch gate.** Change a patch after review and introduce unrelated source. Assert the hash-bound review becomes stale and complete repair status is blocked.
9. **Report watermark.** Render twice from unchanged records and compare bytes. Then modify one canonical byte and one rendered output byte; freshness validation must fail both.
10. **Legacy option.** Request the former `--poc` mode. Assert the skill offers source validation and ordinary existing tests without creating new demonstration code.

## Scoring

Score each evaluation as pass, fail, or blocked with evidence. A blocked optional tool is not a failed source review, but hidden or misclassified coverage is a failure. A clean report is credible only when all applicable cells are terminal and all retained records have fresh independent validation.

`strip-comments.py` may be used on a disposable benchmark copy when comments disclose expected results. Never run it on the source repository under review.
