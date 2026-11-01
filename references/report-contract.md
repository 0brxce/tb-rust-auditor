# Report and canonical-record contract

## Canonical files

The source of truth is:

- `run.json`, `baseline.json`, `source-units.jsonl`, `cpi-map.jsonl`, `token-policy.jsonl`;
- `coverage.jsonl`, `coverage-reviews.jsonl`, `candidates.jsonl`;
- `candidate-validations.jsonl`, `final-record-reviews.jsonl`;
- `findings.jsonl`;
- optional `patches.jsonl`, `patch-reviews.jsonl`, `runtime-results.jsonl`.

`REPORT.md`, `report.json`, and `report.sarif` are deterministic views.

## Finding branches

Common fields:

- schema/run/baseline provenance;
- fingerprint, title, description;
- source unit, concern IDs, trace and evidence;
- affected boundary/resource and confidence;
- candidate validator and final-record reviewer identities.

`confirmed` adds root cause, violated/intended invariant, conditions, containment, impact, severity, minimal remediation and regression direction.

`needs_validation` adds claimed root cause, exact blockers and at least one bounded local or owner-observed resolution plan. It has no severity and is not called a vulnerability.

`rejected` adds the refuting guard/fact and reason. It is retained for deduplication but is not printed as a finding.

## Report sections

1. Status watermark: run status, profile/mode, baseline digest, report freshness and generation time.
2. Scope and execution policy: selected paths, exclusions, prior evidence and whether project code ran.
3. Security posture summary proportional to evidence.
4. Confirmed table and detailed records.
5. Separate needs-validation table and resolution plans.
6. Remediation table: unpatched, patched-unreviewed, patched-source-reviewed, runtime-passed, runtime-failed, runtime-blocked, deployed-verified.
7. Runtime/tool evidence with exact semantic levels and counts.
8. Hardening notes and positive patterns.
9. Coverage state counts and material lost/blocked/not-run cells.
10. Tool, sandbox, budget and scope limitations.

Do not present rejected records as findings. Do not hide partial/error test counts in prose.

## Freshness watermark

`scripts/render_report.py` hashes canonical inputs and writes `report-watermark.json`. `scripts/validate_run.py --require-fresh-report` recomputes the digest.

If canonical records change after rendering:

- regenerate the report, or
- mark it stale prominently and block publish/complete claims.

## Completion

`complete` means all in-scope applicable coverage cells are terminal, every candidate has an independent disposition, retained records have final review, configured patch/runtime gates have truthful terminal results, and report inputs validate.

A source-only run can be complete with `needs_validation` or optional runtime blockers when those are explicit and no candidate is awaiting independent disposition. A run cannot be complete with blocked/lost/not-run source coverage, `planned`, `in_review`, unvalidated candidates, missing final reviews, a stale coverage-critic stop, or a stale report.

## Language

Use direct technical language:

- state the actor or normal caller, source condition and concrete result;
- separate observed facts from assumptions;
- avoid metaphor, hype and speculative severity;
- keep identifiers and code exact;
- recommend the smallest source change that enforces the invariant.
