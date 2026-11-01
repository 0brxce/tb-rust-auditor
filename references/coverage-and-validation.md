# Coverage and independent validation

## Source units

A unit is the smallest review packet that keeps a real behavior understandable: normally one entrypoint/instruction plus its account parser, state, helpers, CPIs, token operations, IDL/client declarations, and relevant lifecycle/release artifacts.

`source-units.jsonl` fields:

- `unit_id`, `program`, `entrypoint`, `framework`, `framework_version`;
- `paths`, `source_hashes`, `related_units`;
- structured account/state/CPI/remaining-account/token/IDL-client/release context;
- exclusions and rationale.

## Coverage cells

Each `coverage.jsonl` row binds one `unit_id` to one `concern_id`. Required fields:

- state: `planned|in_review|clean_reviewed|candidate|validated|lost|not_run|blocked|not_applicable`;
- assignment owner and reviewer attempts;
- reviewed paths and source hashes;
- candidate fingerprints;
- blocker or not-applicable rationale;
- method: `source|existing_ci|sandboxed_runtime|tool_lead`;
- evidence path and hash when present.

Only source-aware review can set `clean_reviewed`. Tool output may add a candidate but cannot clear a cell.
The parent creates exactly one row for every source unit × declared `run.json.concern_ids` pair. Use `not_applicable` with a source-grounded rationale instead of omitting a cell. Reviewed cells include method, reviewed paths and baseline hashes, and every reviewer attempt. A lost cell records the original unsuccessful attempt plus one smaller fresh reassignment.

## Candidate producer

Return one JSON object per candidate with:

- fingerprint input components and proposed normalized defect class;
- source unit and concern IDs;
- entrypoint-to-result trace with exact paths/lines/source hashes;
- strongest visible guards;
- violated invariant, affected principal/resource, concrete result;
- conditions, containment, comparable safe baseline;
- evidence provenance;
- proposed minimal fix direction;
- uncertainties.

Do not assign final severity.

### Stable fingerprint

The candidate includes `fingerprint_basis` with exactly the stable repository identity, baseline digest, primary repository-relative path, primary start line, and normalized defect class. Trim repository identity; require the path's exact canonical POSIX spelling with no dot segments; lowercase the defect class, replace each non-alphanumeric run with one hyphen, and trim outer hyphens. The primary path and line must be a trace location. Compute `ra2-` plus the first 32 hexadecimal characters of SHA-256 over the sorted compact JSON object containing those five canonical keys. Use `scripts/make_fingerprint.py` rather than reimplementing it. Validators bind their record to the canonical candidate SHA-256; final reviewers bind to the canonical finding-record SHA-256.

## Candidate validator

The validator did not produce the candidate and must not see another validator's conclusion.

1. Re-read every current source location and confirm the baseline digest.
2. Verify the entry interface, propagation, sink/result and all visible guards.
3. Reconstruct framework/runtime containment without assuming client behavior.
4. Decide:
   - `confirmed`: complete source path and concrete result established;
   - `needs_validation`: exact external/runtime fact remains decisive;
   - `rejected`: source, a guard, prerequisites, or impact refutes the claim.
5. Preserve the same fingerprint for the same root cause. A different root cause returns a new candidate, not a silent rewrite.

## Final-record reviewer

A different reviewer checks:

- root-cause deduplication and fingerprint stability;
- exact trace/evidence paths and source hashes;
- guards, assumptions and containment;
- affected resource and demonstrated impact;
- likelihood, impact, overall severity and confidence separation;
- minimal fix and regression direction;
- validation plan for unresolved external facts.

Only `confirmed` records receive severity. A final-review replacement is not accepted until the replacement receives a new hash-bound `verified` review. A replacement that materially strengthens the result, impact, severity, trace, or root cause also needs another fresh validator.

## Coverage critics

After every review wave, a fresh critic receives the source-unit map, coverage matrix, candidates and explicit gaps. It asks:

- Is every in-scope entrypoint represented?
- Are helpers, admin/deploy paths, clients/IDL and build/release surfaces linked?
- Does each applicable concern have a real disposition?
- Did any refusal, malformed result, or tool failure get counted as clean?
- Did a candidate consume the cell without adjacent-flow review?
- Are Token-2022 and CPI/remaining-account variants split where semantics differ?
- Are prior-run records revalidated against current bytes?

Schedule only the missing cells. Stop after a clean critic or record exact budget/tool/scope limits. Completion is a property of cells, not reviewer count.

Each critic writes `coverage-reviews.jsonl` with hashes of the current source-unit, coverage and candidate record arrays, an independent producer identity, `stop`, and concrete gaps. A complete run requires a current hash-bound `stop: true` record with no gaps; old critic waves remain useful history but cannot close changed records.

## Severity anchors

- `critical`: unauthenticated arbitrary asset/account takeover or comparable protocol-wide compromise.
- `high`: full defeat of an explicit control with serious cross-principal consequences.
- `medium`: real boundary/invariant violation with limited blast radius or uncommon conditions.
- `low`: concrete limited-impact defect or narrow denial/misbehavior.
- `informational`: confirmed minimal-impact prerequisite or operational correctness observation.

Overall severity cannot exceed demonstrated impact. A correctness defect can be confirmed without an adversarial actor when normal inputs deterministically violate the documented invariant.
