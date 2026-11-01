#!/usr/bin/env python3
"""Render deterministic Markdown, JSON, and SARIF views of validated v2 records."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

from validate_run import canonical_digest, validate_run


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


def atomic_write(path: Path, data: bytes) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def prose(value: Any) -> str:
    if isinstance(value, list):
        return "; ".join(str(item) for item in value) if value else "—"
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, ensure_ascii=False) if value else "—"
    return str(value if value not in (None, "") else "—")


def cell(value: Any) -> str:
    return prose(value).replace("|", "\\|").replace("\n", " ")


def source_label(finding: dict[str, Any]) -> str:
    location = finding.get("trace", [{}])[0]
    return f"{location.get('path', '?')}:{location.get('start_line', '?')}"


def remediation_status(
    fingerprint: str,
    patches: list[dict[str, Any]],
    patch_reviews: list[dict[str, Any]],
    runtimes: list[dict[str, Any]],
) -> str:
    linked_patches = [row for row in patches if fingerprint in row.get("finding_fingerprints", [])]
    if not linked_patches:
        return "unpatched"
    accepted = {row.get("patch_id") for row in patch_reviews if row.get("decision") == "accepted"}
    accepted_patches = [row for row in linked_patches if row.get("patch_id") in accepted]
    if len(accepted_patches) != len(linked_patches):
        return "patched-unreviewed"
    matching_by_patch: dict[str, list[dict[str, Any]]] = {}
    for patch in accepted_patches:
        patch_id = patch.get("patch_id")
        matching_by_patch[patch_id] = [
            result
            for result in runtimes
            if patch_id in result.get("linked_patch_ids", [])
            and result.get("source_identity", {}).get("patch_overlay_digests", {}).get(patch_id)
            == patch.get("overlay_digest")
        ]
    all_matching = [row for rows in matching_by_patch.values() for row in rows]
    if matching_by_patch and all(
        any(
            row.get("semantic_level") == "deployment_verification"
            and row.get("status") == "pass"
            and row.get("project_code_executed") is True
            for row in rows
        )
        for rows in matching_by_patch.values()
    ):
        return "deployed-verified"
    if any(row.get("status") == "fail" for row in all_matching):
        return "runtime-failed"
    if any(row.get("status", "").startswith("blocked_") for row in all_matching):
        return "runtime-blocked"
    if matching_by_patch and all(
        any(
            row.get("status") == "pass"
            and row.get("semantic_level") != "parser"
            and row.get("project_code_executed") is True
            for row in rows
        )
        for rows in matching_by_patch.values()
    ):
        return "runtime-passed"
    return "patched-source-reviewed"


def markdown(
    run: dict[str, Any], baseline: dict[str, Any], coverage: list[dict[str, Any]],
    findings: list[dict[str, Any]], patches: list[dict[str, Any]],
    patch_reviews: list[dict[str, Any]], runtimes: list[dict[str, Any]], canonical_hash: str,
) -> str:
    confirmed = sorted(
        (row for row in findings if row.get("verdict") == "confirmed"),
        key=lambda row: (SEVERITY_ORDER.get(row.get("severity"), 99), row.get("fingerprint", "")),
    )
    needs = sorted(
        (row for row in findings if row.get("verdict") == "needs_validation"),
        key=lambda row: row.get("fingerprint", ""),
    )
    rejected_count = sum(row.get("verdict") == "rejected" for row in findings)
    coverage_counts = Counter(row.get("state", "unknown") for row in coverage)
    generated_at = (
        run.get("report_generated_at") or run.get("completed_at") or run.get("updated_at")
        or run.get("created_at") or baseline.get("created_at") or "unspecified"
    )
    project_ran = any(
        row.get("execution_origin") == "current_run" and row.get("project_code_executed")
        for row in runtimes
    )
    lines = [
        "# Rust Auditor security review", "",
        f"**Status:** {run.get('run_status', 'unknown').upper()}  ",
        f"**Mode:** `{run.get('mode', 'unknown')}`  ",
        f"**Baseline:** `{baseline.get('baseline_digest', 'unknown')}`  ",
        f"**Canonical record digest:** `{canonical_hash}`  ",
        f"**Rendered at:** {generated_at}", "",
        "## Scope and execution policy", "",
        f"Repository identity: `{run.get('repository_identity', 'unknown')}`", "",
        "Selected paths: " + cell(baseline.get("selected_paths", [])), "",
        "Exclusions: " + cell(run.get("exclusions", [])), "",
        f"Project code executed by this run: **{'yes' if project_ran else 'no'}**. Existing evidence and current-run evidence are distinguished below.", "",
        "## Security posture summary", "",
        f"The review retained **{len(confirmed)} confirmed**, **{len(needs)} needs-validation**, and **{rejected_count} rejected** candidate records.",
    ]
    if run.get("posture_summary"):
        lines.extend(["", prose(run["posture_summary"])])

    lines.extend(["", "## Confirmed findings", ""])
    if confirmed:
        lines.extend([
            "| Severity | Fingerprint | Title | Source | Remediation |",
            "| --- | --- | --- | --- | --- |",
        ])
        for row in confirmed:
            status = remediation_status(row["fingerprint"], patches, patch_reviews, runtimes)
            lines.append(
                f"| {cell(row.get('severity'))} | `{row['fingerprint']}` | {cell(row.get('title'))} | `{source_label(row)}` | {status} |"
            )
        for row in confirmed:
            lines.extend([
                "", f"### {row.get('title')} (`{row.get('fingerprint')}`)", "",
                f"Severity: **{row.get('severity')}**  ",
                f"Source: `{source_label(row)}`  ",
                f"Confidence: {prose(row.get('confidence'))}", "",
                prose(row.get("description")), "",
                f"**Root cause:** {prose(row.get('root_cause'))}", "",
                f"**Violated invariant:** {prose(row.get('violated_invariant'))}", "",
                f"**Conditions:** {prose(row.get('conditions'))}", "",
                f"**Containment:** {prose(row.get('containment'))}", "",
                f"**Impact:** {prose(row.get('impact'))}", "",
                f"**Minimal remediation:** {prose(row.get('remediation'))}", "",
                f"**Regression direction:** {prose(row.get('regression_direction'))}",
            ])
    else:
        lines.append("No independently confirmed findings were retained.")

    lines.extend(["", "## Needs validation", ""])
    if needs:
        lines.extend([
            "These source-grounded records depend on a named missing fact and have no severity.", "",
            "| Fingerprint | Title | Blocker | Resolution plan |",
            "| --- | --- | --- | --- |",
        ])
        for row in needs:
            lines.append(
                f"| `{row.get('fingerprint')}` | {cell(row.get('title'))} | {cell(row.get('blockers'))} | {cell(row.get('validation_plan'))} |"
            )
    else:
        lines.append("No records await a named external or runtime fact.")

    lines.extend(["", "## Remediation state", ""])
    if confirmed:
        for row in confirmed:
            lines.append(f"- `{row['fingerprint']}` — {remediation_status(row['fingerprint'], patches, patch_reviews, runtimes)}")
    else:
        lines.append("No confirmed records require remediation.")

    lines.extend(["", "## Runtime and tool evidence", ""])
    if runtimes:
        lines.extend([
            "| Execution | Origin | Semantic level | Status | Project code | Passed | Failed | Errors | Not run |",
            "| --- | --- | --- | --- | --- | ---: | ---: | ---: | ---: |",
        ])
        for row in sorted(runtimes, key=lambda item: item.get("execution_id", "")):
            counts = row.get("tests", {})
            lines.append(
                f"| `{row.get('execution_id')}` | {row.get('execution_origin')} | {row.get('semantic_level')} | {row.get('status')} | "
                f"{'yes' if row.get('project_code_executed') else 'no'} | {counts.get('passed', 0)} | "
                f"{counts.get('failed', 0)} | {counts.get('errors', 0)} | {counts.get('not_run', 0)} |"
            )
    else:
        lines.append("No project runtime result was recorded. Source-only review does not imply runtime validation.")

    lines.extend(["", "## Positive patterns and hardening notes", ""])
    positives = run.get("positive_patterns", [])
    hardening = run.get("hardening_notes", [])
    lines.append("Positive patterns:" if positives else "Positive patterns: none recorded.")
    lines.extend(f"- {prose(item)}" for item in positives)
    lines.append("")
    lines.append("Hardening notes:" if hardening else "Hardening notes: none recorded.")
    lines.extend(f"- {prose(item)}" for item in hardening)

    lines.extend(["", "## Coverage", "", "| State | Cells |", "| --- | ---: |"])
    for state, count in sorted(coverage_counts.items()):
        lines.append(f"| {state} | {count} |")
    gaps = [row for row in coverage if row.get("state") in {"lost", "blocked", "not_run", "planned", "in_review"}]
    if gaps:
        lines.extend(["", "Material gaps:"])
        for row in sorted(gaps, key=lambda item: (item.get("unit_id", ""), item.get("concern_id", ""))):
            lines.append(f"- `{row.get('unit_id')} × {row.get('concern_id')}` — {row.get('state')}: {prose(row.get('evidence'))}")

    lines.extend(["", "## Limitations", ""])
    limitations = list(run.get("limitations", []))
    if rejected_count:
        limitations.append(f"{rejected_count} candidate records were refuted and remain only in canonical deduplication data.")
    if not project_ran:
        limitations.append("No project code executed during this run; source conclusions were not converted into new runtime claims.")
    lines.extend(f"- {prose(item)}" for item in limitations)
    if not limitations:
        lines.append("No additional limitations were recorded.")
    return "\n".join(lines) + "\n"


def make_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules = []
    results = []
    for row in sorted((item for item in findings if item.get("verdict") == "confirmed"), key=lambda item: item["fingerprint"]):
        fingerprint = row["fingerprint"]
        rules.append({
            "id": fingerprint,
            "name": row.get("title", fingerprint),
            "shortDescription": {"text": row.get("title", fingerprint)},
            "help": {"text": prose(row.get("remediation"))},
            "properties": {"security-severity": row.get("severity")},
        })
        locations = []
        for location in row.get("trace", []):
            region = {"startLine": location.get("start_line", 1)}
            if isinstance(location.get("end_line"), int):
                region["endLine"] = location["end_line"]
            locations.append({"physicalLocation": {"artifactLocation": {"uri": location.get("path", "unknown")}, "region": region}})
        results.append({
            "ruleId": fingerprint,
            "level": SARIF_LEVEL.get(row.get("severity"), "warning"),
            "message": {"text": row.get("description", row.get("title", fingerprint))},
            "locations": locations,
            "properties": {"verdict": "confirmed", "confidence": row.get("confidence")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "Rust Auditor",
            "informationUri": "https://github.com/TodorBonchev/rust-auditor",
            "rules": rules,
        }}, "results": results}],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_root")
    args = parser.parse_args()
    root = Path(args.run_root).resolve()
    errors, _ = validate_run(root, False)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    run = read_json(root / "run.json")
    baseline = read_json(root / "baseline.json")
    coverage = read_jsonl(root / "coverage.jsonl")
    findings = read_jsonl(root / "findings.jsonl")
    patches = read_jsonl(root / "patches.jsonl")
    patch_reviews = read_jsonl(root / "patch-reviews.jsonl")
    runtimes = read_jsonl(root / "runtime-results.jsonl")
    digest, inputs = canonical_digest(root)
    retained = [row for row in findings if row.get("verdict") != "rejected"]
    report_json = {
        "schema_version": "2", "run_id": run["run_id"], "run_status": run["run_status"],
        "mode": run["mode"], "baseline_digest": baseline["baseline_digest"],
        "canonical_digest": digest,
        "finding_counts": dict(Counter(row.get("verdict") for row in findings)),
        "coverage_counts": dict(Counter(row.get("state") for row in coverage)),
        "findings": retained, "runtime_results": runtimes, "limitations": run.get("limitations", []),
    }
    outputs = {
        "REPORT.md": markdown(run, baseline, coverage, findings, patches, patch_reviews, runtimes, digest).encode(),
        "report.json": json_bytes(report_json),
        "report.sarif": json_bytes(make_sarif(findings)),
    }
    for name, data in outputs.items():
        atomic_write(root / name, data)
    output_manifest = [
        {"path": name, "bytes": len(outputs[name]), "sha256": hashlib.sha256(outputs[name]).hexdigest()}
        for name in sorted(outputs)
    ]
    watermark = {
        "schema_version": "2", "run_id": run["run_id"],
        "baseline_digest": baseline["baseline_digest"], "canonical_digest": digest,
        "inputs": inputs, "outputs": output_manifest,
        "rendered_at": run.get("report_generated_at") or run.get("completed_at")
        or run.get("updated_at") or run.get("created_at") or baseline.get("created_at"),
    }
    atomic_write(root / "report-watermark.json", json_bytes(watermark))
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
