#!/usr/bin/env python3
"""Validate Rust Auditor v2 canonical artifacts without third-party packages."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any


MODES = {"source-only", "validate", "repair", "ci-evidence", "fuzz", "deployment-verify"}
RUN_STATUSES = {"in_progress", "incomplete", "complete", "cancelled"}
COVERAGE_STATES = {
    "planned", "in_review", "clean_reviewed", "candidate", "validated",
    "lost", "not_run", "blocked", "not_applicable",
}
COMPLETE_COVERAGE_STATES = {"clean_reviewed", "validated", "not_applicable"}
REQUIRED_CONCERNS = {
    "account-boundaries",
    "pda-lifecycle",
    "cpi-boundaries",
    "remaining-accounts",
    "data-layout",
    "arithmetic",
    "token-policy",
    "state-lifecycle",
    "economic-invariants",
    "governance-release",
}
VERDICTS = {"confirmed", "needs_validation", "rejected"}
SEVERITIES = {"critical", "high", "medium", "low", "informational"}
RUNTIME_STATUSES = {
    "pass", "fail", "blocked_pre_entry", "blocked_dependency", "blocked_toolchain",
    "blocked_fixture", "blocked_environment", "timeout", "cancelled", "infrastructure_error",
}
SEMANTIC_LEVELS = {
    "parser", "native_unit", "instruction_harness", "emulator_transaction",
    "local_integration", "fuzz", "deployment_verification",
}
FRAMEWORKS = {"anchor", "native", "pinocchio", "steel", "mixed", "unknown"}
COVERAGE_METHODS = {"source", "existing_ci", "sandboxed_runtime", "tool_lead"}
REVIEW_ATTEMPT_STATUSES = {"completed", "refused", "aborted", "timeout", "malformed"}
TEST_COUNT_KEYS = {
    "discovered", "started", "passed", "failed", "errors", "skipped", "filtered", "not_run",
}
RESOURCE_LIMIT_KEYS = {
    "wall_seconds",
    "cpu_seconds",
    "memory_bytes",
    "pids",
    "file_size_bytes",
    "file_descriptors",
    "disk_bytes",
}
CANONICAL = [
    "run.json", "baseline.json", "source-units.jsonl", "cpi-map.jsonl", "token-policy.jsonl",
    "coverage.jsonl", "candidates.jsonl",
    "coverage-reviews.jsonl", "candidate-validations.jsonl", "final-record-reviews.jsonl", "findings.jsonl",
    "patches.jsonl", "patch-reviews.jsonl", "runtime-results.jsonl",
]
BASELINE_SOURCE_FIELDS = [
    "selected_paths", "excluded_directories", "max_file_bytes", "gitlinks", "files",
]
BASELINE_PROVENANCE_FIELDS = [
    "target", "head", "tree", "branch", "status_porcelain_v2", "submodules", "remotes",
    "staged_paths", "unstaged_paths", "untracked_paths", "artifact_inventory",
    *BASELINE_SOURCE_FIELDS, "baseline_digest",
]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
FINGERPRINT_RE = re.compile(r"^ra2-[0-9a-f]{32}$")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def object_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def canonical_fingerprint_basis(basis: dict[str, Any]) -> dict[str, Any]:
    raw_path = str(basis.get("primary_path", ""))
    normalized_class = re.sub(
        r"[^a-z0-9]+", "-", str(basis.get("defect_class", "")).strip().lower()
    ).strip("-")
    return {
        "repository_identity": str(basis.get("repository_identity", "")).strip(),
        "baseline_digest": str(basis.get("baseline_digest", "")).strip().lower(),
        "primary_path": PurePosixPath(raw_path).as_posix(),
        "primary_start_line": basis.get("primary_start_line"),
        "defect_class": normalized_class,
    }


def fingerprint_for_basis(basis: dict[str, Any]) -> str:
    material = canonical_fingerprint_basis(basis)
    return "ra2-" + hashlib.sha256(canonical_bytes(material)).hexdigest()[:32]


def canonical_digest(root: Path) -> tuple[str, list[dict[str, Any]]]:
    digest = hashlib.sha256()
    inputs = []
    for name in CANONICAL:
        path = root / name
        if not regular_file(path):
            continue
        data = path.read_bytes()
        file_digest = hashlib.sha256(data).hexdigest()
        inputs.append({"path": name, "bytes": len(data), "sha256": file_digest})
        digest.update(name.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    return digest.hexdigest(), inputs


def regular_file(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1


def load_json(path: Path, errors: list[str], required: bool = True) -> dict[str, Any]:
    if not regular_file(path):
        if required:
            errors.append(f"missing or unsafe non-regular {path.name}")
        elif path.exists() or path.is_symlink():
            errors.append(f"unsafe non-regular {path.name}")
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{path.name}: invalid JSON: {exc}")
        return {}
    if not isinstance(value, dict):
        errors.append(f"{path.name}: top level is not an object")
        return {}
    return value


def load_jsonl(path: Path, errors: list[str], required: bool = False) -> list[dict[str, Any]]:
    if not regular_file(path):
        if required:
            errors.append(f"missing or unsafe non-regular {path.name}")
        elif path.exists() or path.is_symlink():
            errors.append(f"unsafe non-regular {path.name}")
        return []
    records = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except Exception as exc:
            errors.append(f"{path.name}:{line_no}: invalid JSON: {exc}")
            continue
        if not isinstance(value, dict):
            errors.append(f"{path.name}:{line_no}: record is not an object")
            continue
        value["__line__"] = line_no
        records.append(value)
    return records


def record_without_line(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "__line__"}


def records_sha256(records: list[dict[str, Any]]) -> str:
    return object_sha256([record_without_line(record) for record in records])


def require(record: dict[str, Any], keys: list[str], label: str, errors: list[str]) -> None:
    for key in keys:
        if key not in record or record[key] in (None, "", []):
            errors.append(f"{label}: missing {key}")


def valid_sha(value: Any) -> bool:
    return isinstance(value, str) and SHA256_RE.fullmatch(value) is not None


def valid_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    path = PurePosixPath(value)
    return (
        value == path.as_posix()
        and not path.is_absolute()
        and all(part not in {"", ".", ".."} for part in path.parts)
    )


def valid_timestamp(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def validate_envelope(
    record: dict[str, Any], label: str, run: dict[str, Any], baseline: dict[str, Any], errors: list[str]
) -> None:
    require(
        record,
        ["schema_version", "run_id", "baseline_digest", "producer_role", "producer_id", "created_at"],
        label,
        errors,
    )
    if str(record.get("schema_version")) != "2":
        errors.append(f"{label}: schema_version must be 2")
    if record.get("run_id") != run.get("run_id"):
        errors.append(f"{label}: run_id mismatch")
    if record.get("baseline_digest") != baseline.get("baseline_digest"):
        errors.append(f"{label}: baseline_digest mismatch")
    if record.get("created_at") and not valid_timestamp(record.get("created_at")):
        errors.append(f"{label}: created_at is not an ISO-8601 timestamp")


def validate_trace(
    trace: Any, label: str, baseline_files: dict[str, dict[str, Any]], errors: list[str]
) -> None:
    if not isinstance(trace, list) or not trace:
        errors.append(f"{label}: trace must be a non-empty list")
        return
    for index, location in enumerate(trace, 1):
        item = f"{label}.trace[{index}]"
        if not isinstance(location, dict):
            errors.append(f"{item}: must be an object")
            continue
        require(location, ["path", "start_line", "source_sha256", "evidence"], item, errors)
        path = location.get("path")
        if not valid_relative_path(path):
            errors.append(f"{item}: invalid repository-relative path")
            continue
        if not isinstance(location.get("start_line"), int) or location.get("start_line", 0) < 1:
            errors.append(f"{item}: start_line must be a positive integer")
        baseline_file = baseline_files.get(path)
        if not baseline_file:
            errors.append(f"{item}: path is absent from baseline")
        elif location.get("source_sha256") != baseline_file.get("sha256"):
            errors.append(f"{item}: source_sha256 does not match baseline")


def validate_baseline(baseline: dict[str, Any], errors: list[str]) -> dict[str, dict[str, Any]]:
    require(
        baseline,
        ["schema_version", "baseline_digest", "provenance_digest", "target", "files"],
        "baseline.json",
        errors,
    )
    if str(baseline.get("schema_version")) != "2":
        errors.append("baseline.json: schema_version must be 2")
    missing = [key for key in BASELINE_PROVENANCE_FIELDS if key not in baseline]
    if missing:
        errors.append("baseline.json: missing identity fields: " + ", ".join(missing))
    else:
        source_identity = {key: baseline[key] for key in BASELINE_SOURCE_FIELDS}
        if object_sha256(source_identity) != baseline.get("baseline_digest"):
            errors.append("baseline.json: baseline_digest does not match source payload")
        provenance = {key: baseline[key] for key in BASELINE_PROVENANCE_FIELDS}
        if object_sha256(provenance) != baseline.get("provenance_digest"):
            errors.append("baseline.json: provenance_digest does not match provenance payload")
    files: dict[str, dict[str, Any]] = {}
    file_rows = baseline.get("files", [])
    if not isinstance(file_rows, list):
        errors.append("baseline.json: files must be a list")
        file_rows = []
    if [row.get("path") for row in file_rows if isinstance(row, dict)] != sorted(
        row.get("path") for row in file_rows if isinstance(row, dict)
    ):
        errors.append("baseline.json: files are not path-sorted")
    for index, record in enumerate(file_rows, 1):
        label = f"baseline.json.files[{index}]"
        if not isinstance(record, dict):
            errors.append(f"{label}: must be an object")
            continue
        path = record.get("path")
        if not valid_relative_path(path):
            errors.append(f"{label}: invalid path")
            continue
        if path in files:
            errors.append(f"{label}: duplicate path {path}")
        files[path] = record
        if record.get("kind") == "file":
            require(record, ["mode", "size", "sha256"], label, errors)
            if not valid_sha(record.get("sha256")):
                errors.append(f"{label}: file has invalid sha256")
            if not isinstance(record.get("size"), int) or record.get("size", -1) < 0:
                errors.append(f"{label}: invalid size")
            if not isinstance(record.get("mode"), int) or record.get("mode", -1) < 0:
                errors.append(f"{label}: invalid mode")
        elif record.get("kind") == "symlink" and "link_target" not in record:
            errors.append(f"{label}: symlink missing link_target")
        elif record.get("kind") not in {"file", "symlink"}:
            errors.append(f"{label}: invalid kind")
    return files


def validate_run(root: Path, require_fresh_report: bool = False) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    if not root.is_dir():
        return [f"run root is not a directory: {root}"], {}

    run = load_json(root / "run.json", errors)
    baseline = load_json(root / "baseline.json", errors)
    require(
        run,
        ["schema_version", "run_id", "created_at", "mode", "run_status", "repository_identity",
         "baseline_digest", "skill_version", "concern_ids", "authorization"],
        "run.json",
        errors,
    )
    if str(run.get("schema_version")) != "2":
        errors.append("run.json: schema_version must be 2")
    if run.get("created_at") and not valid_timestamp(run.get("created_at")):
        errors.append("run.json: created_at is not an ISO-8601 timestamp")
    if run.get("mode") not in MODES:
        errors.append(f"run.json: invalid mode {run.get('mode')!r}")
    if run.get("run_status") not in RUN_STATUSES:
        errors.append(f"run.json: invalid run_status {run.get('run_status')!r}")
    if not isinstance(run.get("repository_identity"), str) or run.get("repository_identity") != run.get("repository_identity", "").strip():
        errors.append("run.json: repository_identity must be a non-empty trimmed string")
    authorization = run.get("authorization")
    authorization_keys = {"target_writes", "project_execution", "network", "fuzz", "deployment"}
    if not isinstance(authorization, dict):
        errors.append("run.json: authorization must be an object")
        authorization = {}
    for key in authorization_keys:
        if not isinstance(authorization.get(key), bool):
            errors.append(f"run.json: authorization.{key} must be boolean")
    mode = run.get("mode")
    if mode in {"source-only", "ci-evidence"} and any(authorization.get(key) for key in authorization_keys):
        errors.append(f"run.json: {mode} mode cannot authorize mutation, execution, network, fuzz, or deployment")
    if mode == "validate" and (
        authorization.get("project_execution") is not True
        or any(authorization.get(key) for key in ("target_writes", "network", "fuzz", "deployment"))
    ):
        errors.append("run.json: validate mode requires only project_execution authorization")
    if mode == "repair" and (
        authorization.get("target_writes") is not True
        or any(authorization.get(key) for key in ("network", "fuzz", "deployment"))
    ):
        errors.append("run.json: repair mode requires target_writes and forbids network/fuzz/deployment authorization")
    if mode == "fuzz" and (
        authorization.get("fuzz") is not True
        or authorization.get("project_execution") is not True
        or any(authorization.get(key) for key in ("target_writes", "network", "deployment"))
    ):
        errors.append("run.json: fuzz mode requires offline fuzz and project_execution authorization only")
    if mode == "deployment-verify" and (
        authorization.get("deployment") is not True
        or authorization.get("network") is not True
        or any(authorization.get(key) for key in ("target_writes", "fuzz"))
    ):
        errors.append("run.json: deployment-verify requires explicit deployment and network authorization")
    for field in ("required_patch_ids", "required_execution_ids"):
        values = run.get(field, [])
        if not isinstance(values, list) or any(not isinstance(value, str) or not value for value in values):
            errors.append(f"run.json: {field} must be a string list")
        elif len(values) != len(set(values)):
            errors.append(f"run.json: {field} contains duplicates")
    concerns = run.get("concern_ids")
    if not isinstance(concerns, list) or not concerns or any(not isinstance(x, str) or not x for x in concerns):
        errors.append("run.json: concern_ids must be a non-empty string list")
        concerns = []
    elif len(concerns) != len(set(concerns)):
        errors.append("run.json: concern_ids contains duplicates")
    missing_concerns = REQUIRED_CONCERNS - set(concerns)
    if missing_concerns:
        errors.append("run.json: missing required concern_ids: " + ", ".join(sorted(missing_concerns)))
    baseline_files = validate_baseline(baseline, errors)
    if run.get("baseline_digest") != baseline.get("baseline_digest"):
        errors.append("run/baseline digest mismatch")

    units = load_jsonl(root / "source-units.jsonl", errors, required=True)
    cpi_map = load_jsonl(root / "cpi-map.jsonl", errors)
    token_policy = load_jsonl(root / "token-policy.jsonl", errors)
    coverage = load_jsonl(root / "coverage.jsonl", errors, required=True)
    candidates = load_jsonl(root / "candidates.jsonl", errors)
    coverage_reviews = load_jsonl(root / "coverage-reviews.jsonl", errors)
    validations = load_jsonl(root / "candidate-validations.jsonl", errors)
    reviews = load_jsonl(root / "final-record-reviews.jsonl", errors)
    findings = load_jsonl(root / "findings.jsonl", errors, required=True)
    patches = load_jsonl(root / "patches.jsonl", errors)
    patch_reviews = load_jsonl(root / "patch-reviews.jsonl", errors)
    runtimes = load_jsonl(root / "runtime-results.jsonl", errors)

    if not units:
        errors.append("source-units.jsonl: audit scope must contain at least one source unit")

    unit_by_id: dict[str, dict[str, Any]] = {}
    for row in units:
        label = f"source-units.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(
            row,
            ["unit_id", "program", "entrypoint", "framework", "framework_version", "paths", "source_hashes", "context"],
            label,
            errors,
        )
        unit_id = row.get("unit_id")
        if unit_id in unit_by_id:
            errors.append(f"{label}: duplicate unit_id {unit_id}")
        unit_by_id[unit_id] = row
        if row.get("framework") not in FRAMEWORKS:
            errors.append(f"{label}: invalid framework {row.get('framework')!r}")
        if row.get("framework_version") == "unknown" and not row.get("framework_version_blocker"):
            errors.append(f"{label}: unknown framework version requires framework_version_blocker")
        context = row.get("context")
        if not isinstance(context, dict):
            errors.append(f"{label}: context must be an object")
        else:
            for key in ("accounts", "state", "cpis", "remaining_accounts", "tokens", "idl_clients", "release"):
                if key not in context or not isinstance(context[key], list):
                    errors.append(f"{label}: context.{key} must be a list")
        paths = row.get("paths")
        hashes = row.get("source_hashes")
        if not isinstance(paths, list) or not paths:
            errors.append(f"{label}: paths must be a non-empty list")
            paths = []
        if not isinstance(hashes, dict):
            errors.append(f"{label}: source_hashes must be an object")
            hashes = {}
        for path in paths:
            if not valid_relative_path(path) or path not in baseline_files:
                errors.append(f"{label}: path absent/invalid in baseline: {path!r}")
                continue
            if hashes.get(path) != baseline_files[path].get("sha256"):
                errors.append(f"{label}: source hash mismatch for {path}")

    cpi_by_id: dict[str, dict[str, Any]] = {}
    for row in cpi_map:
        label = f"cpi-map.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["map_id", "unit_id", "kind", "trace"], label, errors)
        map_id = row.get("map_id")
        if map_id in cpi_by_id:
            errors.append(f"{label}: duplicate map_id")
        cpi_by_id[map_id] = row
        if row.get("unit_id") not in unit_by_id:
            errors.append(f"{label}: unknown unit_id")
        kind = row.get("kind")
        if kind not in {"cpi", "remaining_accounts"}:
            errors.append(f"{label}: invalid kind")
        elif kind == "cpi":
            require(
                row,
                ["target", "ordered_accounts", "privilege_forwarding", "state_sync", "return_data"],
                label,
                errors,
            )
            if "signer_seeds" not in row or not isinstance(row.get("signer_seeds"), list):
                errors.append(f"{label}: signer_seeds must be a list")
            if not isinstance(row.get("ordered_accounts"), list):
                errors.append(f"{label}: ordered_accounts must be a list")
        elif kind == "remaining_accounts":
            require(
                row,
                ["count_policy", "grouping", "uniqueness", "relationships", "privilege_policy", "trailing_policy"],
                label,
                errors,
            )
        validate_trace(row.get("trace"), label, baseline_files, errors)

    token_by_id: dict[str, dict[str, Any]] = {}
    token_capabilities = {
        "native_mint",
        "transfer_fee",
        "permanent_delegate",
        "transfer_hook",
        "cpi_guard",
        "memo_transfer",
        "close_authority",
        "freeze_authority",
        "variable_account_size",
    }
    token_policy_values = {"accepted", "rejected", "conditional", "unsupported", "not_applicable"}
    for row in token_policy:
        label = f"token-policy.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(
            row,
            ["flow_id", "unit_id", "flow_kind", "token_programs", "capabilities", "accounting_policy", "admission_use_consistency", "trace"],
            label,
            errors,
        )
        flow_id = row.get("flow_id")
        if flow_id in token_by_id:
            errors.append(f"{label}: duplicate flow_id")
        token_by_id[flow_id] = row
        if row.get("unit_id") not in unit_by_id:
            errors.append(f"{label}: unknown unit_id")
        if not isinstance(row.get("token_programs"), list) or not row.get("token_programs"):
            errors.append(f"{label}: token_programs must be a non-empty list")
        capabilities = row.get("capabilities")
        if not isinstance(capabilities, dict):
            errors.append(f"{label}: capabilities must be an object")
            capabilities = {}
        for capability in token_capabilities:
            entry = capabilities.get(capability)
            if not isinstance(entry, dict) or entry.get("policy") not in token_policy_values:
                errors.append(f"{label}: capabilities.{capability} requires a valid policy object")
        validate_trace(row.get("trace"), label, baseline_files, errors)

    referenced_cpi: set[str] = set()
    referenced_token: set[str] = set()
    for unit_id, unit in unit_by_id.items():
        context = unit.get("context") if isinstance(unit.get("context"), dict) else {}
        for field, expected_kind in (("cpis", "cpi"), ("remaining_accounts", "remaining_accounts")):
            values = context.get(field, [])
            if isinstance(values, list):
                for map_id in values:
                    if not isinstance(map_id, str):
                        errors.append(f"source unit {unit_id}: context.{field} entries must be map IDs")
                        continue
                    referenced_cpi.add(map_id)
                    record = cpi_by_id.get(map_id)
                    if not record or record.get("unit_id") != unit_id or record.get("kind") != expected_kind:
                        errors.append(f"source unit {unit_id}: unresolved context.{field} map ID {map_id}")
        values = context.get("tokens", [])
        if isinstance(values, list):
            for flow_id in values:
                if not isinstance(flow_id, str):
                    errors.append(f"source unit {unit_id}: context.tokens entries must be flow IDs")
                    continue
                referenced_token.add(flow_id)
                record = token_by_id.get(flow_id)
                if not record or record.get("unit_id") != unit_id:
                    errors.append(f"source unit {unit_id}: unresolved token flow ID {flow_id}")
    for map_id in set(cpi_by_id) - referenced_cpi:
        errors.append(f"cpi-map.jsonl: unreferenced map record {map_id}")
    for flow_id in set(token_by_id) - referenced_token:
        errors.append(f"token-policy.jsonl: unreferenced flow record {flow_id}")

    coverage_by_key: dict[tuple[Any, Any], dict[str, Any]] = {}
    cell_ids: set[Any] = set()
    for row in coverage:
        label = f"coverage.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(
            row,
            ["cell_id", "unit_id", "concern_id", "state", "method", "reviewed_paths", "source_hashes", "review_attempts", "evidence"],
            label,
            errors,
        )
        if row.get("cell_id") in cell_ids:
            errors.append(f"{label}: duplicate cell_id {row.get('cell_id')}")
        cell_ids.add(row.get("cell_id"))
        key = (row.get("unit_id"), row.get("concern_id"))
        if key in coverage_by_key:
            errors.append(f"{label}: duplicate unit/concern cell {key}")
        coverage_by_key[key] = row
        if row.get("unit_id") not in unit_by_id:
            errors.append(f"{label}: unknown unit_id")
        if row.get("concern_id") not in concerns:
            errors.append(f"{label}: concern_id is not declared by run.json")
        if row.get("state") not in COVERAGE_STATES:
            errors.append(f"{label}: invalid state {row.get('state')!r}")
        fingerprints = row.get("candidate_fingerprints")
        if not isinstance(fingerprints, list) or any(not isinstance(value, str) for value in fingerprints):
            errors.append(f"{label}: candidate_fingerprints must be a string list")
            fingerprints = []
        if row.get("state") in {"candidate", "validated"} and not fingerprints:
            errors.append(f"{label}: candidate/validated state requires candidate_fingerprints")
        if row.get("state") == "clean_reviewed" and fingerprints:
            errors.append(f"{label}: clean_reviewed must not retain candidate fingerprints")
        if row.get("method") not in COVERAGE_METHODS:
            errors.append(f"{label}: invalid method")
        source_disposition_states = {"clean_reviewed", "candidate", "validated", "not_applicable"}
        if row.get("state") in source_disposition_states and row.get("method") != "source":
            errors.append(f"{label}: only source review can clear or validate a coverage cell")
        reviewed_paths = row.get("reviewed_paths")
        source_hashes = row.get("source_hashes")
        if not isinstance(reviewed_paths, list):
            errors.append(f"{label}: reviewed_paths must be a list")
            reviewed_paths = []
        if not isinstance(source_hashes, dict):
            errors.append(f"{label}: source_hashes must be an object")
            source_hashes = {}
        unit = unit_by_id.get(row.get("unit_id"), {})
        for path in reviewed_paths:
            if path not in unit.get("paths", []):
                errors.append(f"{label}: reviewed path is outside source unit: {path!r}")
            elif source_hashes.get(path) != baseline_files.get(path, {}).get("sha256"):
                errors.append(f"{label}: reviewed path hash mismatch: {path}")
        if row.get("state") in source_disposition_states and not reviewed_paths:
            errors.append(f"{label}: reviewed/validated cell has no reviewed_paths")
        attempts = row.get("review_attempts")
        if not isinstance(attempts, list):
            errors.append(f"{label}: review_attempts must be a list")
            attempts = []
        attempt_producers = []
        for index, attempt in enumerate(attempts, 1):
            attempt_label = f"{label}.review_attempts[{index}]"
            if not isinstance(attempt, dict):
                errors.append(f"{attempt_label}: must be an object")
                continue
            require(attempt, ["producer_id", "status"], attempt_label, errors)
            attempt_producers.append(attempt.get("producer_id"))
            if attempt.get("status") not in REVIEW_ATTEMPT_STATUSES:
                errors.append(f"{attempt_label}: invalid status")
        if len(attempt_producers) != len(set(attempt_producers)):
            errors.append(f"{label}: review reassignment must use a fresh producer")
        if row.get("state") in source_disposition_states and not any(
            isinstance(attempt, dict) and attempt.get("status") == "completed" for attempt in attempts
        ):
            errors.append(f"{label}: reviewed cell lacks a completed review attempt")
        if row.get("state") == "lost":
            failed = [
                attempt for attempt in attempts
                if isinstance(attempt, dict) and attempt.get("status") in {"refused", "aborted", "timeout", "malformed"}
            ]
            if len(failed) < 2:
                errors.append(f"{label}: lost coverage requires the original and one fresh failed attempt")
    expected_cells = {(unit_id, concern) for unit_id in unit_by_id for concern in concerns}
    for key in sorted(expected_cells - set(coverage_by_key), key=str):
        errors.append(f"coverage.jsonl: missing source-unit/concern cell {key}")
    for key in sorted(set(coverage_by_key) - expected_cells, key=str):
        errors.append(f"coverage.jsonl: unexpected source-unit/concern cell {key}")
    if run.get("run_status") == "complete":
        for unit_id in unit_by_id:
            substantive = [
                row for (cell_unit, _), row in coverage_by_key.items()
                if cell_unit == unit_id and row.get("state") in {"clean_reviewed", "validated"}
            ]
            if not substantive:
                errors.append(f"source unit {unit_id}: complete review needs at least one substantive clean/validated cell")

    candidate_by_fp: dict[str, dict[str, Any]] = {}
    for row in candidates:
        label = f"candidates.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["fingerprint", "fingerprint_basis", "unit_id", "concern_ids", "trace", "hypothesis"], label, errors)
        fingerprint = row.get("fingerprint")
        if not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint):
            errors.append(f"{label}: invalid fingerprint format")
        if fingerprint in candidate_by_fp:
            errors.append(f"{label}: duplicate fingerprint {fingerprint}")
        candidate_by_fp[fingerprint] = row
        if row.get("unit_id") not in unit_by_id:
            errors.append(f"{label}: unknown unit_id")
        row_concerns = row.get("concern_ids")
        if not isinstance(row_concerns, list) or not row_concerns:
            errors.append(f"{label}: concern_ids must be a non-empty list")
        else:
            for concern in row_concerns:
                cell = coverage_by_key.get((row.get("unit_id"), concern))
                if cell is None:
                    errors.append(f"{label}: candidate concern has no coverage cell: {concern}")
                elif cell.get("state") != "validated":
                    errors.append(
                        f"{label}: candidate concern cell must be validated, got {cell.get('state')!r}: {concern}"
                    )
                elif fingerprint not in cell.get("candidate_fingerprints", []):
                    errors.append(f"{label}: validated concern cell does not link candidate: {concern}")
        basis = row.get("fingerprint_basis")
        if not isinstance(basis, dict):
            errors.append(f"{label}: fingerprint_basis must be an object")
        else:
            require(
                basis,
                ["repository_identity", "baseline_digest", "primary_path", "primary_start_line", "defect_class"],
                f"{label}.fingerprint_basis",
                errors,
            )
            if basis.get("repository_identity") != run.get("repository_identity"):
                errors.append(f"{label}: fingerprint repository identity mismatch")
            if basis.get("baseline_digest") != baseline.get("baseline_digest"):
                errors.append(f"{label}: fingerprint baseline mismatch")
            if not valid_relative_path(basis.get("primary_path")):
                errors.append(f"{label}: invalid fingerprint primary_path")
            if basis != canonical_fingerprint_basis(basis):
                errors.append(f"{label}: fingerprint_basis is not canonical")
            if fingerprint_for_basis(basis) != fingerprint:
                errors.append(f"{label}: fingerprint does not match fingerprint_basis")
        validate_trace(row.get("trace"), label, baseline_files, errors)
        if isinstance(basis, dict) and isinstance(row.get("trace"), list):
            if not any(
                isinstance(location, dict)
                and location.get("path") == basis.get("primary_path")
                and location.get("start_line") == basis.get("primary_start_line")
                for location in row["trace"]
            ):
                errors.append(f"{label}: fingerprint primary location is absent from trace")

    validation_by_fp: dict[str, dict[str, Any]] = {}
    for row in validations:
        label = f"candidate-validations.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["validation_id", "fingerprint", "candidate_sha256", "decision", "guards_reviewed"], label, errors)
        fingerprint = row.get("fingerprint")
        if fingerprint in validation_by_fp:
            errors.append(f"{label}: duplicate validation for {fingerprint}")
        validation_by_fp[fingerprint] = row
        candidate = candidate_by_fp.get(fingerprint)
        if not candidate:
            errors.append(f"{label}: unknown candidate fingerprint")
        else:
            if row.get("candidate_sha256") != object_sha256(record_without_line(candidate)):
                errors.append(f"{label}: candidate_sha256 is stale or incorrect")
            if row.get("producer_id") == candidate.get("producer_id"):
                errors.append(f"{label}: validator is not independent of candidate producer")
        decision = row.get("decision")
        if decision not in VERDICTS:
            errors.append(f"{label}: invalid decision {decision!r}")
        if decision == "confirmed":
            require(row, ["violated_invariant", "affected_resource", "impact"], label, errors)
        elif decision == "needs_validation":
            require(row, ["blockers", "validation_plan"], label, errors)
        elif decision == "rejected":
            require(row, ["reason"], label, errors)
    for fingerprint in sorted(set(candidate_by_fp) - set(validation_by_fp)):
        errors.append(f"candidate {fingerprint} has no independent validation")

    current_coverage_stop = False
    coverage_review_ids: set[Any] = set()
    current_unit_hash = records_sha256(units)
    current_coverage_hash = records_sha256(coverage)
    current_candidate_hash = records_sha256(candidates)
    review_source_producers = {
        row.get("producer_id") for row in [*units, *coverage, *candidates] if row.get("producer_id")
    }
    review_source_producers.update(
        attempt.get("producer_id")
        for cell in coverage
        for attempt in cell.get("review_attempts", [])
        if isinstance(attempt, dict) and attempt.get("producer_id")
    )
    for row in coverage_reviews:
        label = f"coverage-reviews.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(
            row,
            ["review_id", "source_units_sha256", "coverage_sha256", "candidates_sha256", "stop"],
            label,
            errors,
        )
        if row.get("review_id") in coverage_review_ids:
            errors.append(f"{label}: duplicate review_id")
        coverage_review_ids.add(row.get("review_id"))
        for field in ("source_units_sha256", "coverage_sha256", "candidates_sha256"):
            if not valid_sha(row.get(field)):
                errors.append(f"{label}: invalid {field}")
        if not isinstance(row.get("stop"), bool):
            errors.append(f"{label}: stop must be boolean")
        if "gaps" not in row or not isinstance(row.get("gaps"), list):
            errors.append(f"{label}: gaps must be a list")
        elif row.get("stop") and row.get("gaps"):
            errors.append(f"{label}: stop=true requires an empty gap list")
        if row.get("producer_id") in review_source_producers:
            errors.append(f"{label}: coverage critic is not independent of reviewed producers")
        hashes_current = (
            row.get("source_units_sha256") == current_unit_hash
            and row.get("coverage_sha256") == current_coverage_hash
            and row.get("candidates_sha256") == current_candidate_hash
        )
        if hashes_current and row.get("stop") is True and not row.get("gaps"):
            current_coverage_stop = True

    finding_by_fp: dict[str, dict[str, Any]] = {}
    for row in findings:
        label = f"findings.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["fingerprint", "verdict", "title", "description", "trace"], label, errors)
        fingerprint = row.get("fingerprint")
        if fingerprint in finding_by_fp:
            errors.append(f"{label}: duplicate fingerprint {fingerprint}")
        finding_by_fp[fingerprint] = row
        candidate = candidate_by_fp.get(fingerprint)
        validation = validation_by_fp.get(fingerprint)
        if not candidate:
            errors.append(f"{label}: no source candidate")
        if not validation:
            errors.append(f"{label}: no candidate validation")
        elif row.get("verdict") != validation.get("decision"):
            errors.append(f"{label}: verdict disagrees with candidate validation")
        verdict = row.get("verdict")
        if verdict not in VERDICTS:
            errors.append(f"{label}: invalid verdict {verdict!r}")
        if verdict == "confirmed":
            require(
                row,
                ["severity", "root_cause", "violated_invariant", "conditions", "containment",
                 "impact", "remediation", "regression_direction"],
                label,
                errors,
            )
            if row.get("severity") not in SEVERITIES:
                errors.append(f"{label}: invalid severity")
        elif verdict == "needs_validation":
            if "severity" in row:
                errors.append(f"{label}: needs_validation must omit severity")
            require(row, ["claimed_root_cause", "blockers", "validation_plan"], label, errors)
        elif verdict == "rejected":
            require(row, ["reason"], label, errors)
        validate_trace(row.get("trace"), label, baseline_files, errors)
    for fingerprint in sorted(set(candidate_by_fp) - set(finding_by_fp)):
        errors.append(f"candidate {fingerprint} has no final disposition record")
    for fingerprint in sorted(set(finding_by_fp) - set(candidate_by_fp)):
        errors.append(f"finding {fingerprint} has no candidate")

    verified_reviews: set[str] = set()
    review_ids: set[Any] = set()
    for row in reviews:
        label = f"final-record-reviews.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["review_id", "fingerprint", "record_sha256", "decision"], label, errors)
        if row.get("review_id") in review_ids:
            errors.append(f"{label}: duplicate review_id")
        review_ids.add(row.get("review_id"))
        fingerprint = row.get("fingerprint")
        finding = finding_by_fp.get(fingerprint)
        if not finding:
            errors.append(f"{label}: unknown finding fingerprint")
            continue
        record_hash = object_sha256(record_without_line(finding))
        if row.get("record_sha256") != record_hash:
            errors.append(f"{label}: record_sha256 is stale or incorrect")
        decision = row.get("decision")
        if decision not in {"verified", "replace"}:
            errors.append(f"{label}: invalid decision")
        if decision == "replace":
            require(row, ["replacement", "reason"], label, errors)
        elif row.get("record_sha256") == record_hash:
            verified_reviews.add(fingerprint)
        producers = [
            candidate_by_fp.get(fingerprint, {}).get("producer_id"),
            validation_by_fp.get(fingerprint, {}).get("producer_id"),
            row.get("producer_id"),
        ]
        present = [value for value in producers if value]
        if len(present) != len(set(present)):
            errors.append(f"{label}: candidate producer, validator, and final reviewer are not independent")
    for fingerprint, finding in finding_by_fp.items():
        if finding.get("verdict") in {"confirmed", "needs_validation"} and fingerprint not in verified_reviews:
            errors.append(f"retained record {fingerprint} has no fresh verified final review")

    patch_by_id: dict[str, dict[str, Any]] = {}
    for row in patches:
        label = f"patches.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["patch_id", "diff_sha256", "overlay_digest", "changed_paths", "finding_fingerprints"], label, errors)
        patch_id = row.get("patch_id")
        if patch_id in patch_by_id:
            errors.append(f"{label}: duplicate patch_id")
        patch_by_id[patch_id] = row
        if not valid_sha(row.get("diff_sha256")) or not valid_sha(row.get("overlay_digest")):
            errors.append(f"{label}: invalid diff/overlay digest")
        for path in row.get("changed_paths", []):
            if not valid_relative_path(path):
                errors.append(f"{label}: invalid changed path {path!r}")
        for fingerprint in row.get("finding_fingerprints", []):
            if finding_by_fp.get(fingerprint, {}).get("verdict") != "confirmed":
                errors.append(f"{label}: patch links a non-confirmed finding {fingerprint}")

    accepted_patch_reviews: set[str] = set()
    patch_review_ids: set[Any] = set()
    for row in patch_reviews:
        label = f"patch-reviews.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(row, ["review_id", "patch_id", "patch_sha256", "decision", "checks"], label, errors)
        if row.get("review_id") in patch_review_ids:
            errors.append(f"{label}: duplicate review_id")
        patch_review_ids.add(row.get("review_id"))
        patch = patch_by_id.get(row.get("patch_id"))
        if not patch:
            errors.append(f"{label}: unknown patch_id")
            continue
        if row.get("patch_sha256") != object_sha256(record_without_line(patch)):
            errors.append(f"{label}: patch_sha256 is stale or incorrect")
        if row.get("producer_id") == patch.get("producer_id"):
            errors.append(f"{label}: patch reviewer is not independent of fixer")
        if row.get("decision") not in {"accepted", "changes_required"}:
            errors.append(f"{label}: invalid decision")
        checks = row.get("checks")
        required_checks = {
            "invariant",
            "layout_migration",
            "idl_client",
            "operational",
            "unrelated_changes",
            "regression",
        }
        if not isinstance(checks, dict):
            errors.append(f"{label}: checks must be an object")
            checks = {}
        for check in required_checks:
            value = checks.get(check)
            if not isinstance(value, dict):
                errors.append(f"{label}: checks.{check} must be an object")
                continue
            require(value, ["decision", "evidence"], f"{label}.checks.{check}", errors)
            if value.get("decision") not in {"passed", "not_applicable", "changes_required"}:
                errors.append(f"{label}: checks.{check} has invalid decision")
        if row.get("decision") == "accepted" and any(
            isinstance(checks.get(check), dict) and checks[check].get("decision") == "changes_required"
            for check in required_checks
        ):
            errors.append(f"{label}: accepted patch review contains changes_required check")
        if row.get("decision") == "accepted":
            accepted_patch_reviews.add(row.get("patch_id"))

    execution_ids: set[Any] = set()
    for row in runtimes:
        label = f"runtime-results.jsonl:{row.get('__line__')}"
        validate_envelope(row, label, run, baseline, errors)
        require(
            row,
            ["execution_id", "execution_origin", "status", "semantic_level", "project_code_executed",
             "exact_argv", "argv_sha256", "execution_plan_sha256", "network_policy",
             "resource_limits", "tests", "started_at", "ended_at", "timed_out",
             "tool_identity", "source_identity", "evidence_review"],
            label,
            errors,
        )
        if row.get("execution_id") in execution_ids:
            errors.append(f"{label}: duplicate execution_id")
        execution_ids.add(row.get("execution_id"))
        if row.get("status") not in RUNTIME_STATUSES:
            errors.append(f"{label}: invalid status")
        if row.get("execution_origin") not in {"current_run", "existing_artifact"}:
            errors.append(f"{label}: invalid execution_origin")
        if run.get("mode") == "ci-evidence" and row.get("execution_origin") != "existing_artifact":
            errors.append(f"{label}: ci-evidence may only normalize existing artifacts")
        if run.get("mode") != "ci-evidence" and row.get("execution_origin") == "existing_artifact":
            errors.append(f"{label}: existing_artifact runtime belongs in ci-evidence mode")
        if row.get("semantic_level") not in SEMANTIC_LEVELS:
            errors.append(f"{label}: invalid semantic_level")
        if row.get("execution_origin") == "current_run":
            if row.get("semantic_level") == "fuzz" and run.get("mode") != "fuzz":
                errors.append(f"{label}: fuzz evidence requires fuzz mode")
            if row.get("semantic_level") == "deployment_verification" and run.get("mode") != "deployment-verify":
                errors.append(f"{label}: deployment evidence requires deployment-verify mode")
            if run.get("mode") == "fuzz" and row.get("semantic_level") != "fuzz":
                errors.append(f"{label}: current fuzz-mode result must use fuzz semantic level")
            if run.get("mode") == "deployment-verify" and row.get("semantic_level") != "deployment_verification":
                errors.append(f"{label}: current deployment result must use deployment_verification semantic level")
        if not isinstance(row.get("project_code_executed"), bool):
            errors.append(f"{label}: project_code_executed must be boolean")
        for field in ("started_at", "ended_at"):
            if not valid_timestamp(row.get(field)):
                errors.append(f"{label}: {field} is not an ISO-8601 timestamp")
        for field in ("exit_code", "signal"):
            if field not in row or (row.get(field) is not None and not isinstance(row.get(field), int)):
                errors.append(f"{label}: {field} must be an integer or null")
        if not isinstance(row.get("timed_out"), bool):
            errors.append(f"{label}: timed_out must be boolean")
        argv = row.get("exact_argv")
        if not isinstance(argv, list) or not argv or any(not isinstance(x, str) for x in argv):
            errors.append(f"{label}: exact_argv must be a non-empty string list")
        elif row.get("argv_sha256") != hashlib.sha256(canonical_bytes(argv)).hexdigest():
            errors.append(f"{label}: argv_sha256 mismatch")
        if row.get("network_policy") not in {"denied_no_route", "explicit_read_only", "observed_unknown"}:
            errors.append(f"{label}: invalid network_policy")
        elif row.get("execution_origin") == "current_run" and run.get("mode") == "deployment-verify":
            if row.get("network_policy") != "explicit_read_only":
                errors.append(f"{label}: deployment verification must use explicit_read_only network")
        elif row.get("execution_origin") == "current_run" and row.get("network_policy") != "denied_no_route":
            errors.append(f"{label}: non-deployment runtime must use denied_no_route")
        if not valid_sha(row.get("execution_plan_sha256")):
            errors.append(f"{label}: invalid execution_plan_sha256")
        limits = row.get("resource_limits")
        if not isinstance(limits, dict):
            errors.append(f"{label}: resource_limits must be an object")
            limits = {}
        if not isinstance(limits.get("observed"), bool):
            errors.append(f"{label}: resource_limits.observed must be boolean")
        if row.get("execution_origin") == "current_run" and limits.get("observed") is not True:
            errors.append(f"{label}: current-run resource limits must be observed")
        if limits.get("observed") is True:
            for key in RESOURCE_LIMIT_KEYS:
                if not isinstance(limits.get(key), int) or limits.get(key, 0) <= 0:
                    errors.append(f"{label}: resource_limits.{key} must be a positive integer")
        tool_identity = row.get("tool_identity")
        if not isinstance(tool_identity, dict):
            errors.append(f"{label}: tool_identity must be an object")
        else:
            require(tool_identity, ["path", "version", "sha256"], f"{label}.tool_identity", errors)
            if not valid_sha(tool_identity.get("sha256")):
                errors.append(f"{label}: tool_identity.sha256 is invalid")
        for field in ("fixtures", "logs", "artifacts"):
            entries = row.get(field)
            if not isinstance(entries, list):
                errors.append(f"{label}: {field} must be a list")
                continue
            for index, entry in enumerate(entries, 1):
                entry_label = f"{label}.{field}[{index}]"
                if not isinstance(entry, dict):
                    errors.append(f"{entry_label}: must be an object")
                    continue
                require(entry, ["path", "sha256"], entry_label, errors)
                if not valid_relative_path(entry.get("path")):
                    errors.append(f"{entry_label}: invalid path")
                if not valid_sha(entry.get("sha256")):
                    errors.append(f"{entry_label}: invalid sha256")
        tests = row.get("tests")
        if not isinstance(tests, dict):
            errors.append(f"{label}: tests must be an object")
            tests = {}
        for key in TEST_COUNT_KEYS:
            value = tests.get(key)
            if not isinstance(value, int) or value < 0:
                errors.append(f"{label}: tests.{key} must be a non-negative integer")
        if all(isinstance(tests.get(key), int) and tests.get(key, -1) >= 0 for key in TEST_COUNT_KEYS):
            outcomes = sum(tests[key] for key in ("passed", "failed", "errors", "skipped"))
            if outcomes != tests["started"]:
                errors.append(f"{label}: started must equal passed+failed+errors+skipped")
            if tests["discovered"] != tests["started"] + tests["filtered"] + tests["not_run"]:
                errors.append(f"{label}: discovered must equal started+filtered+not_run")
        assertions = row.get("assertions")
        if not isinstance(assertions, list):
            errors.append(f"{label}: assertions must be a list")
            assertions = []
        for index, assertion in enumerate(assertions, 1):
            assertion_label = f"{label}.assertions[{index}]"
            if not isinstance(assertion, dict):
                errors.append(f"{assertion_label}: must be an object")
                continue
            require(assertion, ["id", "outcome", "evidence_sha256"], assertion_label, errors)
            if assertion.get("outcome") not in {"passed", "failed", "not_run"}:
                errors.append(f"{assertion_label}: invalid outcome")
            if not valid_sha(assertion.get("evidence_sha256")):
                errors.append(f"{assertion_label}: invalid evidence_sha256")
        if row.get("status") == "pass":
            if any(tests.get(key, 0) for key in ("failed", "errors", "not_run")):
                errors.append(f"{label}: pass hides failed/error/not-run tests")
            if row.get("exit_code") != 0 or row.get("timed_out") is True:
                errors.append(f"{label}: pass requires exit_code 0 and no timeout")
            if not tests.get("started", 0) and not assertions:
                errors.append(f"{label}: pass has no started tests or checked assertions")
            if row.get("semantic_level") != "parser" and row.get("project_code_executed") is not True:
                errors.append(f"{label}: non-parser pass requires project_code_executed=true")
            if any(
                isinstance(assertion, dict) and assertion.get("outcome") != "passed"
                for assertion in assertions
            ):
                errors.append(f"{label}: pass hides a failed/not-run assertion")
        elif row.get("status") == "fail":
            assertion_failed = any(
                isinstance(assertion, dict) and assertion.get("outcome") == "failed"
                for assertion in assertions
            )
            if not any(tests.get(key, 0) for key in ("failed", "errors")) and not assertion_failed and row.get("exit_code") in (0, None):
                errors.append(f"{label}: fail has no failed test/assertion or nonzero exit")
        if row.get("status") == "timeout" and row.get("timed_out") is not True:
            errors.append(f"{label}: timeout status requires timed_out=true")
        if row.get("status") != "timeout" and row.get("timed_out") is True:
            errors.append(f"{label}: timed_out=true requires timeout status")
        if row.get("status") != "pass":
            require(row, ["failure_stage", "normalized_reason"], label, errors)
        sandbox_review = row.get("sandbox_review")
        if row.get("execution_origin") == "current_run":
            if not isinstance(sandbox_review, dict) or sandbox_review.get("decision") != "accepted":
                errors.append(f"{label}: current-run execution lacks accepted sandbox review")
            else:
                require(
                    sandbox_review,
                    ["producer_id", "runner_sha256", "execution_plan_sha256", "health_probes_sha256", "pre_entry"],
                    f"{label}.sandbox_review",
                    errors,
                )
                if sandbox_review.get("producer_id") == row.get("producer_id"):
                    errors.append(f"{label}: sandbox reviewer is not independent of runtime producer")
                if not valid_sha(sandbox_review.get("runner_sha256")):
                    errors.append(f"{label}: sandbox review has invalid runner_sha256")
                if not valid_sha(sandbox_review.get("health_probes_sha256")):
                    errors.append(f"{label}: sandbox review has invalid health_probes_sha256")
                if sandbox_review.get("execution_plan_sha256") != row.get("execution_plan_sha256"):
                    errors.append(f"{label}: sandbox review is stale for the execution plan")
                pre_entry = sandbox_review.get("pre_entry")
                if not isinstance(pre_entry, dict):
                    errors.append(f"{label}: sandbox pre_entry must be an object")
                else:
                    require(
                        pre_entry,
                        ["uid_processes", "rlimit_nproc", "pids_max", "decision"],
                        f"{label}.sandbox_review.pre_entry",
                        errors,
                    )
                    for field in ("uid_processes", "rlimit_nproc", "pids_max"):
                        if not isinstance(pre_entry.get(field), int) or pre_entry.get(field, -1) < 0:
                            errors.append(f"{label}: pre_entry.{field} must be a non-negative integer")
                    if isinstance(pre_entry.get("pids_max"), int) and pre_entry["pids_max"] < 1:
                        errors.append(f"{label}: pre_entry.pids_max must be positive")
                    if pre_entry.get("decision") != "accepted":
                        errors.append(f"{label}: sandbox pre-entry decision is not accepted")
                    if (
                        isinstance(pre_entry.get("uid_processes"), int)
                        and isinstance(pre_entry.get("rlimit_nproc"), int)
                        and pre_entry["uid_processes"] >= pre_entry["rlimit_nproc"]
                    ):
                        errors.append(f"{label}: RLIMIT_NPROC does not exceed current UID process count")
        source_identity = row.get("source_identity")
        if not isinstance(source_identity, dict) or source_identity.get("baseline_digest") != baseline.get("baseline_digest"):
            errors.append(f"{label}: source_identity baseline mismatch")
        else:
            require(source_identity, ["effective_digest"], f"{label}.source_identity", errors)
            if not valid_sha(source_identity.get("effective_digest")):
                errors.append(f"{label}: invalid source effective_digest")
            overlay_digest = source_identity.get("overlay_digest")
            if overlay_digest is not None and not valid_sha(overlay_digest):
                errors.append(f"{label}: invalid source overlay_digest")
            if overlay_digest is None and source_identity.get("effective_digest") != baseline.get("baseline_digest"):
                errors.append(f"{label}: unmodified effective_digest must equal baseline")
            patch_digests = source_identity.get("patch_overlay_digests")
            if not isinstance(patch_digests, dict):
                errors.append(f"{label}: source_identity.patch_overlay_digests must be an object")
                patch_digests = {}
            linked_patch_ids = row.get("linked_patch_ids")
            if not isinstance(linked_patch_ids, list) or any(not isinstance(value, str) for value in linked_patch_ids):
                errors.append(f"{label}: linked_patch_ids must be a string list")
                linked_patch_ids = []
            if len(linked_patch_ids) != len(set(linked_patch_ids)):
                errors.append(f"{label}: linked_patch_ids contains duplicates")
            if set(patch_digests) != set(linked_patch_ids):
                errors.append(f"{label}: patch overlay map must exactly match linked_patch_ids")
            for patch_id in linked_patch_ids:
                patch = patch_by_id.get(patch_id)
                if not patch:
                    errors.append(f"{label}: runtime links unknown patch {patch_id}")
                elif patch_digests.get(patch_id) != patch.get("overlay_digest"):
                    errors.append(f"{label}: runtime patch overlay digest mismatch for {patch_id}")
        evidence_review = row.get("evidence_review")
        if not isinstance(evidence_review, dict):
            errors.append(f"{label}: evidence_review must be an object")
        else:
            require(
                evidence_review,
                ["producer_id", "decision", "result_sha256"],
                f"{label}.evidence_review",
                errors,
            )
            if evidence_review.get("decision") != "accepted":
                errors.append(f"{label}: runtime evidence review is not accepted")
            if evidence_review.get("producer_id") == row.get("producer_id"):
                errors.append(f"{label}: runtime evidence reviewer is not independent")
            if isinstance(sandbox_review, dict) and evidence_review.get("producer_id") == sandbox_review.get("producer_id"):
                errors.append(f"{label}: runtime evidence reviewer is not independent of sandbox reviewer")
            review_payload = {
                key: value for key, value in record_without_line(row).items() if key != "evidence_review"
            }
            if evidence_review.get("result_sha256") != object_sha256(review_payload):
                errors.append(f"{label}: runtime evidence review is stale")

    if run.get("mode") == "source-only" and runtimes:
        errors.append("source-only run must not contain runtime results")

    if run.get("run_status") == "complete":
        if not current_coverage_stop:
            errors.append("complete run lacks a current hash-bound coverage-critic stop record")
        for key, row in coverage_by_key.items():
            if row.get("state") not in COMPLETE_COVERAGE_STATES:
                errors.append(f"complete run has non-terminal coverage {key}: {row.get('state')}")
        for patch_id in run.get("required_patch_ids", []):
            if patch_id not in accepted_patch_reviews:
                errors.append(f"complete run lacks accepted review for required patch {patch_id}")
        for execution_id in run.get("required_execution_ids", []):
            if execution_id not in execution_ids:
                errors.append(f"complete run lacks required runtime result {execution_id}")
        if run.get("mode") == "repair":
            for patch_id in patch_by_id:
                if patch_id not in accepted_patch_reviews:
                    errors.append(f"complete repair run lacks accepted patch review for {patch_id}")

    if require_fresh_report:
        watermark = load_json(root / "report-watermark.json", errors)
        digest, inputs = canonical_digest(root)
        if watermark.get("canonical_digest") != digest:
            errors.append("report watermark is stale")
        if watermark.get("inputs") != inputs:
            errors.append("report watermark input manifest is stale")
        outputs = watermark.get("outputs")
        if not isinstance(outputs, list):
            errors.append("report watermark outputs must be a list")
            outputs = []
        output_by_path = {item.get("path"): item for item in outputs if isinstance(item, dict)}
        for name in ("REPORT.md", "report.json", "report.sarif"):
            path = root / name
            if not regular_file(path):
                errors.append(f"{name} missing or unsafe non-regular")
                continue
            data = path.read_bytes()
            expected = {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            if output_by_path.get(name) != expected:
                errors.append(f"{name} does not match report watermark")

    summary = {
        "status": "valid" if not errors else "invalid",
        "run_status": run.get("run_status"),
        "source_units": len(units),
        "coverage_cells": len(coverage),
        "candidates": len(candidates),
        "findings": len(findings),
        "runtime_results": len(runtimes),
    }
    return errors, summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_root")
    parser.add_argument("--require-fresh-report", action="store_true")
    args = parser.parse_args()
    errors, summary = validate_run(Path(args.run_root).resolve(), args.require_fresh_report)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
