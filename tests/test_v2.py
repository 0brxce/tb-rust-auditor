from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

from validate_run import (  # noqa: E402
    REQUIRED_CONCERNS,
    canonical_bytes,
    fingerprint_for_basis,
    object_sha256,
    records_sha256,
)
from render_report import remediation_status  # noqa: E402


STAMP = "2026-11-01T00:00:00+00:00"


def command(*argv: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


class RustAuditorV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.target = self.root / "target-repository"
        self.target.mkdir()
        (self.target / "src").mkdir()
        (self.target / "src" / "lib.rs").write_text("pub fn checked() -> bool { true }\n", encoding="utf-8")
        (self.target / "outside-link").symlink_to("/etc/passwd")
        for argv in (
            ("git", "init", "-q"),
            ("git", "config", "user.email", "test@example.invalid"),
            ("git", "config", "user.name", "Test"),
            ("git", "add", "."),
            ("git", "commit", "-qm", "fixture"),
            ("git", "remote", "add", "origin", "https://user:secret@example.invalid/org/repo.git?access_token=SECRET"),
        ):
            result = command(*argv, cwd=self.target)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.run_root = self.root / "run"
        self.run_root.mkdir()
        self._write_baseline()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write_baseline(self) -> dict:
        result = command(
            sys.executable,
            str(SCRIPTS / "baseline_snapshot.py"),
            "--target",
            str(self.target),
            "--output",
            str(self.run_root / "baseline.json"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))

    def _valid_run(self) -> tuple[dict, list[dict], dict, dict]:
        baseline = json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))
        digest = baseline["baseline_digest"]
        run_id = "fixture-run"
        repository_identity = "example.invalid/org/repo"
        envelope = {
            "schema_version": "2",
            "run_id": run_id,
            "baseline_digest": digest,
            "created_at": STAMP,
        }
        run = {
            "schema_version": "2",
            "run_id": run_id,
            "created_at": STAMP,
            "mode": "source-only",
            "run_status": "complete",
            "repository_identity": repository_identity,
            "baseline_digest": digest,
            "skill_version": "2",
            "concern_ids": sorted(REQUIRED_CONCERNS),
            "authorization": {
                "target_writes": False,
                "project_execution": False,
                "network": False,
                "fuzz": False,
                "deployment": False,
            },
            "exclusions": [],
            "limitations": [],
        }
        source_hash = next(row["sha256"] for row in baseline["files"] if row["path"] == "src/lib.rs")
        unit = {
            **envelope,
            "producer_role": "inventory",
            "producer_id": "parent",
            "unit_id": "unit-checked",
            "program": "fixture",
            "entrypoint": "checked",
            "framework": "native",
            "framework_version": "2.2.0",
            "paths": ["src/lib.rs"],
            "source_hashes": {"src/lib.rs": source_hash},
            "context": {
                "accounts": [],
                "state": [],
                "cpis": [],
                "remaining_accounts": [],
                "tokens": [],
                "idl_clients": [],
                "release": [],
            },
        }
        coverage = [
            {
                **envelope,
                "producer_role": "coverage-parent",
                "producer_id": "parent",
                "cell_id": f"unit-checked/{concern}",
                "unit_id": "unit-checked",
                "concern_id": concern,
                "state": "validated" if concern == "account-boundaries" else "clean_reviewed",
                "method": "source",
                "reviewed_paths": ["src/lib.rs"],
                "source_hashes": {"src/lib.rs": source_hash},
                "review_attempts": [{"producer_id": "reviewer-a", "status": "completed"}],
                "candidate_fingerprints": [],
                "evidence": "Source path and visible guard reviewed.",
            }
            for concern in sorted(REQUIRED_CONCERNS)
        ]
        basis = {
            "repository_identity": repository_identity,
            "baseline_digest": digest,
            "primary_path": "src/lib.rs",
            "primary_start_line": 1,
            "defect_class": "fixture-correctness",
        }
        fingerprint = fingerprint_for_basis(basis)
        next(row for row in coverage if row["concern_id"] == "account-boundaries")[
            "candidate_fingerprints"
        ] = [fingerprint]
        trace = [{
            "path": "src/lib.rs",
            "start_line": 1,
            "source_sha256": source_hash,
            "evidence": "The fixture line represents the reviewed behavior.",
        }]
        candidate = {
            **envelope,
            "producer_role": "source-reviewer",
            "producer_id": "reviewer-a",
            "fingerprint": fingerprint,
            "fingerprint_basis": basis,
            "unit_id": "unit-checked",
            "concern_ids": ["account-boundaries"],
            "trace": trace,
            "hypothesis": "The fixture models a source-level correctness record.",
        }
        coverage_review = {
            **envelope,
            "producer_role": "coverage-critic",
            "producer_id": "reviewer-d",
            "review_id": "coverage-review-1",
            "source_units_sha256": records_sha256([unit]),
            "coverage_sha256": records_sha256(coverage),
            "candidates_sha256": records_sha256([candidate]),
            "stop": True,
            "gaps": [],
        }
        validation = {
            **envelope,
            "producer_role": "candidate-validator",
            "producer_id": "reviewer-b",
            "validation_id": "validation-1",
            "fingerprint": fingerprint,
            "candidate_sha256": object_sha256(candidate),
            "decision": "confirmed",
            "guards_reviewed": ["function return expression"],
            "violated_invariant": "Fixture invariant",
            "affected_resource": "Fixture result",
            "impact": "Limited fixture-only result",
        }
        finding = {
            **envelope,
            "producer_role": "record-assembler",
            "producer_id": "parent",
            "fingerprint": fingerprint,
            "verdict": "confirmed",
            "title": "Fixture correctness record",
            "description": "A deterministic fixture finding used to test record integrity.",
            "trace": trace,
            "severity": "informational",
            "confidence": 100,
            "root_cause": "Fixture construction",
            "violated_invariant": "Fixture invariant",
            "conditions": "The fixture is loaded",
            "containment": "Disposable test repository only",
            "impact": "Limited fixture-only result",
            "remediation": "Keep the fixture deterministic.",
            "regression_direction": "Validate canonical record hashes.",
        }
        review = {
            **envelope,
            "producer_role": "final-record-reviewer",
            "producer_id": "reviewer-c",
            "review_id": "final-review-1",
            "fingerprint": fingerprint,
            "record_sha256": object_sha256(finding),
            "decision": "verified",
        }
        write_json(self.run_root / "run.json", run)
        write_jsonl(self.run_root / "source-units.jsonl", [unit])
        write_jsonl(self.run_root / "coverage.jsonl", coverage)
        write_jsonl(self.run_root / "candidates.jsonl", [candidate])
        write_jsonl(self.run_root / "coverage-reviews.jsonl", [coverage_review])
        write_jsonl(self.run_root / "candidate-validations.jsonl", [validation])
        write_jsonl(self.run_root / "final-record-reviews.jsonl", [review])
        write_jsonl(self.run_root / "findings.jsonl", [finding])
        return run, coverage, finding, review

    def test_baseline_is_read_only_and_sanitizes_remote(self) -> None:
        before = command("git", "status", "--porcelain=v2", cwd=self.target).stdout
        baseline = json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))
        after = command("git", "status", "--porcelain=v2", cwd=self.target).stdout
        self.assertEqual(before, after)
        self.assertEqual(baseline["remotes"][0]["url"], "https://example.invalid/org/repo.git")
        link = next(row for row in baseline["files"] if row["path"] == "outside-link")
        self.assertEqual(link, {"path": "outside-link", "kind": "symlink", "link_target": "/etc/passwd"})
        self.assertFalse((self.target / "baseline.json").exists())
        original = (self.run_root / "baseline.json").read_bytes()
        repeated = command(
            sys.executable,
            str(SCRIPTS / "baseline_snapshot.py"),
            "--target",
            str(self.target),
            "--output",
            str(self.run_root / "baseline.json"),
        )
        self.assertNotEqual(repeated.returncode, 0)
        self.assertEqual(original, (self.run_root / "baseline.json").read_bytes())

    def test_baseline_rejects_output_inside_target(self) -> None:
        result = command(
            sys.executable,
            str(SCRIPTS / "baseline_snapshot.py"),
            "--target",
            str(self.target),
            "--output",
            str(self.target / "audit" / "baseline.json"),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.target / "audit").exists())

    def test_source_digest_is_stable_across_clone_provenance(self) -> None:
        clone = self.root / "second-checkout"
        cloned = command("git", "clone", "-q", "--no-hardlinks", str(self.target), str(clone))
        self.assertEqual(cloned.returncode, 0, cloned.stderr)
        second_root = self.root / "second-run"
        second_root.mkdir()
        captured = command(
            sys.executable,
            str(SCRIPTS / "baseline_snapshot.py"),
            "--target",
            str(clone),
            "--output",
            str(second_root / "baseline.json"),
        )
        self.assertEqual(captured.returncode, 0, captured.stderr)
        first = json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))
        second = json.loads((second_root / "baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(first["baseline_digest"], second["baseline_digest"])
        self.assertNotEqual(first["provenance_digest"], second["provenance_digest"])

    def test_account_map_writes_only_outside_target(self) -> None:
        inside = command(
            sys.executable,
            str(REPO / "references" / "account-map.py"),
            "--target",
            str(self.target),
            "--out",
            str(self.target / "account-map.md"),
            str(self.target / "src" / "lib.rs"),
        )
        self.assertNotEqual(inside.returncode, 0)
        self.assertFalse((self.target / "account-map.md").exists())
        outside_path = self.run_root / "account-map.md"
        outside = command(
            sys.executable,
            str(REPO / "references" / "account-map.py"),
            "--target",
            str(self.target),
            "--out",
            str(outside_path),
            str(self.target / "src" / "lib.rs"),
        )
        self.assertEqual(outside.returncode, 0, outside.stderr)
        self.assertTrue(outside_path.is_file())

    def test_valid_records_render_deterministically_and_fresh(self) -> None:
        self._valid_run()
        validate = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertEqual(validate.returncode, 0, validate.stderr)
        first = command(sys.executable, str(SCRIPTS / "render_report.py"), str(self.run_root))
        self.assertEqual(first.returncode, 0, first.stderr)
        hashes = {
            name: hashlib.sha256((self.run_root / name).read_bytes()).hexdigest()
            for name in ("REPORT.md", "report.json", "report.sarif", "report-watermark.json")
        }
        second = command(sys.executable, str(SCRIPTS / "render_report.py"), str(self.run_root))
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(
            hashes,
            {name: hashlib.sha256((self.run_root / name).read_bytes()).hexdigest() for name in hashes},
        )
        fresh = command(
            sys.executable,
            str(SCRIPTS / "validate_run.py"),
            str(self.run_root),
            "--require-fresh-report",
        )
        self.assertEqual(fresh.returncode, 0, fresh.stderr)

    def test_fingerprint_normalization_and_path_canonicality(self) -> None:
        baseline = json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))
        common = [
            sys.executable,
            str(SCRIPTS / "make_fingerprint.py"),
            "--repository-identity",
            " example.invalid/org/repo ",
            "--baseline-digest",
            baseline["baseline_digest"],
            "--primary-path",
            "src/lib.rs",
            "--primary-start-line",
            "1",
        ]
        first = command(*common, "--defect-class", "Ignored State Transition Input")
        second = command(*common, "--defect-class", "ignored---state_transition input")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)
        noncanonical = common.copy()
        path_index = noncanonical.index("src/lib.rs")
        noncanonical[path_index] = "src/./lib.rs"
        rejected = command(*noncanonical, "--defect-class", "ignored-state-transition-input")
        self.assertNotEqual(rejected.returncode, 0)

    def test_cpi_remaining_accounts_and_token_flow_maps(self) -> None:
        self._valid_run()
        units = [json.loads(line) for line in (self.run_root / "source-units.jsonl").read_text().splitlines()]
        unit = units[0]
        unit["context"]["cpis"] = ["cpi-1"]
        unit["context"]["remaining_accounts"] = ["remaining-1"]
        unit["context"]["tokens"] = ["token-flow-1"]
        write_jsonl(self.run_root / "source-units.jsonl", units)
        source_hash = unit["source_hashes"]["src/lib.rs"]
        trace = [{
            "path": "src/lib.rs",
            "start_line": 1,
            "source_sha256": source_hash,
            "evidence": "Fixture flow source.",
        }]
        envelope = {
            "schema_version": "2",
            "run_id": unit["run_id"],
            "baseline_digest": unit["baseline_digest"],
            "created_at": STAMP,
            "producer_role": "inventory",
            "producer_id": "map-producer",
            "unit_id": unit["unit_id"],
        }
        cpi = {
            **envelope,
            "map_id": "cpi-1",
            "kind": "cpi",
            "target": {"source": "typed program", "pinned_id": "fixture"},
            "ordered_accounts": [{"index": 0, "role": "authority", "signer": True, "writable": False}],
            "signer_seeds": [],
            "privilege_forwarding": "Signer only",
            "state_sync": "No mutable state",
            "return_data": "Not consumed",
            "trace": trace,
        }
        remaining = {
            **envelope,
            "map_id": "remaining-1",
            "kind": "remaining_accounts",
            "count_policy": "Exactly one group",
            "grouping": "One account per group",
            "uniqueness": "Required",
            "relationships": "Bound to the instruction authority",
            "privilege_policy": "Read-only",
            "trailing_policy": "Rejected",
            "trace": trace,
        }
        capability = lambda policy: {"policy": policy}
        token = {
            **envelope,
            "flow_id": "token-flow-1",
            "flow_kind": "withdraw",
            "token_programs": ["spl-token", "token-2022"],
            "capabilities": {
                "native_mint": capability("rejected"),
                "transfer_fee": capability("conditional"),
                "permanent_delegate": capability("rejected"),
                "transfer_hook": capability("conditional"),
                "cpi_guard": capability("conditional"),
                "memo_transfer": capability("conditional"),
                "close_authority": capability("rejected"),
                "freeze_authority": capability("conditional"),
                "variable_account_size": capability("accepted"),
            },
            "accounting_policy": "Net amount recorded",
            "admission_use_consistency": "Admission and withdrawal agree",
            "trace": trace,
        }
        write_jsonl(self.run_root / "cpi-map.jsonl", [cpi, remaining])
        write_jsonl(self.run_root / "token-policy.jsonl", [token])
        candidates = [json.loads(line) for line in (self.run_root / "candidates.jsonl").read_text().splitlines()]
        coverage = [json.loads(line) for line in (self.run_root / "coverage.jsonl").read_text().splitlines()]
        critic = [json.loads(line) for line in (self.run_root / "coverage-reviews.jsonl").read_text().splitlines()]
        critic[0]["source_units_sha256"] = records_sha256(units)
        critic[0]["coverage_sha256"] = records_sha256(coverage)
        critic[0]["candidates_sha256"] = records_sha256(candidates)
        write_jsonl(self.run_root / "coverage-reviews.jsonl", critic)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_watermark_detects_canonical_and_output_changes(self) -> None:
        self._valid_run()
        self.assertEqual(command(sys.executable, str(SCRIPTS / "render_report.py"), str(self.run_root)).returncode, 0)
        findings = self.run_root / "findings.jsonl"
        findings.write_text(findings.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        stale = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root), "--require-fresh-report")
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("watermark", stale.stderr)
        findings.write_text(findings.read_text(encoding="utf-8").rstrip() + "\n", encoding="utf-8")
        self.assertEqual(command(sys.executable, str(SCRIPTS / "render_report.py"), str(self.run_root)).returncode, 0)
        report = self.run_root / "REPORT.md"
        report.write_text(report.read_text(encoding="utf-8") + "changed\n", encoding="utf-8")
        stale_output = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root), "--require-fresh-report")
        self.assertNotEqual(stale_output.returncode, 0)
        self.assertIn("REPORT.md does not match", stale_output.stderr)

    def test_independence_and_coverage_gates(self) -> None:
        run, coverage, _, review = self._valid_run()
        review["producer_id"] = "reviewer-b"
        write_jsonl(self.run_root / "final-record-reviews.jsonl", [review])
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not independent", result.stderr)
        self._valid_run()
        coverage[0]["state"] = "lost"
        write_jsonl(self.run_root / "coverage.jsonl", coverage)
        write_json(self.run_root / "run.json", run)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-terminal coverage", result.stderr)

    def test_complete_run_requires_scope_concerns_versions_candidates_and_critic(self) -> None:
        run, coverage, _, _ = self._valid_run()
        (self.run_root / "source-units.jsonl").write_text("", encoding="utf-8")
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("at least one source unit", result.stderr)

        self._valid_run()
        run["concern_ids"].remove("governance-release")
        write_json(self.run_root / "run.json", run)
        write_jsonl(
            self.run_root / "coverage.jsonl",
            [row for row in coverage if row["concern_id"] != "governance-release"],
        )
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("missing required concern_ids", result.stderr)

        self._valid_run()
        units = [json.loads(line) for line in (self.run_root / "source-units.jsonl").read_text().splitlines()]
        units[0].pop("framework_version")
        write_jsonl(self.run_root / "source-units.jsonl", units)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("missing framework_version", result.stderr)

        self._valid_run()
        coverage_rows = [json.loads(line) for line in (self.run_root / "coverage.jsonl").read_text().splitlines()]
        account_cell = next(row for row in coverage_rows if row["concern_id"] == "account-boundaries")
        account_cell["state"] = "clean_reviewed"
        account_cell["candidate_fingerprints"] = []
        write_jsonl(self.run_root / "coverage.jsonl", coverage_rows)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("candidate concern cell must be validated", result.stderr)

        self._valid_run()
        (self.run_root / "coverage-reviews.jsonl").unlink()
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("coverage-critic stop", result.stderr)

        self._valid_run()
        all_na = [json.loads(line) for line in (self.run_root / "coverage.jsonl").read_text().splitlines()]
        for row in all_na:
            row["state"] = "not_applicable"
            row["candidate_fingerprints"] = []
        write_jsonl(self.run_root / "coverage.jsonl", all_na)
        for name in (
            "candidates.jsonl",
            "candidate-validations.jsonl",
            "final-record-reviews.jsonl",
            "findings.jsonl",
        ):
            (self.run_root / name).write_text("", encoding="utf-8")
        units = [json.loads(line) for line in (self.run_root / "source-units.jsonl").read_text().splitlines()]
        critic = [json.loads(line) for line in (self.run_root / "coverage-reviews.jsonl").read_text().splitlines()]
        critic[0]["source_units_sha256"] = records_sha256(units)
        critic[0]["coverage_sha256"] = records_sha256(all_na)
        critic[0]["candidates_sha256"] = records_sha256([])
        write_jsonl(self.run_root / "coverage-reviews.jsonl", critic)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("substantive clean/validated cell", result.stderr)

        self._valid_run()
        critic = [json.loads(line) for line in (self.run_root / "coverage-reviews.jsonl").read_text().splitlines()]
        critic[0]["producer_id"] = "reviewer-a"
        write_jsonl(self.run_root / "coverage-reviews.jsonl", critic)
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertIn("coverage critic is not independent", result.stderr)

    def test_remediation_requires_runtime_for_every_reviewed_patch(self) -> None:
        fingerprint = "ra2-" + "a" * 32
        patches = [
            {"patch_id": "p1", "overlay_digest": "1" * 64, "finding_fingerprints": [fingerprint]},
            {"patch_id": "p2", "overlay_digest": "2" * 64, "finding_fingerprints": [fingerprint]},
        ]
        reviews = [
            {"patch_id": "p1", "decision": "accepted"},
            {"patch_id": "p2", "decision": "accepted"},
        ]
        first_runtime = {
            "linked_patch_ids": ["p1"],
            "source_identity": {"patch_overlay_digests": {"p1": "1" * 64}},
            "status": "pass",
            "semantic_level": "native_unit",
            "project_code_executed": True,
        }
        self.assertEqual(
            remediation_status(fingerprint, patches, reviews, [first_runtime]),
            "patched-source-reviewed",
        )
        second_runtime = {
            "linked_patch_ids": ["p2"],
            "source_identity": {"patch_overlay_digests": {"p2": "2" * 64}},
            "status": "pass",
            "semantic_level": "native_unit",
            "project_code_executed": True,
        }
        self.assertEqual(
            remediation_status(fingerprint, patches, reviews, [first_runtime, second_runtime]),
            "runtime-passed",
        )

    def test_runtime_pass_cannot_hide_errors(self) -> None:
        run, _, _, _ = self._valid_run()
        run["mode"] = "validate"
        run["authorization"]["project_execution"] = True
        write_json(self.run_root / "run.json", run)
        baseline = json.loads((self.run_root / "baseline.json").read_text(encoding="utf-8"))
        argv = ["cargo", "test", "--offline"]
        plan_sha = "1" * 64
        runtime = {
            "schema_version": "2",
            "run_id": run["run_id"],
            "baseline_digest": baseline["baseline_digest"],
            "created_at": STAMP,
            "producer_role": "runtime-verifier",
            "producer_id": "runner-a",
            "execution_id": "runtime-1",
            "execution_origin": "current_run",
            "status": "pass",
            "semantic_level": "native_unit",
            "project_code_executed": True,
            "exact_argv": argv,
            "argv_sha256": hashlib.sha256(canonical_bytes(argv)).hexdigest(),
            "execution_plan_sha256": plan_sha,
            "network_policy": "denied_no_route",
            "resource_limits": {
                "observed": True,
                "wall_seconds": 60,
                "cpu_seconds": 30,
                "memory_bytes": 268435456,
                "pids": 32,
                "file_size_bytes": 10485760,
                "file_descriptors": 128,
                "disk_bytes": 104857600,
            },
            "tests": {
                "discovered": 2, "started": 2, "passed": 1, "failed": 0,
                "errors": 1, "skipped": 0, "filtered": 0, "not_run": 0
            },
            "assertions": [],
            "started_at": STAMP,
            "ended_at": STAMP,
            "tool_identity": {"path": "/usr/bin/cargo", "version": "fixture", "sha256": "3" * 64},
            "fixtures": [],
            "logs": [],
            "artifacts": [],
            "source_identity": {
                "baseline_digest": baseline["baseline_digest"],
                "overlay_digest": None,
                "effective_digest": baseline["baseline_digest"],
                "patch_overlay_digests": {},
            },
            "linked_patch_ids": [],
            "sandbox_review": {
                "producer_id": "sandbox-reviewer",
                "decision": "accepted",
                "runner_sha256": "2" * 64,
                "execution_plan_sha256": plan_sha,
                "health_probes_sha256": "5" * 64,
                "pre_entry": {
                    "uid_processes": 10,
                    "rlimit_nproc": 64,
                    "pids_max": 32,
                    "decision": "accepted",
                },
            },
            "exit_code": 0,
            "signal": None,
            "timed_out": False,
        }
        runtime["evidence_review"] = {
            "producer_id": "runtime-reviewer",
            "decision": "accepted",
            "result_sha256": object_sha256(runtime),
        }
        write_jsonl(self.run_root / "runtime-results.jsonl", [runtime])
        result = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pass hides", result.stderr)
        runtime["tests"] = {
            "discovered": 0,
            "started": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "filtered": 0,
            "not_run": 0,
        }
        runtime["assertions"] = [{"id": "metadata-only", "outcome": "passed", "evidence_sha256": "4" * 64}]
        runtime["project_code_executed"] = False
        runtime.pop("evidence_review")
        runtime["evidence_review"] = {
            "producer_id": "runtime-reviewer",
            "decision": "accepted",
            "result_sha256": object_sha256(runtime),
        }
        write_jsonl(self.run_root / "runtime-results.jsonl", [runtime])
        no_op = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(no_op.returncode, 0)
        self.assertIn("non-parser pass requires project_code_executed=true", no_op.stderr)

        runtime["project_code_executed"] = True
        runtime["assertions"] = []
        runtime["tests"] = {
            "discovered": 2,
            "started": 2,
            "passed": 2,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "filtered": 0,
            "not_run": 0,
        }
        runtime.pop("evidence_review")
        runtime["evidence_review"] = {
            "producer_id": "runtime-reviewer",
            "decision": "accepted",
            "result_sha256": object_sha256(runtime),
        }
        write_jsonl(self.run_root / "runtime-results.jsonl", [runtime])
        run["mode"] = "source-only"
        run["authorization"]["project_execution"] = False
        write_json(self.run_root / "run.json", run)
        source_only = command(sys.executable, str(SCRIPTS / "validate_run.py"), str(self.run_root))
        self.assertNotEqual(source_only.returncode, 0)
        self.assertIn("source-only run must not contain runtime results", source_only.stderr)

    def test_schemas_and_skill_links_are_valid(self) -> None:
        for path in sorted((REPO / "schemas").glob("*.json")):
            json.loads(path.read_text(encoding="utf-8"))
        skill = (REPO / "SKILL.md").read_text(encoding="utf-8")
        for relative in (
            "references/mode-contract.md",
            "references/baseline-and-artifacts.md",
            "references/coverage-and-validation.md",
            "references/solana-review.md",
            "references/tool-landscape.md",
            "references/reviewer-prompts.md",
            "references/validation-and-runtime.md",
            "references/report-contract.md",
        ):
            self.assertIn(relative, skill)
            self.assertTrue((REPO / relative).is_file())
        self.assertFalse((REPO / "references" / "poc-guide.md").exists())
        self.assertFalse(any((REPO / "references" / "hacking-agents").glob("*.md")))


if __name__ == "__main__":
    unittest.main()
