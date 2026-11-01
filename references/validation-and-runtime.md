# Validation and runtime evidence

Read this file only for `validate`, `repair`, explicit `fuzz`, or runtime-evidence review.

## Capability preflight

Probe without installing or fetching:

- exact command paths and version output;
- required toolchains, targets, platform tools and offline caches;
- repository-owned harnesses/configuration;
- OS sandbox features, namespace availability and cgroup/rlimit controls;
- expected inputs, fixtures and committed artifacts.

Record `available`, `missing`, `unsupported`, `blocked`, or `not_requested`. Do not turn absence into a weaker substitute.

## Execution plan

Before running anything, write a plan with:

- record/patch IDs being checked;
- baseline and dirty-overlay digests;
- exact argv and working directory;
- tool and dependency identities;
- input/fixture hashes;
- allowed environment variable names and safe values;
- expected writes and retained files;
- network policy;
- CPU, memory, PID, file-size, file-count, disk and wall limits;
- semantic level and expected assertion.

Only ordinary existing regression/unit/integration checks are allowed in `validate`. New harness implementation requires separate repair authorization and independent review.

## Sandbox gate

Require:

- new PID and network namespaces and no external route;
- empty allowlisted environment with scratch-local HOME/TMP/cache;
- read-only target snapshot, tools, root, proc, dev and run mounts;
- scratch-only writes;
- zero capabilities and no-new-privileges;
- cgroup memory/swap/CPU/PID limits;
- RLIMIT CPU/address-space/NPROC/file-size/file-descriptors/core plus wall timeout;
- termination of the whole process scope;
- bounded no-follow artifact promotion.

Run fixed system-only probes first. Hash and independently review the runner. Any changed helper, mount, tool identity, environment, fixture or limit needs fresh review.

### Pre-entry process limit

Compare the proposed UID-wide `RLIMIT_NPROC` with the host user's current process/thread count before namespace creation. This entry ceiling is not the sandbox's effective task budget. If it is too low, report `blocked_pre_entry`. A reviewed higher entry ceiling is acceptable only when the in-sandbox `pids.max`/`TasksMax` remains unchanged.

Never relax isolation merely to produce a pass.

## Runtime result record

Each `runtime-results.jsonl` record contains:

- `schema_version`, `execution_id`, `execution_origin` (`current_run|existing_artifact`), requested check and linked record/patch IDs;
- source commit/tree/archive and dirty-overlay hashes;
- runner/runtime/helper hashes and review identity;
- profile and semantic level: `parser|native_unit|instruction_harness|emulator_transaction|local_integration|fuzz|deployment_verification`;
- exact argv and argv hash;
- tool/dependency/fixture identities;
- network policy and observed route state;
- positive wall/CPU/memory/PID/file-size/file-descriptor/disk limits;
- start/end, exit status, signal, timeout and termination;
- `project_code_executed`;
- tests discovered/started/passed/failed/errors/skipped/filtered/not-run;
- status: `pass|fail|blocked_pre_entry|blocked_dependency|blocked_toolchain|blocked_fixture|blocked_environment|timeout|cancelled|infrastructure_error`;
- failure stage and normalized reason;
- log/artifact paths, sizes and hashes;
- assertion failures separated from infrastructure failures;
- explicit assertion IDs/outcomes/evidence hashes;
- baseline, overlay and effective source digests plus the exact reviewed patch-ID → overlay-digest map;
- stale-artifact prevention and an independent hash-bound evidence review.

For test-oriented results, `started = passed + failed + errors + skipped` and `discovered = started + filtered + not_run`. A `pass` has exit status zero, no timeout, no failed/error/not-run tests, and at least one started test or checked assertion. Current-run execution requires a hash-bound accepted sandbox review even when the command is blocked before project entry. Current non-deployment runs use `denied_no_route`; deployment verification uses explicitly authorized read-only networking. Source-only mode has no runtime-result records. CI-evidence records are existing artifacts rather than new execution and may record `observed_unknown` when old network controls cannot be established.

Do not collapse partial counts. `47 passed, 8 errors` is not pass. An interrupted auto-install is `blocked_dependency` with tests not run. A missing CA bundle is `blocked_environment`, not a source assertion failure.

## Semantic labels

- Native unit tests cover the compiled host code and selected features.
- Mollusk is an instruction harness; an instruction chain is not a full Solana transaction.
- LiteSVM is emulator-transaction evidence for the pinned VM/feature/sysvar/program artifact.
- Surfpool can be local integration evidence, but normal fork behavior may fetch remote state. Use only a pinned offline snapshot in the no-route sandbox.
- A full local validator has different fidelity and cost; name it explicitly.
- A deployment comparison is separate and requires network authorization.

Never merge these labels into generic “runtime verified.”

## Optional fuzz mode

Use only when explicitly requested.

- Pin exact source/tag, binary, harness review, engine/version, corpus, seed, workers, duration, limits, stop conditions and artifact root.
- Prefer an existing owner-supplied harness.
- Keep the run offline.
- Record invariant set and coverage separately from execution count.
- A failure stops that target at the minimum retained artifact for source-fix triage. Do not extend it into exploit development or replay it live.

## Optional tool adapter contract

Every adapter declares:

```json
{
  "id": "tool-id",
  "phase": "dependency|static|dynamic|formal|coverage|release",
  "default_enabled": false,
  "execution_required": true,
  "network": "forbidden",
  "target_writes": false,
  "scratch_writes": true,
  "required_commands": [],
  "required_inputs": [],
  "license": "",
  "output_formats": ["json"],
  "timeout_seconds": 300,
  "normalization": "lead-only",
  "limitations": []
}
```

Discover path/version only. Never install or fetch. Capture stdout/stderr, status, timeout/OOM/signal, hashes and tool/environment identities. Distinguish `pass`, `lead`, `unsupported`, `blocked`, `tool_error`, and `not_run`.
