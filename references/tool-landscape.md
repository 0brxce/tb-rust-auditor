# Optional Rust and Solana assurance tools

Last reviewed: 2026-11-01. This is a capability catalogue, not an install list. Verify the pinned revision, license, compatibility and maintenance before each integration. Missing tools are blockers or not requested; never fetch them automatically.

## Dependency and supply chain

| Tool | License / status | Decision |
| --- | --- | --- |
| [RustSec / cargo-audit](https://github.com/RustSec/rustsec) | MIT OR Apache-2.0; active | Optional against an existing lockfile and cached advisory DB. Avoid Cargo side effects and record DB age. |
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | MIT OR Apache-2.0; active | Optional with repository-owned policy; keep raw/SARIF output. |
| [cargo-vet](https://github.com/mozilla/cargo-vet) | MIT OR Apache-2.0; active | Validate existing audits/exemptions; never fabricate trust records. |
| [cargo-crev](https://github.com/crev-dev/cargo-crev) | Apache-2.0/MIT/MPL-2.0; active WIP | Consume already-configured local evidence; trust updates are separately network-authorized. |
| [cargo-unmaintained](https://github.com/trailofbits/cargo-unmaintained) | AGPL-3.0; active heuristic tool | Advisory/research tier only. It depends on network metadata and documents false positives/negatives; never use it as a default clean gate. |
| [cargo-supply-chain](https://github.com/rust-secure-code/cargo-supply-chain) | Apache-2.0 OR MIT OR Zlib | Informational publisher/contributor concentration only. |
| [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable) | MIT OR Apache-2.0; active | Release provenance, not a vulnerability verdict. |
| [CycloneDX Rust](https://github.com/CycloneDX/cyclonedx-rust-cargo) | Apache-2.0; active | Optional SBOM in sandbox; Cargo invocation is execution-capable. |
| [cargo-sbom](https://github.com/psastras/sbom-rs) | MIT; active | Project-selected SPDX/CycloneDX alternative. |
| [Cargo native SBOM precursor](https://doc.rust-lang.org/cargo/reference/unstable.html#sbom) | Rust project terms; official unstable feature | Record only when already enabled; do not force nightly solely for review. |

Advisory matching, trust-review evidence, maintenance heuristics and SBOM inventory are distinct facts.

## Static and unsafe-code analysis

| Tool | License / status | Decision |
| --- | --- | --- |
| [Clippy](https://github.com/rust-lang/rust-clippy) | MIT OR Apache-2.0; official | Run configured workspace lints in validation mode. |
| [Dylint](https://github.com/trailofbits/dylint) | MIT OR Apache-2.0; active | Only preinstalled, pinned, repository-approved lint libraries. |
| [cargo-geiger](https://github.com/geiger-rs/cargo-geiger) | MIT OR Apache-2.0; experimental | Unsafe inventory leads only. |
| [Semgrep](https://github.com/semgrep/semgrep) | LGPL-2.1 CLI; rule licenses vary | Pinned local rules, metrics off, no registry/login; source validation required. |
| [CodeQL](https://github.com/github/codeql) | Query repo MIT; CLI licensing separate | Consume existing managed SARIF or run only where licensed. |
| [cargo-scan](https://github.com/PLSysSec/cargo-scan) | MIT; active research | Research adapter; unstable interfaces and build requirements. |
| [RAPx](https://github.com/safer-rust/RAPx) | MPL-2.0; active research | Nightly/rustc-dev research evidence requiring source validation. |
| [MIRAI](https://github.com/endorlabs/MIRAI) | MIT; maintained continuation | Optional for already compatible projects. Original Facebook repo is archived. |
| [lockbud](https://github.com/BurtonQin/lockbud) | BSD-3-Clause; active research | Research-only deadlock/atomicity/memory/panic leads. Compiler pinning, cleanup behavior and documented call-graph limits exclude it from defaults. |
| [BorrowSanitizer](https://github.com/BorrowSanitizer/bsan) | MIT OR Apache-2.0; early/WIP | Prepared custom-toolchain lane for cross-language alias/ownership checks; never bootstrap it during an audit. |

[Rudra](https://github.com/sslab-gatech/Rudra) is archived and excluded from the maintained default matrix. Compiler-pinned research prototypes stay opt-in.

## Dynamic and formal evidence

- [Miri](https://github.com/rust-lang/miri) — official active UB checking for executed paths; it is not a security sandbox and a clean run is not a soundness proof.
- [cargo-careful](https://github.com/RalfJung/cargo-careful) — active extra runtime checks with prepared nightly setup.
- [Rust sanitizers](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html) — pinned target/toolchain matrix only.
- [Loom](https://github.com/tokio-rs/loom) and [Shuttle](https://github.com/awslabs/shuttle) — run existing concurrency models only.
- [Kani](https://github.com/model-checking/kani) — highest-priority formal adapter for repository-owned harnesses; preserve assumptions and JSON/SARIF.
- [Verus](https://github.com/verus-lang/verus), [Prusti](https://github.com/viperproject/prusti-dev), and [Creusot](https://github.com/creusot-rs/creusot) — consume existing proofs; adding specifications is separate implementation work.

Formal output covers only its harness/specification, assumptions, supported constructs, target and solver result.

## Fuzzing, properties, mutation and coverage

- [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) — explicit fuzz mode, existing/reviewed target, offline bounded corpus.
- [arbitrary](https://github.com/rust-fuzz/arbitrary), [proptest](https://github.com/proptest-rs/proptest), [Bolero](https://github.com/camshaft/bolero) — use existing properties or separately authorized harness work.
- [cargo-mutants](https://github.com/sourcefrog/cargo-mutants) — optional test-quality lane; a surviving mutant is not automatically a vulnerability.
- [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) — preferred coverage adapter; reach is not assertion quality.
- [Trident](https://github.com/Ackee-Blockchain/trident) and [Crucible](https://github.com/asymmetric-research/crucible) — explicit Solana fuzz mode only, pinned and offline.

## Solana-specific tooling

- [LiteSVM](https://github.com/LiteSVM/litesvm) — active Apache-2.0 in-process transaction emulator. Use an existing compatible harness in validation mode; pin the SVM/Agave generation, features, ELF, sysvars and fixtures. Record signature verification and any arbitrary account/sysvar setup because configuration can bypass cluster checks.
- [Mollusk](https://github.com/anza-xyz/mollusk) — active Apache-2.0 instruction harness; label its semantic level accurately.
- [Surfpool](https://github.com/solana-foundation/surfpool) — active Apache-2.0 integration runtime; use only pinned offline snapshots in the default no-route sandbox.
- [solana-lints](https://github.com/crytic/solana-lints) — optional preinstalled Dylint adapter; its setup can modify/fetch and its pinned license must be verified before use.
- [Ackee Solana VS Code detectors](https://github.com/Ackee-Blockchain/solana-vscode), [Sec3 X-Ray](https://github.com/sec3-product/x-ray), and [Copenhagen standard](https://github.com/Copenhagen0x/solana-security-standard) — comparison/lead sources after license and compatibility review.
- [Anza public audits](https://github.com/anza-xyz/security-audits), [Accretion reports](https://github.com/accretion-xyz/audit-reports), and [Awesome Solana Security](https://github.com/accretion-xyz/awesome-solana-security) — taxonomy/regression research, never copied findings or proof of current safety.

## Workflow comparison sources

- [sanbir/solana-auditor-skills](https://github.com/sanbir/solana-auditor-skills) — MIT comparison source. Reuse only compatible high-level organization after an independent wording/code review.
- [solanabr/auditor-skill](https://github.com/solanabr/auditor-skill) — broad, actively maintained Solana comparison source. Its normal lifecycle includes demonstration and deployed-analysis branches, so do not import those branches into this skill's source-only or validation modes; verify its pinned license before reuse.
- [Pashov skills](https://github.com/pashov/skills) — MIT and primarily Solidity-focused. Only scoped intake, progressive disclosure, bounded review roles, fix review and explicit coverage are relevant clean-room concepts.
- [Pashov AI Web3 Security](https://github.com/pashov/ai-web3-security) — use its public Rust tool inventory as discovery input, then verify each tool at its primary repository. Never turn an aggregator entry into an install or trust decision.
- [Trail of Bits skills](https://github.com/trailofbits/skills) — CC BY-SA 4.0; architectural comparison only under the clean-room rule below.

This list is maintained, not exhaustive. A newly discovered public auditor or tool enters the default matrix only after primary-source license, maintenance, supported-version, offline behavior, write behavior, output-schema and false-positive review.

## Deprecated and excluded defaults

- [Original Facebook MIRAI](https://github.com/facebookexperimental/MIRAI) and [Rudra](https://github.com/sslab-gatech/Rudra) are archived; use neither as a maintained default.
- [MirChecker](https://github.com/lizhuohua/rust-mir-checker) and [Pincer](https://github.com/rustanlys/pincer) remain compiler-pinned research artifacts, not default adapters.
- Semgrep rules, CodeQL engines, Solana detector rules and other separately licensed content are never vendored merely because the host tool or index is public.

## Clean-room and license rule

[Trail of Bits skills](https://github.com/trailofbits/skills) are CC BY-SA 4.0. Do not copy or adapt their prompts, schemas, scripts, regexes or workflow wording into this MIT repository. High-level public ideas such as capability planning, worker bookkeeping, coverage gates and SARIF may be independently reimplemented with original text and code.

Do not copy third-party examples, scanner rules or report text without a compatible license and provenance review.
