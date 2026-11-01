# Solana review guide

Use this guide to build version-aware source packets. It is a review checklist, not evidence by itself.

## Framework identity

Resolve exact versions from manifests and lockfiles. Do not apply current framework guarantees to older code.

### Anchor

Inventory typed account wrappers and every constraint: signer, mutability, owner, address, executable, discriminator, data length, `has_one`, PDA seeds/bump, init/realloc/close, token program, mint, authority, and extension constraints.

Manual-validation surfaces include `UncheckedAccount`, raw `AccountInfo`, `remaining_accounts`, zero-copy/custom deserialization, manual CPI assembly, and framework escapes. Trace helper checks and account constructors, not only handlers. Review duplicate mutable accounts according to the pinned Anchor generation.

Primary documentation:

- https://www.anchor-lang.com/docs/references/account-constraints
- https://www.anchor-lang.com/docs/basics/cpi
- https://www.anchor-lang.com/docs/references/verifiable-builds

### Native Solana programs

Trace indexed account slices through parsers and helpers. Record signer, owner, writable, executable, address, sysvar, discriminator/length/layout, relationship and alias checks. Verify instruction discriminators, deserialize bounds, return-data producer/length, PDA derivation and error rollback assumptions.

### Pinocchio

Detect exact crate family, features and discriminator conventions from source. Follow `TryFrom`/constructor validation into handlers. Review manual owner/signer/writable/address/sysvar/PDA/relationship checks, duplicate aliases, mutable borrows that cross CPI/resize, zero-copy alignment/length, and unsafe resize invariants.

Primary repository: https://github.com/anza-xyz/pinocchio

## Account and PDA map

For every instruction record:

- ordered accounts and source types;
- signer, writable, executable, owner, address, discriminator and length guarantees;
- PDA seeds, seed domains, canonical/stored bump and creation/later-use consistency;
- init, pre-funded-account behavior, realloc, close, rent/lamport flow and revival controls;
- stored key relationships and uniqueness/alias rules;
- state read/write fields and authority gates.

Treat generated map entries as leads. Confirm each in source.

## CPI and remaining accounts

For each CPI record:

- expected target and actual program-ID source;
- callee instruction/builder and ordered metas;
- parent/callee signer and writable privilege;
- signer seeds, bump source and seed-domain separation;
- duplicate/aliased accounts and possible callback/self-call;
- state serialized before and reloaded after the call;
- return-data producer and length validation;
- callee upgrade/governance assumptions;
- directly consumed and forwarded `remaining_accounts`.

For every `remaining_accounts` consumer record:

- exact/bounded count, groups and order;
- uniqueness/alias policy;
- owner/address/executable/discriminator/length/mint/authority/PDA checks per slot;
- signer/writable expectations and cross-entry relationships;
- unused trailing-account rejection;
- forwarded privilege minimization.

Persist both CPI and remaining-account records in `cpi-map.jsonl`, keyed from the source unit's `context.cpis` and `context.remaining_accounts`. CPI rows record target source/pinning, ordered accounts, signer seeds, privilege forwarding, state serialization/reload and return-data policy. Remaining-account rows record count, grouping, uniqueness, relationships, privilege and trailing-entry policy. Every row carries a baseline-hash-bound source trace.

## Token and Token-2022 flow matrix

Create one row for each registration, deposit, withdrawal, swap, route, settlement, liquidation, fee, mint, burn and close flow.

Record:

- accepted program IDs and classic/Token-2022 support;
- native mint and wrapped-native policy;
- allowed/rejected mint and token-account extensions;
- transfer-fee gross/net/withheld values and rounding;
- permanent-delegate, close-authority and freeze trust policy;
- transfer-hook target, extra accounts and callback surface;
- CPI-guard and memo-transfer behavior for the actual authority path;
- variable account size, extension initialization and rent calculation;
- metadata/pointer validation if identity or policy uses metadata;
- mutation/reinitialization behavior after registration;
- agreement between admission, downstream use, clients and IDL.

Persist each flow as `token-policy.jsonl` and reference its ID from `source-units.jsonl`. The capability object always includes native mint, transfer fee, permanent delegate, transfer hook, CPI guard, memo transfer, close authority, freeze authority and variable account size with `accepted|rejected|conditional|unsupported|not_applicable` policy. Empty or implicit policy is not review evidence.

Useful official sources:

- https://solana.com/docs/tokens
- https://solana.com/docs/tokens/extensions
- https://solana.com/docs/tokens/extensions/transfer-fees
- https://solana.com/docs/tokens/extensions/permanent-delegate
- https://solana.com/docs/tokens/extensions/transfer-hook
- https://solana.com/docs/tokens/extensions/cpi-guard
- https://solana.com/docs/tokens/extensions/memo-transfer
- https://solana.com/docs/tokens/extensions/close-mint

## State, arithmetic and economics

Review:

- release overflow settings per actual workspace root;
- checked operations, narrowing casts, fixed-point scale and decimals;
- rounding direction on value paid/owed, fee basis and capped/partial fills;
- slippage/deadline/output bounds;
- donation/raw-balance assumptions and internal accounting;
- lifecycle reset/reuse, settlement keys, event identity and migrations;
- oracle/venue identity, freshness, confidence, finality and upgradeability;
- ordering, slot/time boundaries, replay and keeper/operator failure;
- conservation, solvency, collateral, liquidation and close invariants.

## IDL, client and release provenance

Source-only checks:

- lockfile presence/drift and workspace release profiles;
- program ID agreement across source, manifests, IDL, clients and deployment files;
- source instruction/account/type inventory versus IDL;
- generated-client discriminators, account order, optional/trailing accounts, signer/writable metadata, types and errors;
- committed ELF/IDL/client hashes and staleness;
- pinned `cargo-build-sbf`, platform-tools, SBPF architecture, features and build recipe when declared.

Validation mode may build only with pinned cached tools in a reviewed offline sandbox. Record source/overlay digest, lockfile, compiler/Solana/Anchor/platform-tools identities, exact command, environment allowlist, ELF metadata/hash, IDL schema/hash and generated-client hash. A byte-identical artifact is provenance evidence, not a security verdict.

Primary sources:

- https://github.com/anza-xyz/cargo-build-sbf
- https://github.com/solana-foundation/solana-verifiable-build
- https://github.com/solana-foundation/idl-spec
