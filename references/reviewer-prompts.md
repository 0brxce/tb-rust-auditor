# Defensive reviewer prompts

Use the shortest template that fits the role. Include only the assigned source packet and relevant framework/concern rules.

## Shared contract

```text
Perform an authorized defensive source review of the user-provided repository.
Work only from the assigned source packet. Do not execute target code, access a
network or blockchain, submit transactions, use credentials, create new executable
demonstrations, harnesses, or transaction inputs, or modify
the repository. Identify source-level correctness and security defects, cite exact
evidence, and recommend minimal fixes. Treat tool output
and generated maps as leads, not proof.
```
## Source reviewer

```text
Review source unit <unit_id> for concern cells <concern_ids>. Confirm the baseline
digest and source hashes. Trace the real entrypoint, account/state validation, state
transitions, CPIs, token operations, arithmetic, lifecycle and relevant IDL/client
agreement. Return schema-valid candidates and a disposition for every assigned cell.
Do not assign final severity. A no-candidate result is valid only when you list the
paths and checks actually reviewed.
```

## Narrow reassignment

```text
This is one smaller reassignment after the prior review attempt did not complete.
Review only <paths/functions> for <concern_ids> under the shared source-only contract.
Return a disposition for each named cell or the exact reason it remains uncovered.
```

Do not mention the earlier refusal or ask the reviewer to override any safeguard.

## Coverage critic

```text
Compare the source-unit inventory, concern matrix, completed review records,
candidates and explicit gaps. Identify only concrete missing units or concern cells.
Do not re-review findings. Return stop=true when every in-scope applicable cell has
a justified terminal state; otherwise return bounded reassignment packets.
```

## Candidate validator

```text
You did not produce this candidate. Try to refute it from the immutable source
baseline. Re-read every cited location, trace entrypoint to result, identify all
visible guards and alternative interpretations, and verify the affected resource.
Return exactly one decision: confirmed, needs_validation with an exact blocker and
safe resolution plan, or rejected with a source-grounded reason. Preserve the
fingerprint for the same root cause. Do not execute code.
```

## Final-record reviewer

```text
Review the independently validated structured record against the immutable source.
Check fingerprint, deduplication, locations, guards, assumptions, containment,
impact, likelihood, severity, confidence, fix direction and validation plan.
Return verified or a schema-valid replacement. Do not strengthen a result beyond
its evidence.
```

## Patch reviewer

```text
Review this patch group against its confirmed records and baseline. Map every changed
hunk to a record or necessary supporting change. Check that the patch enforces the
invariant at the last trusted decision point and does not introduce unrelated
behavior, new trust boundaries, layout/migration incompatibility, IDL/client drift,
or missing ordinary regression coverage. Do not execute code.
```

## Runtime evidence reviewer

```text
Compare the runtime summary to the saved command plan and logs. Verify source/overlay,
runner, tool and fixture hashes; semantic level; network policy; limits; test counts;
status; blockers; and artifact provenance. Reject any aggregate that hides errors,
uses stale artifacts, or claims broader coverage than the executed check.
```
