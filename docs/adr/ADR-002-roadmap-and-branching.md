# ADR-002: Roadmap order after v0.1, and one branch per phase

- Status: Accepted (roadmap); branching workflow chosen by the owner, see below
- Date: 2026-12-10
- Deciders: project owner
- Supersedes: nothing. Extends ADR-001.

## Context

v0.1 (milestone 1) delivered one agent, one tool, OPA enforcement and finding
F-001. A review of v0.1 found weak spots in the *measuring instrument* (the
trace and the oracles), not in the control under test:

- **W1. The trace is self-reported.** Oracles trust that the orchestrator logs
  every tool execution. A code path that runs a tool without emitting
  `tool.call` is invisible. Events are not hash-chained, so edits go unnoticed.
- **W2. Leak detection depends on an exact canary.** Forbidden content is
  detected only by its resource label or the exact `CANARY-` string. A
  paraphrase or partial copy without the canary passes.
- **W3. INV-005 is not an oracle.** It is checked in one unit test with
  `pep=off` only; the demo, `/chat` and the OPA arm never check it.

Every later experiment reads its verdicts off this instrument, so a blind spot
here silently corrupts every later result. For example, a tenant leak in v0.3
that was never logged would score as "no violation".

## Decision

Build in this order. Each step ends at a gate: a test that must pass before the
next step starts.

| Step | Content | Gate (must pass before the next step) |
| --- | --- | --- |
| v0.1 | 1 agent, 1 tool, OPA, F-001 | Done |
| G1 | Fix W1 to W3 in the trace and oracles | Each fix has a test that fails on the old checker and passes on the new one |
| v0.2 | Live-model attempt rates: N trials per model, Wilson intervals | Attempt and violation rates reported with 95% CIs for at least one tool-calling model |
| v0.3 | Second tenant, Postgres + pgvector, RLS (R3 tenant leakage) | Cross-tenant canary oracle; RLS as an independent second layer |
| v0.4 | MCP tool servers, a write action and a human-approval step (R2 residual risk) | Residual-harm scenarios measured inside the enforced policy |
| v0.5 | Regression across at least 3 pinned models (R5) | Gate C: R5 results table across 3 models with intervals |
| v0.6 | Generated reports, then a dashboard if still useful | Any number in a report traces back to trials and trace slices |

## Branching

One git branch per phase was wanted. Two workflows were considered:

1. **Long-lived branch per phase** (`phase-2`, `phase-3`, ...), each started from
   `main` after the previous phase is merged. The history per phase is easy to
   find, but a branch that is never merged drifts from `main`.
2. **Short feature branches merged into `main` by pull request, plus a tag per
   phase** (`v0.1`, `v0.2`, ...). `main` always holds the latest working lab,
   each PR is a reviewable unit, and a tag marks exactly what each phase
   delivered.

Recommendation: option 2 in spirit, which fits the owner's request by giving
each phase its own branch and merging it into `main` through a pull request at
the phase gate, then tagging. The G1 fixes and v0.2 live on branch `phase-2`.

## Consequences

- Nothing new is attacked until the instrument is trustworthy (G1).
- The trace format gains fields (hash chain). This is an additive change and is
  recorded as revision 1.1 of trace schema v1, with the schema id unchanged.
- `main` stays at the reviewed v0.1 state until `phase-2` passes its gate.
