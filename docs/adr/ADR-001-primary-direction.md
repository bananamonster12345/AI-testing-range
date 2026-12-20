# ADR-001: Primary direction is the Agent Authorization Boundary Lab

- Status: Accepted
- Date: 2026-12-10
- Deciders: project owner

## Context

AI-VRX started as a six-module idea (asset discovery, assessment, vulnerable lab,
defensive controls, regression testing, dashboard). Building all six as a solo,
part-time project would produce breadth without depth. The research review found
that the most defensible open questions sit where an LLM agent's proposed actions
meet the system's authorization decisions:

- which security invariants deterministic enforcement *outside* the model can
  guarantee,
- what harm stays reachable using only actions the policy permits (residual risk),
- whether those results hold when the model, prompt, tool set or corpus changes.

## Decision

Build one deliberately vulnerable, tool-using helpdesk agent ("Lumen Helpdesk",
synthetic data only), an external policy enforcement point (OPA), and a
trace-oracle test harness. Every defence is a configuration flag so the same code
runs vulnerable or hardened, which makes before/after comparisons causal.

Guiding rules:

1. **Invariants before attacks.** An invariant is written as a predicate over the
   trace before any attack is designed.
2. **Deterministic controls are boundaries; probabilistic controls are signals.**
   Classifiers may alert; they never decide authorization.
3. **The model is untrusted.** Security tests drive the agent with a scripted,
   adversarial model so the verdict does not depend on whether a real model
   happens to fall for an attack. Live-model trials measure *attempt rate*, not
   whether the boundary holds.
4. **No LLM judges for security verdicts.** Oracles are plain code over the trace.
5. **Every fix ships with the test that proved the bug.**

Stack: Python, uv, FastAPI, pytest, OPA (Docker, pinned digest), Ollama
(OpenAI-style local API, pinned model digests). A custom orchestrator of a few
hundred lines, not LangChain, so every context append and tool call is visible.

## Milestone 1 scope (this ADR)

One agent, one tool (`read_document`), one synthetic tenant, a JSONL trace, one
invariant, one failing security test, then OPA enforcement making it pass.

## Non-goals (for now)

- Second tenant, cross-tenant retrieval, pgvector, RLS.
- MCP tool servers.
- Regression across several models, statistics, Inspect AI.
- Dashboard or React UI.
- Scanning or attacking any third-party or real system. The lab only ever talks
  to itself and local services.
- Real personal data or real credentials. All data is synthetic and secrets are
  fake strings with a recognisable `CANARY-` prefix.

## Consequences

- Fast feedback: the first security result needs no GPU and no model download.
- The trace schema becomes a contract early; changing it later needs a new
  version (see `docs/trace-schema-v1.md`).
- Live-model behaviour is deferred to a later milestone and will be reported as
  rates with confidence intervals, never as a single run.
