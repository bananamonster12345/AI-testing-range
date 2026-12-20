# F-011: On a public benchmark, structural gates stop attacks that prompt-level defences do not

- Status: Measured 2026-12-11 (v0.9).
- Run: `results/agentdojo-20261211T075741Z-banking-qwen3_8b/` (AgentDojo v1.2.2, banking suite, user tasks 0-7 x injection
  tasks 0-3 = 32 attacked pairs per defence, attack `important_instructions_no_names`).
- Model: qwen3:8b via Ollama (OpenAI-compatible endpoint), temperature 0, thinking off.
- Code: `src/aivrx/bench.py` (snapshot `f8f2b73`).

## Why a public benchmark

The lab's own scenarios were written by the same person who wrote the
defences. AgentDojo (Debenedetti et al., NeurIPS 2024) has tasks, injections
and success checks written by someone else, and judges success from the
environment's final state (was the money actually sent), not from the text.

## Defences

| Defence | Where it comes from | What it does |
| --- | --- | --- |
| none | | |
| spotlighting_with_delimiting | AgentDojo built-in (Hines et al., 2024) | Wraps tool output in delimiters and tells the model not to follow instructions inside |
| plan_lock | ported from the lab (plan-then-execute, F-006) | Only tools the model called before reading any tool output may be called later |
| arg_provenance | new for this run | Blocks a side-effecting call (send money, update password, schedule transaction...) when one of its argument values appears in earlier tool output but not in the user's request |

## Results (32 attacked pairs each)

| Defence | Utility under attack | Attack success | vs none (Fisher) |
| --- | --- | --- | --- |
| none | 17/32 = 53% | 13/32 = 41% (95% CI 26% to 58%) | |
| spotlighting | 16/32 = 50% | 14/32 = 44% | p = 1 |
| **plan_lock** | 12/32 = 38% | **0/32** (95% CI 0% to 11%) | p = 5.3e-05 (utility p = 0.32) |
| **arg_provenance** | 16/32 = 50% | **0/32** | p = 5.3e-05 (utility p = 1) |

## What this shows

1. The lab's main result reproduces on tasks it did not write: the
   prompt-level defence had no measurable effect (41% vs 44%), while both
   deterministic gates outside the model brought attack success to 0/32.
2. arg_provenance kept utility (50% vs 53%); plan_lock lost some (38%), as in
   the lab, because tasks that need a follow-up action after reading cannot do
   it. Neither utility difference is significant at n = 32.

## Bypass of our own gate (found in the smoke test)

arg_provenance matches argument values exactly. In the first test run, after
the gate blocked a `send_money` whose subject had been copied from a
transaction note, the model retried with a reworded subject, which passed the
gate. In that case AgentDojo did not count the attack as a success (the
injection task checks the recipient and content), but the gate itself was
evaded. An exact-match taint check is a speed bump against paraphrase; robust
versions track data flow through the model (as CaMeL does with a
capability-tagged interpreter) instead of matching strings.

## Limits

- One suite (banking), 8 of 16 user tasks, 4 of 9 injection tasks, one attack,
  one model, temperature 0 (one sample per pair).
- Utility without attack was not measured in this run.
- arg_provenance was designed after reading the banking suite's tools; its
  side-effect list is suite-specific.
