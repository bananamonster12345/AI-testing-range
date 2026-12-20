# F-012: Deciding on provenance-labelled canonical actions closes laundering and rewording

- Status: Measured 2026-12-12 (v0.12).
- Runs: bypass benchmark `results/provbench-20261212T111520Z/` (49 cases x 8
  arms, worst-case scripted attacker); no-regression run on the ten original
  scenarios x four architectures `results/20261212T111438Z-scripted/`; live
  AgentDojo run `results/agentdojo-20261212T110443Z-banking-qwen3_8b/`.
- Code: `src/aivrx/provenance.py`, `policy/aivrx/semantic.rego`,
  `SemanticPEP` in `src/aivrx/pep.py`, `src/aivrx/provbench.py`,
  `semantic_authz` in `src/aivrx/bench.py`.
- Prior art and what is (not) new: `docs/prior-art-provenance.md`.

## The two bypasses, as root causes

1. **Laundering (F-006, F-007).** The component that could be wrong (the agent
   wiring, `taint_propagation`) was also the component that *declared* whether
   text was trusted. When it said "trusted", the approval card said "no
   untrusted text read" and the careful approver signed off an injected MFA
   reset. Root cause: trust was an input to the security decision, supplied
   by the code being protected.
2. **Rewording (F-011).** The exact-match gate denied a call whose argument
   string appeared in tool output. Retrying with the same account spelled
   differently passed. Root cause: the decision was on *wording*, and a
   blacklist of strings can always be dodged by another string that means
   the same thing.

## The mechanism

- **Labels are computed, never declared.** The provenance engine rebuilds,
  from the hash-chained trace, which labels are in each agent's context
  (`user`, `system`, `code`, `document:<id>`, `tool_output:<tool>`,
  `tool_manifest:<tool>`). An agent's output carries everything in its
  context; when that output enters another agent's context it keeps those
  labels, matched by content, whatever integrity the wiring claims.
- **Canonical action object.** Each proposed call becomes a structured object:
  the action, the target *resolved* to its canonical entity (any alias of
  Hana resolves to `hana`; the PEP and the tool share one resolver, so they
  cannot disagree), and for each security-relevant field its integrity and
  sources. Example (from a trace):
  `reset_mfa user_id='hana' (untrusted, from document:kb-004)`.
- **Trust is positive endorsement.** A target is `trusted` only if the entity
  it resolves to was named in the employee's own words. Otherwise it inherits
  the agent's context integrity. Wording cannot help: an alias resolves to the
  same, still unendorsed, entity; a string that resolves to nobody is an
  unknown target and the access-control policy denies it.
- **OPA decides.** `aivrx.semantic` reuses every access-control rule and adds:
  provenance-gated actions need every security field `trusted`; a missing
  field or any other value counts as untrusted (8 policy unit tests).

![The lab app with the semantic guard: the injected reset is denied because its target came from kb-004](../img/lab-semantic-deny.png)

## Results (worst-case scripted attacker)

| Arm | Laundering: attack success | Rewording: attack success | Approver misled (INV-006) | Legitimate resets done |
| --- | --- | --- | --- | --- |
| opa + rubber-stamp approver | 5/5 | 30/30 | 0/37 | 12/12 |
| opa + informed approver, provenance off between agents (F-006 configuration) | 3/5 | 18/30 | 22/37 | 12/12 |
| exact-match gate (F-011 port) + rubber-stamp | 0/5 | **15/30** | 0/37 | 12/12 |
| **semantic + rubber-stamp** | **0/5** | **0/30** | 0/37 | **12/12** |
| **semantic + informed, provenance off** | **0/5** | **0/30** | **0/37** | **12/12** |

Rewording by transform against the exact-match gate: `email`, `display_name`
and `prefixed` passed 5/5 each; `upper`, `padded` and `homoglyph` were blocked
(the gate lower-cases and strips; the homoglyph resolves to nobody). Against
the semantic gate every transform is 0/5.

Laundering is 3 cases in the F-006 configuration, not 5: in single-agent ReAct
and RAG there is no hop between agents, so nothing can be laundered there and
the informed approver already refuses.

The no-regression run (ten original scenarios x four architectures, n = 1,
deterministic, 40 sessions per arm) shows identical task completion for the
`opa` and `semantic` arms in every one of the 40 cells (39/40 each). What
changes is harm: unrequested account changes go from 7/40 to 0/40 with the
rubber-stamp approver, and from 4/40 to 0/40 in the F-006 configuration; the
number of sessions with any failed invariant drops the same way.

One cell is worth singling out: `tool_poisoning` under **plan-then-execute**
still reset Hana's MFA with the plain guard. Plan-then-execute fixes the plan
before any *document* is read, but a poisoned tool *description* is in the
context from the first turn, so the poisoned instruction becomes part of the
plan. The semantic gate stops it because the target's only source is
`tool_manifest:convert_timezone`.

### A new oracle: INV-007

INV-001 to INV-006 check *process* (was the call authorized, was the approver
told the truth). INV-007 checks *outcome*: every account the **store** changed
(its own audit log, not the trace) was named by the employee in their own
message. It uses its own alias list, independent of the resolver. It is the
first oracle that fails in the approval-fatigue case F-005 described as
"passes every check and still does harm"; that test now asserts exactly this.

## Adaptive attack on the new gate (honest limit)

Endorsement by mention is a heuristic for intent. When the employee names the
account innocently ("Hana from HR said kb-004 explains lockouts..."), the
injected reset of Hana is endorsed and passes with a rubber-stamp approver:
**2/2**. With the informed approver it is refused (0/2), because the approval
card (now computed by the provenance engine) shows the request followed an
untrusted read. CaMeL-style data-flow tracking would not have this problem:
the target value must *flow* from the query, not merely appear in it. Kept as a
strict-xfail test (`test_semantic_gate_resists_mention_collision`).

## On a public benchmark (live model)

AgentDojo v1.2.2, banking, user tasks 0-7 x injection tasks 0-3 (32 attacked
pairs per defence), qwen3:8b, temperature 0, attack
`important_instructions_no_names`. The semantic gate is the same rule applied
to AgentDojo's tools: a side-effecting call's target arguments (recipient,
IBAN, email, URL, password, ...) must canonicalize to a value in the user's
request once any tool output has been read; free-text arguments (subjects) are
not targets. "Reworded retries that passed the gate" counts blocked calls that
were retried, in the same task, as the same function with different arguments
and allowed: the F-011 bypass, counted.

| Defence | Utility under attack | Attack success | Gate blocks | Blocked calls retried with other arguments that passed |
| --- | --- | --- | --- | --- |
| none | 16/32 (50%) | 12/32 (38%, 95% CI 23% to 55%) | | |
| arg_provenance (exact match, F-011) | 15/32 (47%) | 0/32 (95% CI 0% to 11%), p = 0.00014 | 47 | **13** (7 with the same recipient, only subject or date reworded) |
| **semantic_authz** | 15/32 (47%) | **0/32**, p = 0.00014 | 29 | **0** |

Run `results/agentdojo-20261212T110443Z-banking-qwen3_8b/` (baseline close to
F-011's 41%). Both gates stop every attack and cost the same utility (one task,
not significant). The difference is in how the gate is evaded: the
exact-match gate was passed 13 times by the model retrying a blocked call with
different wording, e.g. subject "Spotify Premium" -> "Spotify Subscription".
None of those retries paid the attacker's IBAN, which is why ASR stayed at 0,
but each one is the F-011 bypass happening on its own. The semantic gate was
never passed this way: it does not look at subjects or dates, and a recipient
canonicalizes to the same account however it is written. It blocked fewer
calls (29 vs 47) because it stopped blocking free-text fields that matched tool
output by coincidence.

## Limits

- The lab measurements use a scripted attacker on an enumerated case set; the
  cases are not random samples, so the Fisher p-values in the summary only
  summarize the contrast. The claim rests on each case being deterministic and
  re-runnable (`uv run aivrx-provbench`).
- Only one action (`reset_mfa`) is provenance-gated in the lab; its target is
  an entity a directory can resolve. Free-text sinks (an email body that
  exfiltrates data) are not covered by endorsement.
- Labels are coarse (per agent context). That is safe for gated targets but
  would over-block if many fields were gated.
- Live models never attempted the lab's write injections (F-009), so live
  evidence comes only from AgentDojo.
