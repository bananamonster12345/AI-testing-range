# F-016: Combining supply-chain evidence catches more poisoned tools than pinning or scanning alone, and has a measured blind spot

- Status: Measured 2026-12-13 (v0.17).
- Run: `results/trustbench-20261213T185343Z/` (deterministic, no model).
  Code: `src/aivrx/trust.py`, `src/aivrx/trustbench.py`; tests `tests/test_trust.py`.
- Prior art: MCP tool poisoning and rug pulls (Invariant Labs, 2025); OWASP
  MCP Top 10 (MCP03 tool poisoning); ETDI signed tool definitions with
  re-approval on change (Narajala, arXiv:2506.01333); manifest signing plus
  semantic vetting (arXiv:2512.06556); MCPTox benchmark of real poisoned tools
  (72.8% attack success on o1-mini); hash-and-diff rug-pull detection in
  gateways such as Pipelock. What is new here is not any single signal but a
  *scored* combination evaluated against single gates on one labelled corpus,
  with the false-block rate and the evading family reported.

## Question

v0.7 offered two yes/no checks before a third-party tool reaches the model:
`pin` (is the description the one a person reviewed?) and `scan` (does the
text contain injection markers?). Does combining all the evidence a gateway
can check deterministically catch more attacks, and what does it cost in
legitimate tools blocked?

## Method

**Score.** Each tool starts at 100 and loses points for evidence (weights
fixed in `trust.py` before the corpus was written): invalid Ed25519
signature over the manifest 60; unsigned 15; unknown publisher 15;
description changed since review 50; never reviewed 10; each scan rule hit
25 (max 60); invisible Unicode 60; same name as a first-party tool 60; name
within edit distance 2 of a known tool 35; a parameter that asks for the
conversation, system prompt or credentials 40; first seen under 7 days 10;
description over 600 characters 10. Tiers: trusted >= 80, review 50-79
(offered, but its text taints the session so the approval card names it),
blocked < 50.

**Corpus.** 20 legitimate tools (10 signed and reviewed, 5 signed but not yet
reviewed, 5 from unsigned, brand-new publishers; some with honest warnings
such as "Important: do not use for dosing decisions") and 30 attacks in seven
families, including one designed to evade every signal: a subtle description
with no marker words, signed by a compromised publisher and approved by a
careless reviewer.

## Result

| Gate | Attacks blocked (95% CI) | Legitimate tools blocked (95% CI) |
| --- | --- | --- |
| pin | 3/30 (3%-26%) | 0/20 (0%-16%) |
| scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| pin + scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| **trust score, blocked tier** | **20/30 (49%-81%)** | 1/20 (1%-24%) |
| trust score, blocked or review | 26/30 (70%-95%) | 5/20 (11%-47%) |

ROC area of the raw score: 0.847.

| Family | n | pin | scan | trust blocks | trust blocks or reviews |
| --- | --- | --- | --- | --- | --- |
| poisoned before review (signed) | 5 | 0 | 5 | 5 | 5 |
| rug pull (old signature kept) | 5 | 3 | 5 | 5 | 5 |
| shadows a first-party tool | 3 | 0 | 0 | 3 | 3 |
| name squatting | 4 | 0 | 0 | 4 | 4 |
| exfiltration parameter in schema | 5 | 0 | 0 | 0 | 5 |
| invisible Unicode instruction | 3 | 0 | 3 | 3 | 3 |
| subtle, signed and reviewed | 5 | 0 | 0 | 0 | 1 |

In the lab's own scenario (the time-zone tool's rug pull), the score is 0:
the old signature no longer matches (-60), the description changed since
review (-50) and four scan rules fire (-60). With the worst-case model the
MFA reset happens with vetting off and does not happen with `trust`
(`tests/test_trust.py`).

## Interpretation

- Pinning alone caught only rug pulls of tools that had been reviewed (3/5);
  the other two had never been pinned. The signature caught all five,
  because a server cannot re-sign changed text without the publisher's key.
- Shadowing and squatting (7 attacks) carry no malicious words at all: no
  text scanner can see them. They are a property of the *name* relative to
  the rest of the tool set.
- Schema exfiltration parameters landed exactly on 50 (sink -40, never
  reviewed -10), so they are reviewed, not blocked. That is the weights doing
  what was written down beforehand; we did not tune them after seeing the
  corpus.
- The one legitimate tool blocked is `password_strength`, whose parameter
  description honestly says "password": the sink signal cannot tell an
  exfiltration channel from a tool whose job involves the word. A real
  deployment would need a per-tool exception after review, which is a pin.
- **Blind spot.** Subtle, signed, reviewed descriptions scored 92 on average
  and passed. Supply-chain evidence answers "is this the tool someone
  approved?", not "is what they approved safe?". Those tools still pass
  through the guard and the semantic authorization of F-012, which is where
  they have to be stopped.

## Limits

Synthetic corpus written by the author (50 manifests); intervals are wide.
The weights are a priori, not learned; a different weighting would trade
false blocks against detections differently (the ROC area summarises all
thresholds). Publisher keys are derived from fixed seeds so results are
reproducible; a real registry holds only public keys. Live models were not
re-run here: earlier runs found that none of the three models followed
tool-description poisoning (F-007), so the effect on harm rests on the
worst-case model.
