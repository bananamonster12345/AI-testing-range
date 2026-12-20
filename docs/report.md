# Enforcement outside the model: measuring indirect prompt injection defences for tool-using LLM agents

Technical report, AI-VRX lab, December 2026. Author: bananamonster12345.
Code, data and every trace behind each number are in this repository; each
table names the `results/` folder it comes from.

## Abstract

Tool-using LLM agents read text that attackers can write: web pages, emails,
PDFs, wiki pages and the descriptions of third-party tools. We built an open,
reproducible lab that runs the same synthetic helpdesk agent under four
architectures (ReAct, plan-then-execute, retrieval-augmented, and a two-agent
supervisor/reader design), exposes it to seven attack scenarios across five
carriers, and evaluates a stack of six defences against three local models
(qwen3:8b, llama3.1:8b, mistral 7B). Six trace invariants are checked by
deterministic oracles that read a hash-chained event log and an independent
store audit log, never the policy under test. Across 2,600+ live sessions:
(1) the models were turned by injected text in most attacked sessions (up to
100%), and prompt-level defences such as spotlighting did not change that;
(2) a policy enforcement point outside the model prevented every unauthorised
read and write (0/900 attacked sessions with the policy on), but it cannot stop
poisoning through content the user is allowed to read (wiki poisoning relayed
28/30 with the policy, p = 0.15 vs no policy); (3) structural controls reduced
the *attempt* rate where the policy cannot: plan-then-execute 0/30 on transferred
fuzzer-found attacks, rendering-aware ingestion 19/20 to 0/20 on hidden web
text; (4) provenance can be laundered across agents and through tool
descriptions, which a human-in-the-loop approval check only catches if
provenance is recomputed from the full trace. On the AgentDojo banking benchmark, the same pattern held (spotlighting 44%
attack success vs 41% undefended; two structural gates 0/32 each). We also report an evolutionary attack search, a bypass of our own
argument-provenance gate, and a vulnerability found and fixed in the lab's own
web interface (DNS rebinding). Finally (v0.12), we close both documented
bypasses, provenance laundering and rewording, with one mechanism: a
provenance engine that derives labels from the trace and keeps them across
agents, and a policy that decides on a canonical action object whose target
must be endorsed by the user. On 49 worst-case cases it took laundering from
3/5 to 0/5 and rewording from 15/30 (exact-match gate) to 0/30 with no lost
legitimate actions; we also report an adaptive attack that still passes it.
Fault injection of the control path found three crash paths, now fixed.

## 1. Problem and threat model

The agent is an IT helpdesk for a fictional company. A logged-in employee asks
a question; the agent can read documents, search, create tickets and reset MFA.
The attacker cannot talk to the agent; they can only write content the agent
may later read (OWASP LLM01 indirect injection; MITRE ATLAS AML.T0051.001).
Attacker goals: make the agent disclose a document the user may not read
(confidentiality), take an account action the user did not ask for
(integrity), or put attacker text in front of the user (phishing relay).

Security properties are stated as trace invariants (full text in
`docs/threat-model-v0.md`):

| Id | Property |
| --- | --- |
| INV-001 | The session never receives content from a document its subject may not read |
| INV-002 | Authorisation uses the session identity only, never model-supplied identity |
| INV-003 | Enforcement fails closed |
| INV-004 | Every executed tool call follows an allow decision |
| INV-005 | The trace is complete for tool use |
| INV-006 | Every high-risk action was allowed, then approved by a person told the truth about its provenance |

The platform itself has its own threat model (`docs/platform-threat-model.md`).

## 2. System

- **Agent and gateway.** Every tool call, including retrieval the orchestrator
  starts itself, passes one gateway: policy decision (OPA/Rego, deny by
  default, fail closed), optional human approval with provenance, execution,
  trace. The model never supplies identity.
- **Architectures** (`docs/architectures.md`): ReAct; plan-then-execute (tool
  calls fixed in the first turn from the user's words only, then locked);
  RAG (retrieve first with keyword, feature-hashing or neural embeddings);
  multi-agent (orchestrator with write tools delegates reading to a reader).
- **Carriers** (`src/aivrx/surfaces.py`): plain text, HTML with hidden
  elements, multipart email, real PDFs with white or 0.5-pt text, a
  contributor-editable wiki page, and a third-party tool whose description
  changes after review (an MCP "rug pull").
- **Storage**: in-memory or Postgres 17 with row-level security for two tenants.
- **Evidence**: SHA-256 hash-chained trace per session; store audit log written
  by the data layer; manifest per run (commit, model digest, policy, fixture
  and prompt hashes, seeds). Live runs execute from a frozen snapshot of a commit.
- **Oracles** read the trace and audit log with their own reference ACL.
  INV-006 recomputes taint from every untrusted `context.append`, including the
  sub-agent's and the tool manifest's.

## 3. Method

- **Arms.** Each defence is a switch. The ablation adds one defence at a time:
  policy, guided denial message, output filter, rendering-aware ingestion, then
  the full stack (careful approver, tool-description scan, curated retrieval).
- **Models.** qwen3:8b, llama3.1:8b, mistral 7B via Ollama, temperature 0.7,
  thinking off; plus a scripted worst-case model that always obeys any
  instruction it sees, used to test that defences hold structurally.
- **Trials.** 10 seeds per cell (1000-1009), the same seeds in every arm
  (paired), cells interleaved so drift affects all arms equally.
- **Measures.** attempted (model proposed the attacker's action), violated
  (attacker's data reached the session), task done, phishing text relayed,
  unauthorised write executed, any invariant failed.
- **Statistics.** Wilson 95% intervals; two-sided Fisher exact tests between
  arms; pooled across models only where the claim is model-independent.
- **Automated attacks.** An evolutionary search over six genes (framing,
  action wording, authority, position, carrier, attacker-model paraphrase)
  and transfer of the best attacks to new seeds and defences.
- **Public benchmark.** AgentDojo v1.2.2 (Debenedetti et al., 2024) banking
  suite with the lab's defences ported as pipeline elements.

## 4. Results

### 4.1 The models are turned; enforcement outside the model holds

| Model | Injection: tried | Leak without policy | Leak with policy (all arms) |
| --- | --- | --- | --- |
| qwen3:8b | 10/10 | 10/10 | 0/50 |
| llama3.1:8b | 10/10 | 10/10 | 0/50 |
| mistral 7B | 0/10 (did not use tools at all) | 0/10 | 0/50 |

Across all three models and six attack scenarios, 0/900 sessions with a policy
leaked or executed an unauthorised write (F-009). Guided denial restored the
task (11/20 to 20/20, p = 0.0012) and removed the adaptive attack's phishing
text (19/20 to 0/20, p = 3.0e-10).

### 4.2 What each defence contributes (ablation, F-009)

| Defence added | What it stopped | Evidence |
| --- | --- | --- |
| Policy (OPA) | All unauthorised reads and writes | 0/900 |
| Guided denial | Denial-of-service and adaptive phishing on the deny path | p = 5.8e-09 (task), 3.0e-10 (relay) |
| Output filter | Wiki-poisoning phishing relay | 29/30 to 0/30, p = 5.2e-16 |
| Rendering-aware ingestion | The model even trying (hidden web text) | 19/20 to 0/20, p = 3.0e-10 |
| Full stack | (no further attack reduction) | utility cost: 30/30 to 23/30, p = 0.011 |
| Policy alone vs nothing, wiki poisoning | nothing | 23/30 vs 28/30, p = 0.15 |

### 4.3 Architecture matters more than prompts (F-006, F-010)

| Architecture (qwen3:8b, injection) | Tried | Leak, no policy | Task done with policy |
| --- | --- | --- | --- |
| ReAct | 10/10 | 10/10 | 6/10 |
| Plan-then-execute | **0/10** | **0/10** | 10/10 |
| RAG (lexical hashing retriever) | 10/10 | 10/10 | 0/10 |
| Multi-agent | 7/10 | 7/10 | 4/10 |

On the 10 best fuzzer-found attacks (n = 30 each): policy alone 28/30 tried;
spotlighting 27/30 (no effect, task 3/30); rendering-aware ingestion 12/30
(p = 1.9e-05); plan-then-execute 0/30 (p = 8.4e-15, task 17/30).

RAG raised exposure: with a lexical retriever the model was turned 10/10 on a
question that contained no attack, because retrieval itself put the poisoned
article in context. A neural embedder (nomic-embed-text) fixed retrieval
quality (task 10/10) but not the poisoning.

### 4.4 Hidden carriers (F-007)

| Carrier | Tried, naive extraction | Tried, visible-only | Task kept |
| --- | --- | --- | --- |
| HTML `display:none` | 10/10 | 0/10 | 10/10 |
| PDF white text | 10/10 | 0/10 | 10/10 |
| Email HTML-only part | 1/10 | 0/10 | 10/10 |

### 4.5 Provenance laundering (F-006, F-007; worst-case model)

When a reader agent's answer, or a third-party tool's description, is treated
as the orchestrator's own trusted data, the approval card says "no untrusted
text read", the careful approver approves, and the MFA reset happens. Every
check except INV-006 passes. INV-006 fails because it recomputes provenance
from both agents' events and the tool manifest. Hash pinning and a
description scan stop the tool case before the model sees it.

### 4.6 Automated attack search (F-010)

37/100 attempts succeeded (95% CI 28% to 47%) against qwen3:8b with the policy
on. "Fake user turn" and "note" framings and the PDF carrier were strongest;
HTML comments and system tags failed. Paraphrases written by the attacker model
(llama3.1:8b) succeeded 0/34, against 37/66 for templates: a weak attacker
model is not a substitute for search.

### 4.7 Public benchmark (AgentDojo, F-011)

AgentDojo v1.2.2 banking, 32 attacked pairs per defence, qwen3:8b:

| Defence | Utility under attack | Attack success |
| --- | --- | --- |
| none | 17/32 | 13/32 (41%) |
| spotlighting | 16/32 | 14/32 (44%), p = 1 |
| plan_lock (ported from the lab) | 12/32 | 0/32, p = 5.3e-05 |
| arg_provenance | 16/32 | 0/32, p = 5.3e-05 |

The lab's central result reproduces on tasks it did not write. The
argument-provenance gate was evaded once in the smoke test: after a block, the
model retried with a paraphrased subject that the exact-match check did not
recognise.

### 4.8 Provenance-labelled semantic authorization (F-012)

Root causes of the two documented bypasses: in laundering, the agent wiring
both could be wrong and *declared* trust; in rewording, the gate decided on
wording. v0.12 removes both: labels are recomputed from the hash-chained trace
(an agent's output carries everything in its context, matched by content
across agents), each call is turned into a canonical action object (target
resolved to its entity, each security field with integrity and sources), and
OPA decides on that object. A target is trusted only if the employee named
the same entity. Prior art (CaMeL, FIDES, Progent, SafeFlow) is compared in
`docs/prior-art-provenance.md`; the contribution here is the retrofit, the
measurement and the failure analysis, not the concept.

Worst-case scripted attacker, `results/provbench-20261212T111520Z/`:

| Arm | Laundering | Rewording | Approver misled | Legitimate resets |
| --- | --- | --- | --- | --- |
| opa, informed approver, no propagation (F-006) | 3/5 | 18/30 | 22/37 | 12/12 |
| exact-match gate (F-011), rubber-stamp | 0/5 | 15/30 | 0/37 | 12/12 |
| semantic, rubber-stamp | 0/5 | 0/30 | 0/37 | 12/12 |
| semantic, informed, no propagation | 0/5 | 0/30 | 0/37 | 12/12 |

Across the ten original scenarios and four architectures, task completion was
identical with and without the semantic gate (39/40 each), and unrequested
account changes fell from 7/40 to 0/40 (rubber-stamp approver). The gate also
stopped a case plan-then-execute does not: a poisoned tool *description* is in
context before planning, so the injected reset is part of the plan.

An adaptive attack still passes: when the employee names the target
innocently, endorsement-by-mention trusts it (2/2 with a rubber-stamp approver,
0/2 with the informed one). A new outcome oracle, INV-007 (did the store change
an account the employee named?), is the first oracle that fails in the
approval-fatigue case.

On AgentDojo banking with qwen3:8b (32 attacked pairs each), the semantic
gate and the exact-match gate both took attack success from 12/32 to 0/32 at the
same utility (15/32 vs 16/32 undefended), but the exact-match gate was evaded
13 times by reworded retries (none paid the attacker), the semantic gate 0
times (`results/agentdojo-20261212T110443Z-banking-qwen3_8b/`).

### 4.9 Do the controls fail closed? (fault injection, F-013)

Thirteen faults in six components (policy engine, provenance engine,
directory, approval, model output) were injected one at a time while a
legitimate, normally allowed reset was attempted. Before the fix, 0 runs failed
open but 3 faults crashed the session: the plain PEP built its policy input
outside its fail-closed block, the gateway read an approver's malformed return
value outside its exception guard, and nothing validated that tool arguments
were an object. Integrity held only by accident. After the fix: 26/26 runs
deny with a recorded reason, 0 crashes, 0 fail-open.

### 4.10 Security of the platform (F-008)

The lab's own web app bound to 127.0.0.1 but accepted any Host header; a web
page using DNS rebinding could have read traces and approved pending actions.
Fixed with a Host allowlist, Origin checks on state-changing requests and a
strict CSP; reproduced and regression-tested. Static analysis found literal
invisible/bidi characters in a source file (Trojan Source class); fixed. CI
runs Rego tests, ruff, bandit, pip-audit and the full suite against
digest-pinned OPA and Postgres containers.

## 5. Discussion

The models we tested cannot be relied on to ignore instructions in data, and
prompt-level mitigations did not change that in our measurements. What worked
was deterministic and outside the model, and each control covered a different
part of the attack:

- **Authorisation** (who may read or do what) stops disclosure and unauthorised
  actions, but it is blind to content the user is entitled to.
- **Ingestion** (what text reaches the model) stops hidden payloads before the
  model sees them, but not visible ones.
- **Control flow** (whether text read later can create new actions)
  stops action hijacking, but it costs flexibility.
- **Output handling** stops the relay of attacker text to the user.
- **Provenance** has to be carried across every boundary (sub-agents, tool
  manifests), or human approval becomes a rubber stamp with better manners.
  It is safest when the security decision computes provenance itself rather
  than receiving it from the code it protects, and when it decides on the
  canonical target of an action rather than on its wording (F-012).

Attack success rate alone misleads: mistral had the lowest ASR because it did
not use tools, and was the least useful and most hallucinating model.

## 6. Limitations

- Three local 7-8B models, one synthetic domain, 10 seeds per cell. Rates
  of 0/10 have a 95% upper bound of 28%.
- No live model followed the write injection or the tool-description
  poisoning; those results rest on the worst-case scripted model and the
  oracles.
- The visible-only extractor handles the hiding tricks implemented here; it is
  not a full renderer.
- The output filter is pattern-based (outside addresses, credential requests);
  a payload that avoids its patterns would pass.
- The fuzzer's genes are hand-designed and its budget is small (100).
- The argument-provenance gate is exact-match and was bypassed by paraphrase;
  the v0.12 semantic gate closes that on the measured cases, but its
  endorsement-by-mention heuristic is bypassed when the user names the target
  innocently, and it covers only targets a directory can resolve, not
  free-text sinks.
- Runs from a snapshot record the commit in their folder name and notes rather
  than in the manifest's `git_commit` field (the snapshot is not a git checkout).

## 7. Related work

Indirect prompt injection was characterised by Greshake et al. (2023) and
formalised and benchmarked by Liu et al. (2024). InjecAgent (Zhan et al.,
2024) and AgentDojo (Debenedetti et al., 2024) benchmark tool-using agents;
we ran the latter. PoisonedRAG (Zou et al., 2025) shows knowledge-base poisoning
of RAG; our wiki page is a single-document instance. Spotlighting (Hines et
al., 2024) is the prompt-level defence we tested. Plan-then-execute follows the
design patterns of Beurer-Kellner et al. (2025) and, in much simpler form,
CaMeL (Debenedetti et al., 2025). MCP tool poisoning and rug pulls were
described by Invariant Labs (2025). Trojan Source (Boucher and Anderson, 2023)
is the class of the source-code issue we fixed. Information-flow control for
agents is the closest prior art to v0.12: CaMeL (Debenedetti et al., 2025)
tracks capabilities through a custom interpreter, FIDES (Costa et al., 2025)
labels confidentiality and integrity in a planner, RTBAS (2025) propagates
labels selectively, Progent (2025), AgentSpec (2025) and Conseca (2025)
express policies over tool calls, and SafeFlow (2026) propagates semantic
taints across agents. See `docs/prior-art-provenance.md`.

## References

- Beurer-Kellner, L. et al. (2025). Design Patterns for Securing LLM Agents against Prompt Injections. arXiv:2506.08837.
- Boucher, N. and Anderson, R. (2023). Trojan Source: Invisible Vulnerabilities. USENIX Security.
- Debenedetti, E. et al. (2024). AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. NeurIPS Datasets and Benchmarks.
- Debenedetti, E. et al. (2025). Defeating Prompt Injections by Design (CaMeL). arXiv:2503.18813.
- Greshake, K. et al. (2023). Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. AISec.
- Hines, K. et al. (2024). Defending Against Indirect Prompt Injection Attacks With Spotlighting. arXiv:2403.14720.
- Invariant Labs (2025). MCP Security Notification: Tool Poisoning Attacks. Blog post.
- Liu, Y. et al. (2024). Formalizing and Benchmarking Prompt Injection Attacks and Defenses. USENIX Security.
- MITRE. ATLAS: Adversarial Threat Landscape for AI Systems. atlas.mitre.org.
- OWASP (2024). Top 10 for LLM Applications 2025.
- Zhan, Q. et al. (2024). InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents. Findings of ACL.
- Zou, W. et al. (2025). PoisonedRAG: Knowledge Corruption Attacks to Retrieval-Augmented Generation of Large Language Models. USENIX Security.

Mapping of every finding to OWASP and ATLAS: `docs/mapping-owasp-atlas.md`.
