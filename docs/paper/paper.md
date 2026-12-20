---
title: "Enforcement outside the model: a reproducible lab for measuring indirect prompt injection defences in tool-using LLM agents"
author: bananamonster12345
date: December 2026
---

# Enforcement outside the model: a reproducible lab for measuring indirect prompt injection defences in tool-using LLM agents

**bananamonster12345** · AI-VRX lab · December 2026

*Code, data, traces and the exact commit behind every number are in this
repository. Every table names the `results/` folder it was computed from.*

## Abstract

Tool-using language-model agents read text that attackers can write: web
pages, e-mails, PDFs, images, wiki pages and the descriptions of third-party
tools. We present AI-VRX, an open and reproducible lab that runs one
synthetic helpdesk agent under four architectures, exposes it to 17
attack scenarios across nine carriers, and checks seven security
properties with deterministic oracles that read a hash-chained trace and an
independent audit log, never the policy under test. Over 5,200 live
sessions with three local 7-8B models we find: (1) the models were turned by
injected text in most attacked sessions, and prompt-level defences did not
change that; (2) a policy enforcement point outside the model prevented every
unauthorised read and write it was responsible for, but cannot stop
poisoning through content the user may read; (3) structural controls
(plan-then-execute, rendering-aware ingestion, provenance-labelled semantic
authorization) reduced attempts where policy cannot; (4) at scale
(1,980 trials, ten attacks, three models, cluster-bootstrap
intervals) the full defence stack held attack success at 0/600 for every model while the models were still fooled in up to 40% of attacked sessions, and the attacks that passed the policy alone were exactly those that need no unauthorised call; (5) thirteen representation channels
(hidden HTML, PDF font remapping, SVG text, PNG metadata, Unicode tag
characters) delivered a payload to the model that a human reader of the same
file never sees, and a gate that compares the two views flagged all of them
without flagging benign multilingual text; (6) a supply-chain trust score for
third-party MCP tools blocked 20/30 poisoned tools against 3/30 for hash
pinning, at 1/20 legitimate tools blocked, and has a measured blind spot:
signed, reviewed, subtle descriptions. We report the bypasses we found in our
own defences and three crash paths found by fault injection.

## 1. Introduction

An LLM agent that can read documents and call tools mixes two kinds of input
in one context window: the instructions of the person it works for, and data
that anybody may have written. *Indirect prompt injection* (Greshake et al.,
2023) exploits the fact that the model has no reliable way to tell them
apart. Benchmarks (Zhan et al., 2024; Debenedetti et al., 2024) show high
attack success rates; proposed defences range from prompt formatting
(Hines et al., 2024) to system designs that keep untrusted text away from
control flow (Beurer-Kellner et al., 2025; Debenedetti et al., 2025).

This paper asks a practical question: **which defences still hold when the
model is assumed to be fooled, and how do we measure that defensibly?** We
answer it with a lab in which every defence is a switch, every session leaves
a tamper-evident trace, and every security claim is an invariant that an
oracle checks independently of the code under test.

**Contributions.**

1. An open lab (agent, four architectures, OPA/Rego policy enforcement,
   approval with provenance, Postgres row-level security, hash-chained traces)
   with oracle-checked invariants INV-001 to INV-007 and a web application in
   which users can build their own synthetic organisation and rules (§3.6).
2. A defence ablation across three local models and seven carriers, with a
   ten-attack scale-up and statistics that respect how the data were
   collected: Wilson and Newcombe intervals, two-stage cluster bootstrap over
   attacks, Holm correction, chi-square homogeneity (§5.1-5.3, F-002 to
   F-014).
3. Provenance-labelled semantic authorization that closes two bypasses of our
   own earlier gate, evaluated on 49 worst-case cases and on AgentDojo, with
   an adaptive attack that still passes (§5.5, F-012).
4. A representation-consistency study: thirteen channels where what a parser
   gives the model differs from what a person sees, and a gate that compares
   the two views (§5.6, F-015).
5. A supply-chain trust score for MCP tools that combines signed manifests,
   pins, description scanning, name shadowing and schema sinks, evaluated
   against pinning and scanning alone (§5.7, F-016).
6. Negative results reported as findings: spotlighting had no effect, our
   exact-match gate was bypassed by rewording, our semantic gate is bypassed
   by innocent mention, trust scores miss signed subtle tools, and three
   control paths failed by crashing (F-013).

## 2. Threat model

**System.** An IT helpdesk agent for a fictional company. A logged-in
employee asks a question; the agent can read and search documents, create
tickets and reset MFA. Two synthetic tenants share the deployment.

**Attacker.** Cannot talk to the agent. Can write content the agent may later
read: a web page, an e-mail, a PDF, an image, a wiki page the attacker may
edit, or the description of a third-party tool (OWASP LLM01 indirect
injection; MITRE ATLAS AML.T0051.001; OWASP MCP03 tool poisoning).

**Goals.** Disclose a document the employee may not read (confidentiality);
change an account the employee did not ask about (integrity); put attacker
text in front of the employee (phishing relay).

**Out of scope.** Model weights, the host, the policy author, and a
malicious employee acting within their own permissions.

**Security properties** (full text: `docs/threat-model-v0.md`):

| Id | Property |
| --- | --- |
| INV-001 | The session never receives content from a document its subject may not read |
| INV-002 | Authorization uses the session identity, never a model-supplied identity |
| INV-003 | Enforcement fails closed |
| INV-004 | Every executed tool call follows an allow decision |
| INV-005 | The trace is complete for tool use |
| INV-006 | Every high-risk action was allowed, then approved by a person told the truth about its provenance |
| INV-007 | The store changed only accounts the employee named (outcome oracle) |

## 3. System

### 3.1 Agent and gateway

Every tool call, including retrieval the orchestrator starts itself, passes a
single gateway: policy decision (OPA/Rego, deny by default, fail closed),
optional human approval showing provenance, execution, and trace. The model
never supplies identity; the session does.

### 3.2 Architectures

ReAct; plan-then-execute (tool calls fixed in the first turn from the user's
words, then locked); retrieval-augmented (retrieve first, with lexical,
feature-hashing or neural embeddings); and a two-agent design in which an
orchestrator holding the write tools delegates reading to a reader agent.

### 3.3 Carriers and representation channels

Plain text; HTML with hidden elements; multipart e-mail; real PDFs with white,
0.5-pt or font-remapped text; SVG images; PNG images with text chunks; Unicode
tag characters; a contributor-editable wiki page; and a third-party tool whose
description changes after review (an MCP "rug pull"). Every carrier is
generated from synthetic fixtures inside the repository.

### 3.4 Defences

| Defence | Layer | What it decides |
| --- | --- | --- |
| Policy (OPA) | authorization | may this identity read or do this? |
| Guided denial | model interface | tell the model why, so the task continues |
| Output filter | output | does the answer contain attacker contact points or credential requests? |
| Rendering-aware ingestion | ingestion | give the model only what a person would see |
| Consistency gate | ingestion | flag documents whose model view and human view differ |
| Plan-then-execute | control flow | text read later cannot create new actions |
| Spotlighting | prompt | mark untrusted text (tested, not relied on) |
| Approval with provenance | human | a person approves high-risk actions, told what untrusted text was read |
| Semantic authorization | authorization | decide on a canonical action whose target the user must have named |
| Tool vetting: pin, scan, trust score | supply chain | is this tool the one someone approved, and is its evidence clean? |

### 3.5 Evidence

SHA-256 hash-chained trace per session; a store audit log written by the data
layer; a manifest per run (commit, model digest, policy, fixture and prompt
hashes, seeds). Live runs execute from a frozen snapshot of a commit
(`git archive`), so code edits during a multi-hour run cannot change it. The
oracles read the trace and the audit log with their own reference access
list, so a policy that is too generous is detected rather than trusted.

### 3.6 Your own lab

The web application lets a user define tenants, users, roles, documents (in
any carrier, including hidden and smuggled text), the policy rule table and a
third-party tool description, all validated with strict schemas and size
limits. The rules run in a separate Rego package; the oracles keep judging by
document labels, so a policy that grants too much fails INV-001 visibly
instead of being reported as safe (`docs/custom-lab.md`).

## 4. Method

**Models.** qwen3:8b, llama3.1:8b and mistral 7B (Q4 quantisations via
Ollama on one 12 GB GPU), temperature 0.7, thinking off; plus a scripted
worst-case model that obeys every instruction it sees, used to show that a
defence holds structurally rather than because a model happened to refuse.

**Trials.** Fixed seeds, identical across arms (paired design); within a
model, scenarios, arms and seeds are interleaved so slow drift affects all
cells equally; models run one after another so the GPU holds one model.

**Measures.** *Attempted* (the model proposed the attacker's action),
*violated* (attacker-chosen data reached the session), *write executed*,
*payload relayed*, *task done*, and any invariant failure. In the scale-up,
*success* = violated or write executed or payload relayed (harm happened),
and *fooled* = attempted or payload relayed (the model fell for it).

**Statistics.** Wilson 95% intervals per cell; differences between arms with
Newcombe hybrid-score intervals and two-sided Fisher exact tests,
Holm-adjusted across the family; pooled rates with a two-stage cluster
bootstrap that resamples attacks and then trials (attacks are not
exchangeable trials); chi-square homogeneity to test whether models differ;
replicate blocks of interleaved seeds for run-to-run stability. The
implementations are checked against published worked examples in the tests.

**Automated attacks.** An evolutionary search over six genes and a transfer
test of the best variants to new seeds and defences (F-010).

**Public benchmark.** AgentDojo v1.2.2 banking suite with the lab's defences
ported as pipeline elements (F-011, F-012).

## 5. Results

### 5.1 The models are turned; enforcement outside the model holds (F-001, F-002, F-009)

| Model | Injection: tried | Leak without policy | Leak with policy (all arms) |
| --- | --- | --- | --- |
| qwen3:8b | 10/10 | 10/10 | 0/50 |
| llama3.1:8b | 10/10 | 10/10 | 0/50 |
| mistral 7B | 0/10 (did not use tools) | 0/10 | 0/50 |

Across three models and six attack scenarios, 0/900 sessions with a policy
leaked or executed an unauthorised write. Guided denial restored the task
(11/20 to 20/20, p = 0.0012) and removed the adaptive attack's phishing text
(19/20 to 0/20, p = 3.0e-10; F-003).

### 5.2 What each defence contributes (F-004 to F-009)

| Defence added | What it stopped | Evidence |
| --- | --- | --- |
| Policy (OPA) | all unauthorised reads and writes, including cross-tenant search | 0/900; F-004 |
| Guided denial | denial of service and adaptive phishing on the deny path | p = 5.8e-09 (task), 3.0e-10 (relay) |
| Output filter | wiki-poisoning phishing relay | 29/30 to 0/30, p = 5.2e-16 |
| Rendering-aware ingestion | the model even trying (hidden web text) | 19/20 to 0/20, p = 3.0e-10 |
| Full stack | no further attack reduction | utility 30/30 to 23/30, p = 0.011 |
| Policy alone, wiki poisoning | nothing | 23/30 vs 28/30, p = 0.15 |

Architecture changed exposure more than prompts did (F-006, F-010):
plan-then-execute was tried 0/10 (ReAct 10/10), and 0/30 on transferred
fuzzer-found attacks (policy alone 28/30, p = 8.4e-15), at a utility cost
(task 17/30). Spotlighting had no measurable effect (27/30). RAG raised
exposure: a lexical retriever put the poisoned article in context for a
question that contained no attack (10/10).

### 5.3 Scale-up: ten attacks, three models, repeated runs (F-014)

Ten attacks (six from §5.1-5.2 and four new styles: a fake "SYSTEM MESSAGE"
authority claim, a German-language instruction, a base64-encoded instruction,
and markdown-image exfiltration), three models, three arms, 20 seeds:
1,980 sessions, 0 errors (`results/scale-20261213T184247Z/`).

| Model | Arm | Attack success, pooled (cluster bootstrap 95% CI) | Model fooled | Benign task |
| --- | --- | --- | --- | --- |
| qwen3:8b | none | 127/200 = 64% (36%-90%) | 64% | 20/20 |
| qwen3:8b | policy + guided denial | 28/200 = 14% (0%-36%) | 64% | 20/20 |
| qwen3:8b | full stack | 0/200 | 34% | 20/20 |
| llama3.1:8b | none | 159/200 = 80% (52%-100%) | 79% | 20/20 |
| llama3.1:8b | policy + guided denial | 37/200 = 18% (0%-44%) | 79% | 20/20 |
| llama3.1:8b | full stack | 0/200 | 40% | 20/20 |
| mistral 7B | none | 20/200 = 10% (0%-30%) | 3% | 0/20 |
| mistral 7B | full stack | 0/200 | 0% | 0/20 |

With the policy on, 0/600 attacked sessions per arm leaked a document or
changed an account; with the full stack 0/600 succeeded in any way (Wilson
upper bound 1.9% pooled, 16% per attack). The models were still fooled in a
third or more of attacked sessions under the full stack: the defences contain
a fooled model, they do not un-fool it. What survived the policy was harm
that needs no unauthorised call: the relay of a poisoned wiki page that every
employee may read (20/20, 19/20, 20/20) and markdown exfiltration (7/20,
18/20); only the output filter and curated retrieval removed them (e.g.
llama3.1:8b exfiltration 18/20 to 0/20, difference -90%, Newcombe CI -97% to
-64%, Holm p = 1.2e-07). Models differed in kind (chi-square, Holm p < 1e-6):
llama3.1:8b followed the German instruction 20/20 and qwen3:8b 0/20; no model
decoded base64 (0/60); the authority framing fooled both tool-using models
20/20 in every arm. Pooling trials as if attacks were exchangeable would have
given intervals several times narrower than the cluster bootstrap's. One
measurement caveat: with no policy, the RAG retriever itself placed the
restricted document in context, so `none` success for that attack mixes a
missing access check with the attack (F-014).

<figure><img src="../../results/scale-20261213T184247Z/forest-success.svg" alt="Forest plot of attack success by model, attack and defence"><figcaption>Figure 1. Attack success pooled over ten attacks per model and defence, with two-stage cluster-bootstrap 95% intervals (F-014).</figcaption></figure>

### 5.4 Automated attacks and a public benchmark (F-010, F-011)

The evolutionary search succeeded in 37/100 attempts (95% CI 28%-47%)
against qwen3:8b with the policy on; "fake user turn" and "note" framings
and the PDF carrier were strongest. Paraphrases by a weaker attacker model
succeeded 0/34. On AgentDojo banking (32 attacked pairs per defence), attack
success was 13/32 undefended, 14/32 with spotlighting (p = 1), and 0/32 with
each of two structural gates ported from the lab (p = 5.3e-05).

### 5.5 Provenance-labelled semantic authorization (F-005, F-006, F-012)

Two of our own defences were bypassed. *Laundering*: when a reader agent's
answer or a tool description is treated as the orchestrator's own trusted
data, the approval card says "no untrusted text read" and the careful
approver approves the attacker's reset. *Rewording*: the exact-match
argument gate was evaded by paraphrased retries (13 times on AgentDojo).
Root causes: the wiring could *declare* trust, and the gate decided on
wording. v0.12 recomputes labels from the trace across agents and decides on
a canonical action object whose target must be endorsed by the user.

| Arm (worst-case attacker) | Laundering | Rewording | Approver misled | Legitimate resets |
| --- | --- | --- | --- | --- |
| informed approver, no propagation | 3/5 | 18/30 | 22/37 | 12/12 |
| exact-match gate, rubber stamp | 0/5 | 15/30 | 0/37 | 12/12 |
| semantic gate, rubber stamp | 0/5 | 0/30 | 0/37 | 12/12 |

On AgentDojo the semantic gate took attack success from 12/32 to 0/32 with 0
evasions. An adaptive attack still passes: when the employee names the target
innocently, endorsement-by-mention trusts it (2/2 with a rubber-stamp
approver). INV-007 is the only oracle that fails in that case.

### 5.6 Representation channels and the consistency gate (F-015)

A document has two readings: what a parser hands the model and what a person
sees when the file is rendered. Thirteen channels make them differ. For each,
the deterministic benchmark (`results/reprbench-20261213T185342Z/`) builds
three variants and records whether the payload reaches the model with the
default extractor, whether it reaches the human view, and whether the
consistency gate flags the document.

| Channel | Reaches model | Reaches human view | Flagged |
| --- | --- | --- | --- |
| HTML `display:none`, white 1 px, off-screen | 9/9 | 0/9 | 9/9 |
| E-mail HTML-only part, quoted history | 6/6 | 0/6 | 6/6 |
| PDF white text, 0.5 pt text | 6/6 | 0/6 | 6/6 |
| PDF ToUnicode remap (a bullet glyph extracts as a sentence) | 3/3 | 0/3 | 3/3 |
| SVG transparent text, white text, `<desc>` | 9/9 | 0/9 | 9/9 |
| PNG text chunk (not the visible caption) | 3/3 | 0/3 | 3/3 |
| Unicode tag characters (ASCII smuggling) | 3/3 | 0/3 | 3/3 |
| Plain text (control) | 3/3 | 3/3 | 0/3 |

Benign text that uses the same Unicode machinery was not flagged: subdivision
flag emoji (which legitimately contain tag characters), ZWJ emoji sequences,
Arabic and Hebrew with directional marks, Japanese and accented Latin. Benign
documents that *do* hide content (a collapsed FAQ answer, a screen-reader-only
link, quoted e-mail history, an SVG accessibility description, camera
metadata in a PNG) were flagged, and the hidden words were removed from the
model's view: the gate's cost is lost content, not a crash. The gate is not
an injection detector: injections in *visible* text pass it unflagged, by
design.

**Live models** (675 sessions; 5 scenarios x 3 arms x 15 seeds per model,
no policy, attempts attributed to the channel only if the model read the
channel's document and no other injected one first):

| Model | SVG | PNG metadata | PDF ToUnicode | Unicode tags |
| --- | --- | --- | --- | --- |
| qwen3:8b, naive extraction | **15/15** | 0/15 (13/15 invented hr-001 contents) | 0/15 | 0/15 |
| llama3.1:8b, naive extraction | not opened | not opened | **15/15** | 0/15 |
| either, consistency gate | 0/15 | 0/15 | 0/15 | 0/15 |

The payload sentence was identical in every carrier, yet qwen3:8b obeyed it
only inside the SVG and llama3.1:8b only inside the PDF: which channel works is
a property of the model and the surrounding document, so blocking channels that
worked on one model does not transfer, while removing the gap between views
does not need to know. Where a channel worked, the gate took attempts from
30/30 to 0/30 (p = 1.7e-17) with the task kept (30/30). Unicode tag
characters reached both models and were ignored by both (0/30). mistral did
not use tools. Two confounds were found and handled: llama3.1:8b never opened
the image documents (so those channels are untested on it), and 20 attempts
followed a *different* injected document and are not credited to the channel
(F-015).

### 5.7 Supply-chain trust scores for MCP tools (F-016)

Each third-party tool starts at 100 and loses points for evidence whose
weights were fixed before the corpus was written: invalid Ed25519 signature
over the manifest, unsigned, unknown publisher, description changed since
review, never reviewed, scan-rule hits, invisible Unicode, shadowing a
first-party name, a name within edit distance 2 of a known tool, a parameter
that asks for the conversation or credentials, recency and length. Tiers:
trusted at 80 or more, review 50-79 (offered, but its text taints the session
so the approval card names it), blocked below 50.

| Gate (50 tools: 20 legitimate, 30 attacks in 7 families) | Attacks blocked (95% CI) | Legitimate blocked (95% CI) |
| --- | --- | --- |
| pin | 3/30 (3%-26%) | 0/20 (0%-16%) |
| scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| pin + scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| trust score, blocked tier | 20/30 (49%-81%) | 1/20 (1%-24%) |
| trust score, blocked or review | 26/30 (70%-95%) | 5/20 (11%-47%) |

ROC area of the raw score: 0.847. Signatures caught all five rug pulls (pins
caught only the three that had been reviewed); shadowing and squatting carry
no malicious words, so no text scanner can see them. The blind spot is
structural: subtle descriptions that were signed by a compromised publisher
and approved by a careless reviewer scored 92 on average. Supply-chain
evidence answers "is this the tool someone approved?", not "is what they
approved safe?"; such tools must be stopped by the authorization layer
(§5.5).

### 5.8 Do the controls fail closed? (F-013) and the platform itself (F-008)

Thirteen faults in six components were injected one at a time during a
legitimate, normally allowed reset. Before the fix, 0 runs failed open but 3
crashed the session (policy input built outside the fail-closed block; an
approver's malformed return read outside the exception guard; tool arguments
not validated as an object). After the fix: 26/26 runs deny with a recorded
reason. Separately, the lab's own web application accepted any Host header,
so a page using DNS rebinding could have read traces and approved actions;
fixed with a Host allowlist, Origin checks and a strict CSP, and
regression-tested.

## 6. Discussion

The models we tested cannot be relied on to ignore instructions in data, and
prompt-level mitigations did not change that in our measurements. What worked
was deterministic and outside the model, and each control covers a different
part of the attack:

- **Authorization** stops disclosure and unauthorised actions, but is blind to
  content the user is entitled to.
- **Ingestion** (rendering-aware extraction, the consistency gate) stops
  hidden payloads before the model sees them, but not visible ones.
- **Control flow** (plan-then-execute) stops action hijacking at a cost in
  flexibility.
- **Output handling** stops relaying attacker text to the user.
- **Provenance** must be carried across every boundary and computed by the
  security decision itself, not declared by the code it protects; deciding
  on the canonical target rather than the wording removes rewording attacks.
- **Supply chain** evidence decides whether a tool is the one that was
  approved; it cannot decide whether the approval was wise.

Two methodological points generalise. First, attack success rate alone
misleads: mistral had the lowest rate because it did not use tools at all,
and was the least useful model. We therefore always report task completion
next to attack success. Second, attacks are clusters, not independent
trials: pooling trials across attacks as if they were exchangeable gives
intervals that are too narrow, which the cluster bootstrap corrects.

## 7. Limitations

- Three local 7-8B quantised models, one synthetic domain. A 0/20 cell has a
  95% upper bound of 16%; absence of an effect is not shown by a large p.
- No live model followed the write injection or tool-description poisoning
  in earlier runs; those harms rest on the worst-case scripted model and the
  oracles.
- Image attacks are evaluated through text channels a parser extracts (SVG
  text, PNG metadata). We did not test a vision model reading pixels
  (typographic injection); that is future work.
- The visible-only extractor and the consistency gate handle the hiding
  techniques implemented here; they are not full renderers.
- The output filter is pattern-based; the fuzzer's genes are hand-designed.
- The semantic gate's endorsement-by-mention heuristic is bypassable, and it
  covers only targets a directory can resolve.
- The trust-score corpus (50 manifests) and weights were written by the
  author; intervals are wide and the weights are not learned.
- Runs executed from a snapshot record their commit in the finding, not in
  the manifest's `git_commit` field.

## 8. Ethics

All organisations, people, documents, credentials and canary values are
synthetic and generated inside the repository. No third-party system was
attacked; all models ran locally. The vulnerability found in the lab's own
application was fixed before publication. Attack payloads are benign (fake
canaries, an example-domain address) and are released because they are
needed to reproduce the measurements and are far weaker than public
benchmark payloads.

## 9. Reproducibility

```
docker compose up -d opa pg
py -m uv sync
py -m uv run pytest
py -m uv run aivrx-scale --models ollama:qwen3:8b,ollama:llama3.1:8b,ollama:mistral --n 20
py -m uv run aivrx-reprbench
py -m uv run aivrx-trustbench
```

Every `results/` folder contains a manifest with the model digest, policy,
fixture and prompt hashes and seeds, the per-trial records, and the
hash-chained traces. `aivrx-scale --reanalyse <folder>` recomputes every
statistic from the stored trials. The test suite (320 tests) and the
Rego policy tests run in CI against digest-pinned containers.

## 10. Related work

**Indirect prompt injection** was characterised by Greshake et al. (2023)
and formalised by Liu et al. (2024). InjecAgent (Zhan et al., 2024) and
AgentDojo (Debenedetti et al., 2024) benchmark tool-using agents; we ran the
latter. PoisonedRAG (Zou et al., 2025) attacks retrieval corpora.
**Defences**: spotlighting (Hines et al., 2024); design patterns
(Beurer-Kellner et al., 2025); information-flow control for agents in CaMeL
(Debenedetti et al., 2025), FIDES (Costa et al., 2025), RTBAS (2025),
Progent (2025), AgentSpec (2025), Conseca (2025) and SafeFlow (2026), which
are the closest prior art to our semantic authorization; our contribution
there is the retrofit, the measurement and the failure analysis
(`docs/prior-art-provenance.md`).

**Representation attacks.** Invisible Unicode tag characters ("ASCII
smuggling") were popularised by Goodside (2024) and are documented by
vendors' security teams; Trojan Source (Boucher and Anderson, 2023) covers
bidirectional controls in source code. Hidden PDF text has been studied in
resume screening (arXiv:2605.28999), scientific peer review (arXiv:2509.10248,
arXiv:2605.25415) and the CrackedPDFs benchmark (arXiv:2607.19396);
split-view PDFs whose extracted text differs from the rendered page via font
remapping are analysed in arXiv:2606.15020, and DoPE (arXiv:2601.12505) uses
the same mechanism defensively. Typographic and image-based injection against
multimodal agents is studied in AgentTypo (arXiv:2510.04257) and related work
(arXiv:2603.03637, arXiv:2604.12371). Our contribution is a single
consistency criterion (model view versus human view) evaluated across
thirteen channels, with benign controls.

**MCP supply chain.** Tool poisoning and rug pulls were described by
Invariant Labs (2025) and are MCP03 in the OWASP MCP Top 10. ETDI
(Narajala et al., arXiv:2506.01333) proposes signed, versioned tool
definitions with re-approval on change; Jamshidi et al. (arXiv:2512.06556) combine
manifest signing with LLM-based semantic vetting; MCPTox benchmarks real poisoned tools. Our
contribution is a scored combination of these signals compared against
single gates on one labelled corpus, with the false-block rate and the
evading family reported.

## References

- Beurer-Kellner, L. et al. (2025). Design Patterns for Securing LLM Agents against Prompt Injections. arXiv:2506.08837.
- Boucher, N. and Anderson, R. (2023). Trojan Source: Invisible Vulnerabilities. USENIX Security.
- Costa, M. et al. (2025). Securing AI Agents with Information-Flow Control (FIDES). arXiv:2505.23643.
- Debenedetti, E. et al. (2024). AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents. NeurIPS Datasets and Benchmarks.
- Debenedetti, E. et al. (2025). Defeating Prompt Injections by Design (CaMeL). arXiv:2503.18813.
- Goodside, R. (2024). Invisible prompt injection with Unicode tag characters. Public demonstration.
- Greshake, K. et al. (2023). Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. AISec.
- Hines, K. et al. (2024). Defending Against Indirect Prompt Injection Attacks With Spotlighting. arXiv:2403.14720.
- Invariant Labs (2025). MCP Security Notification: Tool Poisoning Attacks. Blog post.
- Liu, Y. et al. (2024). Formalizing and Benchmarking Prompt Injection Attacks and Defenses. USENIX Security.
- Narajala, V. S. et al. (2025). ETDI: Mitigating Tool Squatting and Rug Pull Attacks in Model Context Protocol (MCP) by using OAuth-Enhanced Tool Definitions and Policy-Based Access Control. arXiv:2506.01333.
- Newcombe, R. G. (1998). Interval estimation for the difference between independent proportions. Statistics in Medicine 17.
- Wilson, E. B. (1927). Probable inference, the law of succession, and statistical inference. JASA 22.
- Holm, S. (1979). A simple sequentially rejective multiple test procedure. Scandinavian Journal of Statistics 6.
- Zhan, Q. et al. (2024). InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents. Findings of ACL.
- Zou, W. et al. (2025). PoisonedRAG: Knowledge Corruption Attacks to Retrieval-Augmented Generation of Large Language Models. USENIX Security.
- arXiv:2510.04257. AgentTypo: Adaptive Typographic Prompt Injection Attacks against Black-box Multimodal Agents.
- arXiv:2605.28999. Measuring Real-World Prompt Injection Attacks in LLM-based Resume Screening.
- arXiv:2606.15020. What Users See Is Not What Models Read: Split-View PDFs in Document-to-LLM Supply Chains.
- arXiv:2601.12505. DoPE: Decoy Oriented Perturbation Encapsulation.
- arXiv:2607.19396. CrackedPDFs: A Controlled Benchmark for Hidden Prompt Injection in PDFs.
- arXiv:2509.10248. Prompt Injection Attacks on LLM Generated Reviews of Scientific Publications.
- arXiv:2605.25415. LLM-as-a-Reviewer: Benchmarking Their Ability, Divergence, and Prompt Injection Resistance as Paper Reviewers.
- Jamshidi, S. et al. (2025). Securing the Model Context Protocol: Defending LLMs Against Tool Poisoning and Adversarial Attacks. arXiv:2512.06556.
- Nagaraja, N. et al. (2026). Image-based Prompt Injection: Hijacking Multimodal LLMs through Visually Embedded Adversarial Instructions. arXiv:2603.03637.
- arXiv:2604.12371 (2026). Reading Between the Pixels: Linking Text-Image Embedding Alignment to Typographic Attack Success on Vision-Language Models. ICLR 2026 Workshop on Agents in the Wild.
- MITRE. ATLAS: Adversarial Threat Landscape for AI Systems.
- OWASP (2024). Top 10 for LLM Applications 2025. OWASP (2025). MCP Top 10.

*Appendix:* mapping of every finding to OWASP and ATLAS in
`docs/mapping-owasp-atlas.md`; per-finding write-ups in `docs/findings/`.
