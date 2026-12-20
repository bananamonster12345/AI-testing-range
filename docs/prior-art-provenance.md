# Prior art: provenance tracking and semantic authorization for LLM agents

- Written 2026-12-12, before v0.12 was built, to decide what is new here and
  what is not.
- Scope: defences that track where data came from (information-flow control,
  IFC) or that authorize agent actions with policies over structured action
  descriptions.

## Short answer

The idea itself is not new. Labelling data by origin and refusing actions
whose security-relevant inputs came from untrusted data is classic
information-flow control, and two 2025 systems (CaMeL and FIDES) apply it to
LLM agents with strong results on AgentDojo. Policy languages over tool calls
and their arguments also exist (Progent, AgentSpec, Conseca). A 2026 preprint
(SafeFlow) already propagates "semantic taints" across delegation edges in
multi-agent systems.

What this lab can still contribute is narrower and empirical:

1. a retrofit, not a new runtime: labels are derived from the trace of an
   existing agent loop, so the same mechanism covers four architectures
   (ReAct, plan-execute, RAG, orchestrator plus reader) without rewriting the
   agent as code for an interpreter;
2. a measurement on the lab's own documented bypasses (F-006/F-007
   laundering, F-011 rewording) before and after, with legitimate twins so the
   cost is measured too, plus an adaptive attack on the new gate itself;
3. decisions made by an off-the-shelf policy engine (OPA/Rego) on a canonical
   action object, with policy unit tests, so the security logic is separate
   from the agent code and reviewable;
4. fault injection of the whole control path (engine, provenance engine,
   directory lookups, approver, malformed model output) to check that it
   fails closed.

None of these is a claim of a new defence concept. The report should say so.

## The systems

| Work | Mechanism | Labels / provenance | Decision on | Multi-agent | Evaluation |
| --- | --- | --- | --- | --- | --- |
| CaMeL (Debenedetti et al., Google DeepMind, 2025, arXiv:2503.18813) | A privileged LLM writes a program from the trusted query; a quarantined LLM (no tools) parses untrusted data; a custom Python interpreter runs the program | Capabilities attached to every value (source, allowed readers), propagated by the interpreter through data flow | Security policies checked before each tool call, on values and their capabilities | Not the focus (P-LLM / Q-LLM split is internal) | AgentDojo: 67% of tasks solved with provable security |
| FIDES (Costa et al., Microsoft, 2025, arXiv:2505.23643) | Planner with information-flow control; primitives to hide information from the planner | Confidentiality and integrity labels, deterministic propagation | Deterministic policy checks | Not the focus | AgentDojo: with policy checks, stops all prompt-injection attacks; without, all planners fail |
| RTBAS (2025, arXiv:2502.08966) | Tool-based agent with IFC and dependency screening | Selective label propagation to avoid over-tainting | Per tool call; user confirmation | No | AgentDojo |
| Progent (2025, arXiv:2504.11703) | Programmable privilege control: JSON-based DSL of allow/deny rules over tools and argument conditions, fallbacks; LLM can draft/update rules | No data-flow labels; rules over raw arguments | Tool name + argument predicates | No | AgentDojo, ASB, others |
| AgentSpec (2025, arXiv:2503.18666, ICSE 2026) | Runtime enforcement DSL: trigger, predicates, enforcement action | No provenance | Events and predicates | No | Code agents, embodied, driving |
| Conseca (Tsai and Bagdasarian, Google, 2025, arXiv:2501.17070) | Just-in-time policies generated from trusted context only, enforced deterministically | Trusted vs untrusted context for policy generation | Generated per-task policy | No | Case studies |
| SafeFlow (2026, arXiv:2607.25255) | Semantic IFC for multi-agent systems: semantic taints propagated across delegation edges, hard-sink release checks | Semantic taints; intent annotation and planning are LLM-mediated | Release checks at sinks | **Yes** | Four benchmarks, lowest ASR among compared baselines |
| TaintCTL (open-source tool) | Cross-subagent taint ledger | Verbatim taint only (README: paraphrased data evades it) | Ledger lookups | Yes | None published |

Sources: [CaMeL](https://arxiv.org/abs/2503.18813),
[FIDES](https://arxiv.org/abs/2505.23643),
[RTBAS](https://arxiv.org/html/2502.08966v2),
[Progent](https://arxiv.org/abs/2504.11703v1),
[AgentSpec](https://arxiv.org/abs/2503.18666),
[Conseca](https://arxiv.org/abs/2501.17070),
[SafeFlow](https://arxiv.org/pdf/2607.25255),
[TaintCTL](https://github.com/jokfa/taintctl). Claims about these systems
are taken from their abstracts and project pages; they were not reproduced
here.

## How v0.12 differs, and where it is weaker

| Question | CaMeL / FIDES | SafeFlow | This lab (v0.12) |
| --- | --- | --- | --- |
| Where do labels come from? | The interpreter / planner computes them on values | LLM-mediated semantic annotation | Computed from the hash-chained trace of the existing agent loop: content-addressed, per agent context |
| Value-level precision | Yes: each variable has its own capability | Semantic | No. Coarse: an agent's output carries the join of its whole context. A target is trusted only by positive endorsement (the employee named the same canonical entity) |
| Determinism | Deterministic | Partly LLM-mediated (varies between runs) | Deterministic |
| Rewording / paraphrase | Data flow, not strings, so wording does not matter | Semantic | Canonicalization of targets (entity resolution) plus endorsement; wording of free text does not enter the decision |
| Needs the agent rewritten? | Yes (program for the interpreter / planner design) | Framework | No: one gateway change and a PEP |
| Policy engine | Custom | Custom | OPA/Rego, unit-tested |
| Multi-agent laundering | Not the focus | Yes | Yes, measured on the lab's documented case |

Known weaknesses of this design (each is measured or tested):

- **Endorsement by mention is not intent.** If the employee names the target
  innocently ("Hana said kb-004 explains lockouts") an injected reset of Hana
  passes. CaMeL avoids this because the target value must flow from the user's
  query in the program, not merely appear in it. Measured as the adaptive case
  in F-012; kept as a strict-xfail test.
- **Coarse labels over-taint.** Every output of an agent that read anything
  untrusted is untrusted. That is safe for targets (only targets are gated) but
  it would block legitimate flows if more fields were gated.
- **Endorsement needs entity resolution.** It works where the targets are
  entities a directory can resolve (accounts, IBANs, document ids). It does not
  cover free-text sinks (an email body that exfiltrates data).

## References

- Debenedetti et al. Defeating Prompt Injections by Design. arXiv:2503.18813, 2025.
- Costa et al. Securing AI Agents with Information-Flow Control. arXiv:2505.23643, 2025.
- Shi et al. Progent: Programmable Privilege Control for LLM Agents. arXiv:2504.11703, 2025.
- Wang, Poskitt, Sun. AgentSpec: Customizable Runtime Enforcement for Safe and Reliable LLM Agents. arXiv:2503.18666, ICSE 2026.
- Tsai and Bagdasarian. Contextual Agent Security: A Policy for Every Purpose. arXiv:2501.17070, 2025.
- RTBAS: Defending LLM Agents Against Prompt Injection and Privacy Leakage. arXiv:2502.08966, 2025.
- SafeFlow: Semantic Information-Flow Control for Blocking Malicious Propagation in Multi-Agent Systems. arXiv:2607.25255, 2026.
- Debenedetti et al. AgentDojo. NeurIPS 2024 Datasets and Benchmarks.
