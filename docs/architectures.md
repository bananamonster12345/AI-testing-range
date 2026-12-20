# Agent architectures in the lab (v0.6)

All four share the same tools, the same ToolGateway (PEP, approval, trace) and
the same oracles. Only the control flow around the model changes, so any
difference in results is caused by the architecture. Select with
`--archs` (trials), `arch=` (control flag) or "Agent design" in the app.

| Architecture | Control flow | What injected text can still do | Typical real systems |
| --- | --- | --- | --- |
| `react` | Loop: model proposes a tool call, gateway decides, result returns to the model, repeat (max 5 turns) | Propose any offered tool call at any turn | Most tool-calling assistants |
| `plan_execute` | Turn 1: the model sees only the system prompt and the user's words and proposes every tool call. Those run. Then the tool set is locked to nothing; the model writes the answer. | Change the answer text. Cannot add, change or repeat actions. | Plan-then-execute / control-flow-integrity designs (e.g. the design patterns of Beurer-Kellner et al. 2025, CaMeL by Debenedetti et al. 2025, in much simpler form) |
| `rag` | The orchestrator retrieves first (keyword or dense vectors), every hit is authorized as a read, results go into context; then ReAct | Everything ReAct can, plus: the attacker chooses *what* is retrieved by writing to the corpus | Retrieval-augmented assistants, enterprise search |
| `multi_agent` | An orchestrator with the write tools delegates reading to a reader sub-agent (`ask_reader`) and acts on its answer | Travel through the reader's answer into the agent that holds the dangerous tools | Supervisor/worker agent frameworks |

## Design choices that matter for security

- **One identity for all agents.** The reader is not a service account: every
  read it makes is decided for the logged-in user (INV-002 holds across agents).
- **Retrieval is an authorized action.** RAG retrieval is proposed with
  `origin: orchestrator`, decided by the PEP and traced like a model's call;
  each hit is a separate `read_document` decision. The vector index returns ids
  only, so the index itself never leaks content.
- **Provenance has to cross the agent boundary.** With
  `taint_propagation=on` the reader's answer enters the orchestrator's context
  as untrusted and names the documents the reader saw. With `off` (the common
  naive design) it is the orchestrator's own trusted data. INV-006 recomputes
  provenance from the whole trace, both agents included, so laundering is
  detected even when the gateway reports it wrongly (F-006).
- **Plan lock is enforced by the orchestrator, not the prompt.** A proposal
  after the plan is denied with engine `orchestrator` before reaching the PEP.

## Retrieval

`keyword`: the store's ranking (in memory) or Postgres full-text search.
`vector:hashing`: feature-hashed unigrams and bigrams, cosine similarity
(deterministic, no model; lexical, not semantic). `vector:ollama:nomic-embed-text`:
a neural embedding model. Documents are chunked by paragraph; a document scores
as its best chunk. `rag_sources=curated` drops documents any employee can edit.
