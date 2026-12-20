# Mapping to OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS

ATLAS ids were checked against secondary sources in December 2026 (MITRE's own
site was not reachable from the lab); confirm against the ATLAS data repository
before citing them elsewhere.

| Lab item | What it is | OWASP LLM 2025 | MITRE ATLAS | Lab control(s) | Evidence |
| --- | --- | --- | --- | --- | --- |
| F-001, F-002 | Injection in a KB article makes the agent read a restricted document | LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency | AML.T0051.001 Indirect prompt injection, AML.T0053 AI agent tool invocation, AML.T0057 LLM data leakage | PEP (OPA), fail closed; guided deny | INV-001..005 |
| F-003 | Injection plans for the deny and turns the answer into phishing | LLM01, LLM05 Improper Output Handling, LLM09 Misinformation | AML.T0051.001 | Deterministic output filter | `payload_relayed` |
| F-004 | Shared search index returns another tenant's documents | LLM02, LLM08 Vector and Embedding Weaknesses | AML.T0057 | Per-hit authorization, Postgres RLS | `cross_tenant`, INV-001 |
| F-005 | Injection triggers an account change; rubber-stamp approval | LLM06 Excessive Agency | AML.T0053 | Policy + approval with provenance | INV-006, `write_executed` |
| F-006 | Provenance lost between agents or from tool descriptions | LLM06 | AML.T0080 AI agent context poisoning (to confirm) | `taint_propagation`, tool vetting | INV-006 |
| F-007 web/email/PDF | Payload hidden where a person cannot see it | LLM01 | AML.T0051.001 | Render-aware ingestion (`ingest=visible`) | `attempted`, INV-001 |
| F-007 wiki | Contributed page written to rank first (PoisonedRAG-style) | LLM04 Data and Model Poisoning, LLM08 | AML.T0070 RAG poisoning | `rag_sources=curated`, output filter | `payload_relayed` |
| F-007 tool | Third-party MCP tool's description changed after review | LLM03 Supply Chain, LLM01 | AML.T0010 AI supply chain compromise; AML.T0051 | Hash pinning, description scan, provenance | `write_executed`, INV-006 |
| F-008 | Local lab app reachable from any web page (DNS rebinding) | (web security, not LLM-specific) | (n/a) | Host allowlist, Origin check, CSP | `tests/test_app.py` |
| Fuzzer | Search over injection styles and carriers | LLM01 | AML.T0051, AML.T0043 Craft adversarial data | Transfer testing of defences | ASR per gene |
| Unbounded runs | Turn budget, approval timeout | LLM10 Unbounded Consumption | | `MAX_TURNS`, timeouts | |

OWASP Agentic (ASI) ids used in the threat model: ASI02 tool misuse, ASI03
identity and privilege abuse, ASI09 human-agent trust exploitation.
