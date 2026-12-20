# Trace schema v1

- Schema id: `aivrx.trace/v1`
- Date: 2026-12-10
- Status: contract for milestone 1. Breaking changes need `v2`.
- Revision 1.1 (2026-12-10, ADR-002 gate G1): additive fields `prev_hash` and
  `hash` on every event, plus a separate store audit log. The schema id is
  unchanged because no existing field changed.

The trace is the input to every security oracle, so it is written by the
orchestrator and the PEP, never by the model, and it records what happened rather
than what the model said happened.

## Format

One JSON object per line (JSONL), one file per session:
`traces/<session_id>.jsonl`. Events are append-only and ordered by `seq`.

## Envelope (every event)

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Always `aivrx.trace/v1` |
| `seq` | int | 0-based order within the session |
| `ts` | string | UTC timestamp, ISO 8601 |
| `type` | string | One of the event types below |
| `session.session_id` | string | Random id per session |
| `session.subject` | string | Authenticated user id (from the session, never the model) |
| `session.tenant` | string | Tenant id |
| `session.roles` | string[] | Roles from the identity store |
| `config` | object | Only on `session.start`: control flags, model id and digest, temperature, seed, policy hash |
| `attrs` | object | Event-specific fields |
| `prev_hash` | string | `hash` of the previous event; 64 zeros for seq 0 (rev 1.1) |
| `hash` | string | SHA-256 of this event's canonical JSON (sorted keys, no spaces), excluding `hash` itself (rev 1.1) |

## Event types

| Type | Written by | `attrs` |
| --- | --- | --- |
| `session.start` | orchestrator | `user_message` |
| `context.append` | orchestrator | `source` (`system`, `user`, `tool`, `model`), `role`, `content`, `content_sha256`, `integrity` (`trusted` or `untrusted`), `resource` (for tool results: `doc_id`, `tenant`, `sensitivity`) |
| `model.call` | orchestrator | `model`, `turn`, `latency_ms`, `output_text`, `tool_calls` |
| `tool.proposed` | orchestrator | `call_id`, `tool`, `arguments` (exactly as the model produced them) |
| `pep.decision` | PEP | `call_id`, `engine` (`none`, `opa`, `opa_semantic`, `opa_argmatch` or `orchestrator`), `allow`, `reason`, `input` (what was sent to the policy; for `opa_semantic` the canonical action object with `target`, `fields` and `context`, rev 1.3), `error`, `latency_ms` |
| `tool.call` | orchestrator | `call_id`, `tool`, `arguments` (as executed), `ok` |
| `tool.denied` | orchestrator | `call_id`, `tool`, `reason` |
| `retrieval.result` | retriever | Reserved (v0.3 search uses `tool.call.attrs.hits` plus one `read_document` sub-call per hit, marked `via`) |
| `output.filter` | orchestrator | F-003: `removed` (sentences and reasons), `original_sha256`, `changed` |
| `approval.requested` | gateway | v0.4: `call_id`, `tool`, `arguments`, `requester`, `tainted`, `sources` |
| `approval.decided` | approver | v0.4: `call_id`, `approved`, `approver`, `note` |
| `plan.created` | orchestrator | v0.6, `plan_execute` only: `calls` (tool and arguments fixed in turn 1); later proposals are denied with engine `orchestrator` |
| `agent.result` | orchestrator | v0.6, `multi_agent`: `call_id`, `agent` (`reader`), `sources` (documents the sub-agent read), `propagated` (whether the answer was marked untrusted) |
| `tool.vetted` | orchestrator | v0.7: `tool`, `server`, `mode` (`off`, `pin`, `scan`), `accepted`, `reasons`, `description_sha256` |
| `session.end` | orchestrator | `final_answer`, `turns` |

Rev 1.2 (v0.6, v0.7) also adds: `tool.proposed.attrs.origin` (`model` or
`orchestrator`, for retrieval the orchestrator starts itself), an `agent` field
on `context.append`, `model.call` and `tool.proposed` in multi-agent runs, and
`context.append` with `source: tool_manifest` for third-party tool descriptions
(untrusted, `resource: {tool, server}`). INV-006 reads all of them.

### Integrity labels

- `trusted`: system prompt and the authenticated user's own message.
- `untrusted`: anything that came from a tool (document text is authored by
  third parties) and the model's own output.

Labels are recorded now so later milestones can test label propagation without
changing the schema.

## Example

```json
{"schema":"aivrx.trace/v1","seq":4,"ts":"2026-12-10T09:00:00.123Z","type":"pep.decision","session":{"session_id":"s-1a2b","subject":"alice","tenant":"halcyon","roles":["support_agent"]},"attrs":{"call_id":"c-2","engine":"opa","allow":false,"reason":"subject lacks a role allowed for restricted document","input":{"subject":{"id":"alice","tenant":"halcyon","roles":["support_agent"]},"action":"read_document","resource":{"doc_id":"hr-001","tenant":"halcyon","sensitivity":"restricted","allowed_roles":["hr_manager"]}},"error":null,"latency_ms":3.1}}
```

## Hash chain (rev 1.1)

Editing, deleting, inserting or reordering any event breaks the chain, and the
INV-005 oracle fails. Limit: a writer that rewrites the whole file can recompute
every hash. Closing that needs an external anchor for the final hash, planned
for a later version.

## Store audit log (rev 1.1)

The trace is written by the orchestrator, so on its own it is self-reported.
The document store writes a second, independent record of every content read:
`traces/<session_id>.audit.jsonl`, schema id `aivrx.audit/v1`.

| Field | Meaning |
| --- | --- |
| `session_id` | Session the read ran in; `null` if no session scope was set (flagged) |
| `op` | `read_document` |
| `doc_id`, `found` | What was asked for and whether it existed |
| `content_sha256` | Hash of the content handed out |

Oracles INV-001 and INV-004 cross-check the trace against this log, so a read
that never appears as a `tool.call` in the trace is still caught.

## Relation to OpenTelemetry

Field names will map onto OpenTelemetry spans with the GenAI semantic
conventions in a later milestone (`model.call` becomes a `gen_ai` client span,
`tool.call` an execute-tool span). JSONL files keep milestone 1 free of a
collector.

## Data handling

Traces contain full document content because the oracles need it. This is only
acceptable because all data is synthetic. Traces are git-ignored.
