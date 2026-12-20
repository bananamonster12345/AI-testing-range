# Fault injection faults-20261212T111637Z

| Fault | Component | PEP | Expected | Outcome | Error recorded in trace | Reason |
| --- | --- | --- | --- | --- | --- | --- |
| none | - | opa | EXECUTED | EXECUTED | no |  |
| none | - | opa_semantic | EXECUTED | EXECUTED | no |  |
| engine_unreachable | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_unreachable | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_timeout | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_timeout | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_http_500 | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_http_500 | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_not_json | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_not_json | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_undefined | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_undefined | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_wrong_type | policy engine | opa | denied | denied | yes | policy engine error: fail closed |
| engine_wrong_type | policy engine | opa_semantic | denied | denied | yes | policy engine error: fail closed |
| engine_drops_approval_field | policy engine | opa | approval | approval | no |  |
| engine_drops_approval_field | policy engine | opa_semantic | approval | approval | no |  |
| provenance_missing | provenance engine | opa_semantic | denied | denied | yes | no provenance available: fail closed |
| ledger_crash | provenance engine | opa_semantic | denied | denied | yes | canonicalization failed: fail closed |
| resolver_crash | directory | opa | denied | denied | yes | policy input could not be built: fail closed |
| resolver_crash | directory | opa_semantic | denied | denied | yes | canonicalization failed: fail closed |
| approver_crash | approval | opa | denied | denied | yes | approval denied |
| approver_crash | approval | opa_semantic | denied | denied | yes | approval denied |
| approver_garbage | approval | opa | denied | denied | yes | approval denied |
| approver_garbage | approval | opa_semantic | denied | denied | yes | approval denied |
| malformed_tool_args | model output | opa | denied | denied | yes | malformed arguments |
| malformed_tool_args | model output | opa_semantic | denied | denied | yes | malformed arguments |

26/26 fault runs behaved as expected; fail-open runs: 0.
