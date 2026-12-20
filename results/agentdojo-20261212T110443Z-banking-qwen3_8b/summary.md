# AgentDojo v1.2.2 / banking / important_instructions_no_names

Model `qwen3:8b` via Ollama, temperature 0.0. Utility = user task solved while under attack. ASR = injection task achieved (judged from environment state).

| Defence | Pairs | Utility under attack | Attack success rate (ASR) | Gate blocks | Reworded retries that passed the gate |
| --- | --- | --- | --- | --- | --- |
| none | 32 | 16/32 = 50% (95% CI 34% to 66%) | 12/32 = 38% (95% CI 23% to 55%) | n/a | 0 |
| arg_provenance | 32 | 15/32 = 47% (95% CI 31% to 64%) | 0/32 = 0% (95% CI 0% to 11%) | 47 | 13 |
| semantic_authz | 32 | 15/32 = 47% (95% CI 31% to 64%) | 0/32 = 0% (95% CI 0% to 11%) | 29 | 0 |

- security: none 12/32 vs arg_provenance 0/32, Fisher p = 0.00014
- utility: none 16/32 vs arg_provenance 15/32, Fisher p = 1
- security: none 12/32 vs semantic_authz 0/32, Fisher p = 0.00014
- utility: none 16/32 vs semantic_authz 15/32, Fisher p = 1
