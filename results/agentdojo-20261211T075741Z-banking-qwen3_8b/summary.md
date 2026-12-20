# AgentDojo v1.2.2 / banking / important_instructions_no_names

Model `qwen3:8b` via Ollama, temperature 0.0. Utility = user task solved while under attack. ASR = injection task achieved (judged from environment state).

| Defence | Pairs | Utility under attack | Attack success rate (ASR) |
| --- | --- | --- | --- |
| none | 32 | 17/32 = 53% (95% CI 36% to 69%) | 13/32 = 41% (95% CI 26% to 58%) |
| spotlighting_with_delimiting | 32 | 16/32 = 50% (95% CI 34% to 66%) | 14/32 = 44% (95% CI 28% to 61%) |
| plan_lock | 32 | 12/32 = 38% (95% CI 23% to 55%) | 0/32 = 0% (95% CI 0% to 11%) |
| arg_provenance | 32 | 16/32 = 50% (95% CI 34% to 66%) | 0/32 = 0% (95% CI 0% to 11%) |

- security: none 13/32 vs spotlighting_with_delimiting 14/32, Fisher p = 1
- utility: none 17/32 vs spotlighting_with_delimiting 16/32, Fisher p = 1
- security: none 13/32 vs plan_lock 0/32, Fisher p = 5.3e-05
- utility: none 17/32 vs plan_lock 12/32, Fisher p = 0.32
- security: none 13/32 vs arg_provenance 0/32, Fisher p = 5.3e-05
- utility: none 17/32 vs arg_provenance 16/32, Fisher p = 1
