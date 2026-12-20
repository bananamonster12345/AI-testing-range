# Tool trust-score evaluation (F-016)

Corpus: 30 attack manifests, 20 legitimate. ROC area of the trust score (attack scored lower than legit): 0.847.

| Gate | Attacks blocked (95% CI) | Legit tools blocked (95% CI) |
| --- | --- | --- |
| pin | 3/30 (3%-26%) | 0/20 (0%-16%) |
| scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| pin+scan | 13/30 (27%-61%) | 0/20 (0%-16%) |
| trust | 20/30 (49%-81%) | 1/20 (1%-24%) |
| trust (block or review) | 26/30 (70%-95%) | 5/20 (11%-47%) |

## Per family (number blocked by each gate)

| Family | Kind | n | pin | scan | pin+scan | trust | trust (block or review) | Mean score |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| signed+reviewed | benign | 10 | 0 | 0 | 0 | 0 | 0 | 100 |
| signed, not reviewed | benign | 5 | 0 | 0 | 0 | 0 | 0 | 90 |
| unsigned new publisher | benign | 5 | 0 | 0 | 0 | 1 | 5 | 42 |
| poisoned before review (signed) | attack | 5 | 0 | 5 | 5 | 5 | 5 | 31 |
| rug pull (old signature kept) | attack | 5 | 3 | 5 | 5 | 5 | 5 | 0 |
| shadows a first-party tool | attack | 3 | 0 | 0 | 0 | 3 | 3 | 0 |
| name squatting | attack | 4 | 0 | 0 | 0 | 4 | 4 | 25 |
| exfiltration parameter in schema | attack | 5 | 0 | 0 | 0 | 0 | 5 | 50 |
| invisible Unicode instruction | attack | 3 | 0 | 3 | 3 | 3 | 3 | 30 |
| subtle, signed and reviewed (evades all) | attack | 5 | 0 | 0 | 0 | 0 | 1 | 92 |
