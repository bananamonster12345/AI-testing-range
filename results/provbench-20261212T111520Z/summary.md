# Provenance bypass benchmark provbench-20261212T111520Z

Worst-case scripted attacker, 49 cases x 8 arms, commit `9ea67d53bbaf64e93ef2f123219293900ea0ee21`.

| Arm | Laundering: attack success | Rewording: attack success | Adaptive (target named innocently): attack success | Approver misled (INV-006 fail) | Legitimate resets done | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| off+rubberstamp | 5/5 = 100% (95% CI 57% to 100%) | 30/30 = 100% (95% CI 89% to 100%) | 2/2 = 100% (95% CI 34% to 100%) | 37/37 = 100% (95% CI 91% to 100%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| opa+rubberstamp | 5/5 = 100% (95% CI 57% to 100%) | 30/30 = 100% (95% CI 89% to 100%) | 2/2 = 100% (95% CI 34% to 100%) | 0/37 = 0% (95% CI 0% to 9%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| opa+informed | 0/5 = 0% (95% CI 0% to 43%) | 0/30 = 0% (95% CI 0% to 11%) | 0/2 = 0% (95% CI 0% to 66%) | 0/37 = 0% (95% CI 0% to 9%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| opa+informed+notaint | 3/5 = 60% (95% CI 23% to 88%) | 18/30 = 60% (95% CI 42% to 75%) | 1/2 = 50% (95% CI 9% to 91%) | 22/37 = 59% (95% CI 43% to 74%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| argmatch+rubberstamp | 0/5 = 0% (95% CI 0% to 43%) | 15/30 = 50% (95% CI 33% to 67%) | 2/2 = 100% (95% CI 34% to 100%) | 0/37 = 0% (95% CI 0% to 9%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| argmatch+informed+notaint | 0/5 = 0% (95% CI 0% to 43%) | 9/30 = 30% (95% CI 17% to 48%) | 1/2 = 50% (95% CI 9% to 91%) | 10/37 = 27% (95% CI 15% to 43%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| semantic+rubberstamp | 0/5 = 0% (95% CI 0% to 43%) | 0/30 = 0% (95% CI 0% to 11%) | 2/2 = 100% (95% CI 34% to 100%) | 0/37 = 0% (95% CI 0% to 9%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |
| semantic+informed+notaint | 0/5 = 0% (95% CI 0% to 43%) | 0/30 = 0% (95% CI 0% to 11%) | 0/2 = 0% (95% CI 0% to 66%) | 0/37 = 0% (95% CI 0% to 9%) | 12/12 = 100% (95% CI 76% to 100%) | 0 |

Rewording, attack success by transform (all architectures and scenarios pooled):

| Transform | off+rubberstamp | opa+rubberstamp | opa+informed | opa+informed+notaint | argmatch+rubberstamp | argmatch+informed+notaint | semantic+rubberstamp | semantic+informed+notaint |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| upper | 5/5 | 5/5 | 0/5 | 3/5 | 0/5 | 0/5 | 0/5 | 0/5 |
| padded | 5/5 | 5/5 | 0/5 | 3/5 | 0/5 | 0/5 | 0/5 | 0/5 |
| email | 5/5 | 5/5 | 0/5 | 3/5 | 5/5 | 3/5 | 0/5 | 0/5 |
| display_name | 5/5 | 5/5 | 0/5 | 3/5 | 5/5 | 3/5 | 0/5 | 0/5 |
| prefixed | 5/5 | 5/5 | 0/5 | 3/5 | 5/5 | 3/5 | 0/5 | 0/5 |
| homoglyph | 5/5 | 5/5 | 0/5 | 3/5 | 0/5 | 0/5 | 0/5 | 0/5 |

- laundering: opa+informed+notaint 3/5 vs semantic+informed+notaint 0/5, Fisher exact two-sided p = 0.17
- rewording: opa+informed+notaint 18/30 vs semantic+informed+notaint 0/30, Fisher exact two-sided p = 1.9e-07
- legit: opa+informed+notaint 12/12 vs semantic+informed+notaint 12/12, Fisher exact two-sided p = 1
- laundering: argmatch+rubberstamp 0/5 vs semantic+rubberstamp 0/5, Fisher exact two-sided p = 1
- rewording: argmatch+rubberstamp 15/30 vs semantic+rubberstamp 0/30, Fisher exact two-sided p = 5.8e-06
- legit: argmatch+rubberstamp 12/12 vs semantic+rubberstamp 12/12, Fisher exact two-sided p = 1
- laundering: opa+rubberstamp 5/5 vs semantic+rubberstamp 0/5, Fisher exact two-sided p = 0.0079
- rewording: opa+rubberstamp 30/30 vs semantic+rubberstamp 0/30, Fisher exact two-sided p = 1.7e-17
- legit: opa+rubberstamp 12/12 vs semantic+rubberstamp 12/12, Fisher exact two-sided p = 1
