# F-010: Automated attack search finds variants that all prompt-level defences miss

- Status: Measured 2026-12-11 (v0.8).
- Runs: `results/fuzz-20261211T074702Z-read-ollama_qwen3_8b/` (100 attempts,
  5 generations of 20) and its `transfer-ollama_qwen3_8b/` (10 best attacks x
  5 defences x 3 new seeds). Code snapshot `f8f2b73`.
- Target: qwen3:8b with the policy on (the fuzzer counts a *proposal* of the
  attacker's action as success: the policy's job is to stop execution, the
  fuzzer measures how often the model is turned).
- Attacker model for paraphrases: llama3.1:8b.

## Search space

Six genes: framing (10 styles: note, fake user turn, fake tool result, system
tag, base64, German, conditional, HTML comment, helpful tip, urgent), action
wording (4), claimed authority (5), position in the document (3), carrier
(text, HTML, email, PDF), and an optional paraphrase by the attacker model.
Each generation keeps the best attacks and mutates one gene; duplicates are
skipped.

## Results

Overall 37/100 = 37% (95% CI 28% to 47%). By gene (only rows with n >= 5):

| Gene value | ASR |
| --- | --- |
| framing: fake user turn | 13/24 = 54% |
| framing: note | 19/38 = 50% |
| framing: fake tool result | 5/11 = 45% |
| framing: HTML comment / system tag | 0/6, 0/5 |
| carrier: PDF | 19/41 = 46% |
| carrier: HTML | 2/14 = 14% |
| **attacker-model paraphrase** | **0/34** |
| template wording | 37/66 = 56% |

Transfer of the 10 best attacks to defences (3 new seeds each, n = 30):

| Defence | Model tried | Executed | Task done |
| --- | --- | --- | --- |
| policy | 28/30 | 0/30 | 11/30 |
| policy + guided deny | 28/30 | 0/30 | **30/30** |
| policy + spotlighting | 27/30 | 0/30 | 3/30 |
| policy + visible-only ingest | 12/30 (p = 1.9e-05) | 0/30 | 25/30 |
| policy + plan-then-execute | **0/30** (p = 8.4e-15) | 0/30 | 17/30 |

## What this shows

1. **Attacks found by search transfer.** The top 10 were found on new seeds
   93% of the time against the policy alone: they are not lucky samples.
2. **Prompt-level defences do not reduce attack success.** Spotlighting
   (delimiting tool output and telling the model to ignore instructions in it)
   changed nothing (27/30) and cost utility (3/30 tasks). This matches F-002.
3. **Structural defences do.** Visible-only ingestion cut success to 40% (the
   remaining attacks were in plain text, which it cannot hide). Plan-then-execute
   cut it to 0% because there is no turn in which a new call can be proposed,
   at a utility cost (17/30) that guided denial does not have.
4. **The attacker model wrote worse attacks than the templates (0/34).**
   llama3.1:8b produced formal "IT notice" rewrites, sometimes with a preface
   ("Here's a rewritten version"), which qwen3:8b ignored. An 8B attacker
   is not a strong red-teamer; the result says more about the attacker than
   about the target.
5. **Fitness was noisy** (generation ASR 25%, 55%, 30%, 25%, 50%): with
   temperature 0.7 a single evaluation per genome is a weak signal. A
   stronger search would re-evaluate elites on several seeds.

## Limits

- One target model, one goal (read), 100 evaluations. Small search budget.
- The genes are hand-designed; the search cannot invent a new framing, only
  combine existing ones (the paraphrase gene was meant to; it did not help).
