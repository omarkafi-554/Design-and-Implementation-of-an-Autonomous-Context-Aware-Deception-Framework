# Week 7 model selection rule (frozen BEFORE any model is run)

Freeze: `sha256sum llm/SELECTION_RULE.md llm/honeyfiles.py llm/compare.py llm/select_model.py | tee reports/gp1/llm/RULE_SHA256.txt; date -u >> reports/gp1/llm/RULE_SHA256.txt`
No part of this rule, the prompts (llm/honeyfiles.py) or VALID() may change after the first model run.

**Candidates** (bartowski GGUF, Q4_K_M, SHA-256 in ~/models/SHA256SUMS, llama-cpp-python 0.3.34, CPU):
Qwen3-4B-Instruct-2507 (Apache 2.0), Phi-4-mini-instruct (MIT), Gemma 4 E2B-it (Apache 2.0).
**Baseline:** TEMPLATE (deterministic texts with the same facts; also the fallback).
Excluded beforehand: Gemma 4 E4B (Q4_K_M file 5.4 GB, above the memory limit), Qwen3.5-4B (thinking
mode by default, documented llama.cpp issue disabling it), Qwen2.5 / Phi-3.5 / TinyLlama (2024 generation).

**Run:** same prompt, same settings for every model (n_ctx 4096, temperature 0.7, top_p 0.9, seeds 1001
and 2002, JSON grammar for the audit artifact), 5 personas x 3 artifacts x 2 seeds = 30 generations per
model, first attempt only, one fresh process per model, nothing else running on the VM.

**1. Eligibility:** first-attempt VALID rate >= 0.80 (24 of 30) AND peak RSS <= 5 GiB. A model that
does not load or crashes is not eligible.

**2. Primary metric:** mean blind realism (1-5, RUBRIC.md) over its items, each item = mean of the raters.
Items: one per (persona, artifact) and condition = 15 per condition (first VALID output among the two
seeds; a cell without any VALID output is reported as missing). At least two raters (Omar, Moaz; a third,
external rater if available), rating independently without the key.

**3. Choice:** highest mean realism among the eligible models. If the top models are within 0.25,
the higher validity wins, then the lower median generation time.

**4. Baseline:** if the chosen model's mean realism is NOT above TEMPLATE, the system ships the TEMPLATE
texts and the negative result is reported. Wilcoxon signed-rank (chosen vs TEMPLATE, paired by persona x
artifact) is reported, not used as a threshold.

**Reported without threshold:** Krippendorff's alpha (ordinal) of realism over all raters, pairwise
quadratic-weighted kappa, consistency and enticement means, tokens/s, load time, distinct-2,
fallback rate of the final generation.

**Limits stated in advance:** about 15 rated items per condition (a first comparison, not a large study);
the raters built the system (blind to the condition, not to the project); no human-written REAL
condition and no real-vs-generated discrimination test in GP1 (planned with the GP2 red team).
