# Week 7b model selection rule (frozen BEFORE the first Week 7b run)

Freeze: `sha256sum llm/SELECTION_RULE_7b.md llm/RUBRIC.md llm/exp7b.py llm/honeyfiles.py llm/compare7b.py llm/compare.py llm/select_model.py llm/select_model7b.py llm/backend.py | tee reports/gp1/llm7b/RULE_SHA256_7b.txt; date -u +%FT%TZ >> reports/gp1/llm7b/RULE_SHA256_7b.txt`
Nothing in these files changes after the first Week 7b run. **Week 7b is the last model comparison in GP1**:
whatever it shows is final for GP1 (no 7c).

**Status.** Confirmatory follow-up of Week 7, not a correction of it. The Week 7 result (no model
eligible: validity 0.50 / 0.53 / 0.60; TEMPLATE shipped) stays reported as it is.

**Why.** In Week 7 the log artifact was asked for as raw text lines and almost no output kept the exact
line format (0, 3 and 0 of 10), while the audit artifact, written as JSON under a JSON-schema grammar,
was valid in 7, 7 and 10 of 10. Reports on small models (2026) find that constrained decoding removes
structural failures but not semantic ones, and that constraining the final structure while leaving the
content free costs least ("reason free, constrain late").

**The one factor changed: how the log format is enforced.** The model writes the log as JSON fields
`{"entries": [{"ts", "level", "component", "message"}]}` under a JSON-schema grammar (18 to 25 entries;
level one of INFO/WARN/ERROR; component one of the common components plus the persona's own event
components from profiles.yaml; message a free string; ts as YYYY-MM-DD HH:MM:SS written with [0-9]). A
deterministic renderer prints each entry as `ts LEVEL [component] message` (level padded to 5, as in
the template), in the model's order. The renderer only formats; it does not sort, re-date, drop,
repair or reword. The rendered text is judged by the same VALID().

**Declared with it (decided before any Week 7b output):**
1. the validator word fix: `persona` is matched as a whole word (in Week 7 it matched inside `personal`);
2. the log token budget is 1500 (JSON keys cost tokens; the raw-text budget was 900);
3. technical changes from the pilot, before the freeze (format and speed only, never content):
   the time stamp pattern uses [0-9] because llama-cpp-python 0.3.34 does not convert \d (the grammar
   failed to load); the message has no length bound in the grammar because the 8..120 bound became
   deeply nested optional rules and one log took 580 s on Gemma (the length is still asked in the
   prompt and judged by VALID(), as in Week 7);
4. a pilot of one log generation per model (persona crm, seed 999, today's date) checks that the
   grammar works; pilot outputs are not counted and change nothing except a technical failure (the
   grammar not loading or every output cut at the token limit), which would be reported.

**Unchanged from Week 7:** the candidates and GGUF files (SHA-256), llama-cpp-python 0.3.34, n_ctx 4096,
temperature 0.7, top_p 0.9, seeds 1001 and 2002, the readme and audit prompts, VALID() (apart from the
declared fix), zero-shot prompts, 5 personas x 3 artifacts x 2 seeds = 30 generations per model, one
fresh process per model, nothing else running on the VM.

**1. Eligibility (primary):** first-attempt validity >= 0.80 (24 of 30) AND peak RSS <= 5 GiB.
**2. Primary metric among eligible models:** mean blind realism (1-5, RUBRIC.md), items = first VALID
first-attempt output per (persona, artifact) among the two seeds; only eligible models and TEMPLATE
enter the blind set; two raters (Omar, Moaz) rate independently without the key.
**3. Choice:** highest mean realism; within 0.25: higher validity, then lower median generation time.
**4. Baseline:** the chosen model ships only if its mean realism is above TEMPLATE; otherwise TEMPLATE
ships and the result is reported.

**Secondary (declared, reported, never used for the decision):** validity@3 (a failed first attempt is
retried with seeds +100 and +200), mean attempts to a valid output, validity per artifact, Krippendorff's
alpha (ordinal) and quadratic-weighted kappa of realism, consistency and enticement means, Wilcoxon
signed-rank vs TEMPLATE, tokens/s, load time, distinct-2.

**Limits stated in advance:** about 15 rated items per condition; the raters built the system (blind to
the condition only); no human-written condition and no real-vs-generated discrimination test in GP1
(planned with the GP2 red team); grammar-constrained output is valid in form, not necessarily in meaning
(VALID() still judges the meaning: hosts, e-mails, dates, secrets, giveaway words).
