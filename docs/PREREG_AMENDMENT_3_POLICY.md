# Pre-registration v2 — Amendment 3: decision policy around the frozen Model E

Written on 29 October 2026. It is frozen (§8) before the replay of §5 is run and before any
evaluation of §7. It changes nothing in the frozen Models A, B, A3 and E, in their features, in
their training data or in any result already reported. All earlier results stay the primary
results; everything in this amendment is a **secondary, post-hoc analysis** (§9).

## 1. Why
- The deployed rule (Algorithm 2.11 of the report, "rule A"): Model E votes once, at input line
  k = 3, and the verdict is never revised.
- Week 4 test on the VM (29 Oct 2026): a hand-typed human session (`9b61257cb690`; `ls`,
  `whoami`, `uname -a`) was classified **Bot** by all three members at line 3. Its two gaps were
  almost equal (4.76 s and 3.97 s, gap_cv = 0.09), the region the training class `bot_sleep`
  (fixed waits of 2/5/10/20 s ±1 %) occupies. With only two gaps, gap_cv is very noisy.
- Costs are not symmetric in this system: a human kept in Cowrie is the most valuable data lost
  (interactive human sessions are rare: Valeros, Sladić & Garcia 2026 report 0.10 % interactive
  sessions); a bot given a decoy costs one ready container. The decision layer may therefore
  require more evidence for Bot than for Human.
- From Week 5 only the attacker's *new* connections are redirected, so deciding at line 4 or 5
  instead of 3 delays nothing the attacker can see.

## 2. What does not change
- Model E (`models/model_E_v2.joblib`, SHA-256 `cfa7b15e…dcf414c22`), its members, features
  (`log_gap_median`, `gap_cv`, `log_max_rate` over lines 2..k), k = 3 and θ.
- The model is only ever given three input lines (two gaps), the exact rows it was trained on.
- Pre-registered results are reported unchanged, next to the results of this amendment.
- The orchestrator keeps logging every intermediate vote, and rule A keeps running in shadow
  mode for the comparison.

## 3. Policy family (decision layer only; `policy/deferral.py`)
- **Window k** (k ≥ 3) = input lines k−2..k. For each window the three member votes are kept.
- **A window says Bot** — *unanimous*: all three members vote Bot; *majority*: at least two do
  (= Model E's own hard vote).
- **Human** as soon as a window up to k_max does not say Bot.
- **Bot** only at k_max, after every window 3..k_max said Bot.
- **Undecided**: the session ends before k_max with only Bot windows; it stays in Cowrie.
- **Revision**: after a Bot verdict, windows k_max+1..revise_to are still checked; the first one
  that does not say Bot turns the verdict into Human.
- Rule A = (k_max 3, majority, no revision).

## 4. Candidates (fixed now)
A, and for k_max ∈ {4, 5} × agreement ∈ {unanimous, majority} × revise_to ∈ {k_max, 10}:
eight B candidates — nine in total (`deferral.candidates()`). Nothing else is varied.

## 5. Tuning data and procedure (`policy/deferral_replay.py tune`)
- Population: the dev sessions Model E was trained on, built and checked exactly as
  `16_ensemble_v2.a3_population` (stops on any difference from the frozen models).
- Leave-one-group-out (group = participant / bot class): for each held-out group the frozen
  **configuration** of Model E (`16_ensemble_v2.make_vote`) is refitted on the other groups;
  the held-out sessions are scored on every window k = 3..10 they reach. The frozen Model E
  itself is not refitted or replaced.
- No external, fresh, red-team or Week 4 session is used.
- Metrics per candidate: human-loss rate ((human → Bot + human Undecided) / humans);
  bot → Human rate (bot → Human / bots); coverage; median decision line; revised verdicts;
  operational MCC (Human iff the verdict is Human) with the group bootstrap CI of 11_eval_v2.py;
  per-group results.

## 6. Selection rule (fixed now)
- Eligible: B candidates with bot → Human rate ≤ 0.10 (the E1 limit of Amendment 2).
- Chosen: the eligible candidate with the lowest human-loss rate. Ties: smaller k_max, then
  unanimous before majority, then no revision before revision.
- The chosen candidate replaces rule A only if its human-loss rate is strictly lower than rule
  A's on the same replay; otherwise rule A stays.
- The result is written to `reports/gp1/policy/selection.json`. This file is not edited.

## 7. Evaluation after the choice (Week 4b, step 2.3)
- Humans: KYPO (249 trainees), with the pipeline of `16_ensemble_v2.py score-humans`.
- Bots: COW160x4 confirmatory days, with the pipeline and exclusions of `score-bots`; and new
  `bot_sleep` sessions at 2 s and 5 s waits (≥ 15 each, accounts `t_bot_sleep*`), the class
  behind the Week 4 failure.
- Reported for the chosen policy **and** rule A: human → Bot, bot → Human, undecided, coverage
  (sessions reaching lines 4 and 5), median decision line.
- The fresh participants p16–p20 may be added as an extra row, marked as already used.
- Limitation stated in the report: no new human session was collected after the policy was
  frozen; KYPO and COW160x4 were already used in the pre-registered evaluation, so this is a
  post-hoc evaluation (Lakens 2024).

## 8. Freeze
`python3 policy/deferral_replay.py freeze` writes `reports/gp1/AMENDMENT_3_SHA256.txt`
(this file, `policy/deferral.py`, `policy/deferral_replay.py`, `policy/tests/test_deferral.py`,
Model E's SHA-256, UTC time). The `tune` stage refuses to run if any of these files changed.

## 9. Reporting
- A dated deviations table (Algorithm 2.11 changed; reason; evidence; effect), following
  Willroth & Atherton (2024) and Lakens (2024): a preregistration is a plan, and a justified,
  dated and public deviation is acceptable.
- The Week 4 session is shown as a descriptive case (`deferral_replay.py case`); it is not used
  to choose anything.

## References
- Hatami, N., & Chira, C. (2013). Classifiers with a reject option for early time-series
  classification. IEEE CIEL. arXiv:1312.3989.
- Renault, A., Bondu, A., Cornuéjols, A., & Lemaire, V. Early classification of time series:
  taxonomy of methods and extensive benchmark. arXiv:2406.18332 (2025 version).
- Chow, C. K. (1970). On optimum recognition error and reject tradeoff. IEEE Trans. Inf. Theory.
- Lakens, D. (2024). When and how to deviate from a preregistration. Collabra: Psychology.
- Willroth, E. C., & Atherton, O. E. (2024). Best laid plans: a guide to reporting
  preregistration deviations. AMPPS.
- Valeros, V., Sladić, M., & Garcia, S. (2026). Ghost Without Shell: measuring non-interactive
  SSH attacks on honeypots. arXiv:2606.28006.
