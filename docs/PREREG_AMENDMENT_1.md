# Amendment 1 to PREREGISTRATION_v2 (2026-10-17)

Written after the confirmatory external results were seen, and BEFORE (a) collecting the fresh
sessions p16-p20 and (b) downloading the COW160x4 days listed below. The frozen
PREREGISTRATION_v2.md (7a55cd80...) is not modified.

## Results already seen
- P3 (Model A, k = 3, DT) failed: conditional FPR 0.8566, family macro FPR 0.7372.
- P4 (Model A3) passed: KYPO human recall 0.8675 (95 % CI 0.823-0.908).
- A3 on the same confirmatory bots: conditional false-human rate 0.0053, family macro 0.015.
- Post-hoc cause: frozen Model A splits only on log_first_latency (importance 1.0), which on
  COW160 follows the honeypot configuration (FPR g1 0.066, g4 1.000).

## Unchanged
All v2 criteria (P1-P4), their verdicts, and P2 for Models A and B on p16-p20.

## Added: confirmation of Model A3 (frozen file models/model_A3_v2.joblib, 6dee5128...)
No refit, no change of features, k, algorithm or decision threshold.
- C1 (fresh humans): A3 TPR on p16-p20 at line k = 3 >= 0.80, with its 95 % CI.
- C2 (new external bots): COW160x4 days 2025-07-06, 2025-07-16, 2025-07-23, 2025-08-02,
  2025-08-14. Draw: the 40 complete days not used before (exploration, first confirmatory and
  partial days excluded), in date order, 5 blocks of 8; one day per block with
  numpy.random.default_rng(20261017).integers(8). The same procedure with seed 20261012 over the
  45 days in blocks of 9 reproduces the first confirmatory draw. Same pipeline, template label
  (kappa = 5), and blind inspect + exclusions before scoring as in section 8.
  Criteria: conditional FPR <= 10 % and family macro FPR <= 10 %, with 95 % CIs.
- KYPO is not reused for this confirmation (its result is already known).

## Decision rule (fixed now)
- C1 and C2 pass: A3 is the operational classifier of the GP1 Orchestrator.
- Either fails: a new pre-registered protocol (v3) is written before any new data:
  realistic replayed bot scripts from the exploration days, randomized honeypot latency,
  out-of-domain model selection, and an abstain option.

## Limitation
Promoting A3 was decided after seeing the confirmatory results; C1 and C2 exist to test that
choice on data nobody has seen.
