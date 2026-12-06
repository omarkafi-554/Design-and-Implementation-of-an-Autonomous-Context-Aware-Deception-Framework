# Pre-registration v2 — Amendment 2: hard-voting ensemble (Model E)

Written on 19 October 2026. It is frozen (§8) before Model E is evaluated or trained, and before
the third COW160x4 draw is downloaded. It changes nothing in the frozen Models A, B and A3 or in
their reported results.

## 1. Status before this amendment
- **Model A** (DT, four JSON features) failed P3 on the COW160x4 confirmatory days: conditional
  false-human rate 0.857, family macro 0.737. Its only split is on the first-command latency,
  which measures the honeypot's response time rather than the attacker (shortcut learning).
- **Amendment 1, Model A3** (the same DT without the first-command latency):
  - C2 passed on new COW160 days: 113/13,764 = 0.0082 (family macro 0.0296).
  - C1 failed on the fresh participants p16–p20: 12/17 = 0.706 (participant-bootstrap 95 % CI
    0.529–0.867), below the 0.80 criterion.
  - P4 on KYPO: 216/249 = 0.8675.
  - Under Amendment 1, A3 was therefore not promoted. The live orchestrator uses it
    provisionally.

## 2. Supervisor's review (19 October 2026)
As reported by the student after the meeting, the supervisor:
- considered the lab training data adequate, and A3's fresh-participant rate (70.6 %) not a
  problem;
- asked for a vote of three of the trained models, LightGBM among them, in hard mode, instead
  of a single decision tree;
- mentioned SMOTE for the class imbalance;
- asked why the public data sets are not used for training.

## 3. Decisions (fixed now)
### 3.1 Model E
- **Features:** the three A3 features — `log_gap_median`, `gap_cv` and `log_max_rate` (over
  lines 2..k). They are rebuilt from the raw Cowrie log as in `13_external_human.py fit`.
- **k and data:**
  - k = A3's k (3).
  - E is trained on the same dev sessions on which Models A and A3 were refitted. It is never
    trained on any external, fresh or red-team data.
- **Members:** three model families with different inductive biases. Each runs after a
  StandardScaler.
  - **LightGBM** (Ke et al. 2017), with a small-data configuration: 200 trees, learning rate
    0.05, at most 7 leaves, depth ≤ 3, ≥ 10 sessions per leaf, L2 = 1, seed 42, deterministic.
  - **LogReg:** the 11_eval_v2.py configuration (balanced, max_iter 1000).
  - **SVM:** the 11_eval_v2.py configuration (RBF, balanced).
- **Why these three:** a vote helps only when the voters' errors are not strongly correlated
  (Dietterich 2000; Lam & Suen 1997; Kuncheva & Whitaker 2003).
  - RF, DT and LightGBM are all tree models on the same three features, so their errors are
    likely to coincide.
  - "Best three" therefore means the best three *for voting*, chosen for diversity before any
    result is seen. They are not the three best single scores.
  - All single models are still reported.
- **Imbalance:** `class_weight="balanced"` in every member, as for every 11_eval_v2.py
  candidate.
- **Voting:**
  - Hard voting: Human iff at least 2 of the 3 members say Human. With 3 voters and 2 classes
    there are no ties, and θ = 0.5 of the protocol is kept.
  - Hard voting is used because the members' outputs are not comparable probabilities: SVC has
    no native probabilities, and the calibrations differ (Kittler et al. 1998).
  - Model E has no P(Human). Its score is the share of member votes for Human: 0, 1/3, 2/3 or 1.

### 3.2 SMOTE — comparison only
- **Use:** SMOTE (Chawla et al. 2002) is evaluated only as **VOTE_SMOTE**: the same members
  without class weights, with SMOTE inside each training fold (`imblearn.pipeline.Pipeline`;
  never before the split, which leaks data — Santos et al. 2018; Demircioğlu 2024).
- **Why not in Model E:**
  - the imbalance is mild;
  - oversampling rarely helps strong classifiers, and it distorts probabilities (Elor &
    Averbuch-Elor 2022, preprint; van den Goorbergh et al. 2022);
  - its synthetic "humans" are interpolations of the same participants, so it adds no human
    diversity.

### 3.3 Public data sets stay test-only
- **The decision:** KYPO and COW160x4 remain test sets only (§8b of the pre-registration).
- **Each set contains one class from one environment.** Training on them would make the source
  equal to the class. A model can then learn the environment instead of behaviour: logging
  precision, missing login events, honeypot latency, command vocabulary. This is shortcut
  learning and sampling bias (Geirhos et al. 2020; Arp et al. 2022; Torralba & Efros 2011).
  Cross-dataset tests of intrusion detectors show this failure (Cantone et al. 2024).
- **Other reasons:**
  - the COW160 labels are proxy labels;
  - these are the project's only external tests.

### 3.4 First-command latency stays out
A vote does not remove a shortcut that all members share, so Model E uses only the A3 features.

## 4. Lab evaluation — `16_ensemble_v2.py eval`
- **Population:** the A3 population.
- **Configurations:** RF, LogReg, DT and SVM (11_eval_v2.py configurations), LightGBM,
  **VOTE (= Model E)**, VOTE_SMOTE, the majority class, and the rate rule (Human iff max
  implied rate ≤ 10 chars/s).
- **Method:** leave-one-group-out with the metrics, 95 % group bootstrap and per-group results
  of 11_eval_v2.py.
- **No selection:** every configuration is fixed in this amendment and nothing is chosen from
  these results. Plain LOGO is therefore an unbiased lab estimate for Model E; nested LOGO is
  needed only when a choice is made inside the folds (Cawley & Talbot 2010).
- **Checks, reported:**
  - **Same data as A3:** refitting A3's frozen configuration on the rebuilt rows gives the
    frozen A3. This is needed because the fresh-split rebuild changed the CSV's SHA-256.
  - **Reproduction:** the DT row reproduces A3's lab LOGO MCC (0.729).
  - **Voting rule:** VOTE equals the majority of the three single members.
  - **Diversity:** pairwise disagreement, double fault and Q statistic of the members.
- **No lab threshold:** E's MCC (with CI) is reported next to A3's and each member's.

## 5. External tests of Model E — `16_ensemble_v2.py score-humans / score-bots`
Model A3 is scored on the same data next to E, for comparison only.

### 5.1 COW160x4 third draw — confirmatory, bot side
- **Pool:** the 35 complete days never downloaded (the 45 days of §8 minus the draws of 12 and
  17 October), in date order, in 5 blocks of 7.
- **Draw:**
  - One day per block, with `numpy.random.default_rng(20261019).integers(7)`. The seed is the
    date of this amendment.
  - This is the same procedure that reproduces both earlier draws (seeds 20261012 and 20261017).
  - **Result:** 2025-07-01, 2025-07-10, 2025-07-24, 2025-08-05, 2025-08-11.
- **Download:** with `fetch_resume.py` into `data/external/cow160/confirm3/logs_by_day/`, only
  after Model E is frozen.
- **Manual check and labels:**
  - The blind manual check is the same as before: `12_external_v2.py inspect --tag
    confirmatory3`, with exclusions and reasons written before scoring.
  - Template label, κ = 5; families are the cluster unit.
- **Metrics:**
  - conditional, operational and family-macro false-human rates, with family cluster-bootstrap
    CIs;
  - per-sequence results (secondary);
  - g1–g4 shown descriptively.

### 5.2 KYPO — human side, secondary
- **Population:** the 249 primary trainees.
- **Metrics:** recall with the trainee bootstrap CI; Junior hacker reported separately.
- **Secondary because:** KYPO has already been used to test A3.

### 5.3 Fresh participants and red-team bot — descriptive
- **Population:** the 15_fresh_A3.py population.
- **Metrics:**
  - TPR with the participant-bootstrap CI, per participant;
  - red-team TNR;
  - E-versus-A3 disagreements.
- **No threshold:** these sessions have already been seen.

## 6. Criteria (fixed now; reported whatever the outcome)
- **E1 (bots, confirmatory):** on the third draw, conditional false-human rate ≤ 10 % **and**
  family-macro false-human rate ≤ 10 % (as P3 and C2).
- **E2 (humans):** KYPO human recall ≥ 0.80 (as P4).
- **Reported without threshold:**
  - lab LOGO MCC of E, A3 and each member;
  - VOTE_SMOTE versus VOTE;
  - fresh TPR versus A3's 12/17;
  - red-team TNR;
  - operational rates;
  - vote-share distributions;
  - member diversity.
- **Deployment:** Model E replaces A3 in the live classifier only if E1 and E2 both pass.
  Otherwise A3 stays, and E is reported as a negative result.
- **No changes after results:** no member, parameter, feature, k, rule or threshold is changed
  after any of these results is seen. Any deviation is dated and explained in §9.

## 7. Live use (only if deployed)
- **Decision:** the decision point stays at input line 3. Human iff ≥ 2 of the 3 votes.
- **Stored score:** the vote share is stored in `p_human`.
- **Code change:** the orchestrator's classifier is adapted to a model without `predict_proba`.
  Nothing else in the decision policy changes.

## 8. Freezing and order
- **Order:**
  1. Install the packages.
  2. Run `scripts/test_ensemble_v2.py` (must pass).
  3. Write the SHA-256 of the three files below, with the UTC time, to
     `reports/v2/AMENDMENT_2_SHA256.txt`.
  4. `eval`.
  5. `fit` (once; the script refuses to overwrite the model).
  6. Append the SHA-256 of `models/model_E_v2.joblib`.
  7. Only then download, inspect and score the third draw.
- **Package versions:**
  - added: lightgbm 4.7.0, imbalanced-learn 0.14.2 (sklearn-compat 0.1.6, narwhals 2.27.1);
  - unchanged: numpy 2.2.6, pandas 2.3.3, scikit-learn 1.7.2.
- **Freeze record:** kept locally, as for the earlier freezes. The supervisor asked not to
  receive e-mails.
- **Frozen files:**
  - `docs/PREREG_AMENDMENT_2.md` (this file)
  - `scripts/16_ensemble_v2.py`
  - `scripts/test_ensemble_v2.py`
  - then `models/model_E_v2.joblib`

## 9. Deviations
None.

## 10. Limitations, stated in advance
- **No new human data:**
  - Model E is trained on the same 15 lab participants. A vote reduces variance; it does not
    add human diversity or remove a bias shared by the data.
  - On the human side, only KYPO and the already-seen fresh sessions are available. A
    confirmatory human test would need new participants.
- **Limited diversity:** the members differ in model family but share the same three features.
- **Unchanged limitations:** the limitations of the pre-registration (student participants,
  proxy labels, KYPO context, COW160 metadata) still apply.

## References
- Arp, D. et al. (2022). Dos and Don'ts of Machine Learning in Computer Security. *USENIX Security Symposium*.
- Cantone, M., Marrocco, C., Bria, A. (2024). Machine Learning in Network Intrusion Detection: A Cross-Dataset Generalization Study. *IEEE Access* 12, 144489–144508. doi:10.1109/ACCESS.2024.3472907
- Cawley, G. C., Talbot, N. L. C. (2010). On Over-fitting in Model Selection and Subsequent Selection Bias in Performance Evaluation. *JMLR* 11, 2079–2107.
- Chawla, N. V. et al. (2002). SMOTE: Synthetic Minority Over-sampling Technique. *JAIR* 16, 321–357. doi:10.1613/jair.953
- Demircioğlu, A. (2024). Applying oversampling before cross-validation will lead to high bias in radiomics. *Scientific Reports* 14, 11563. doi:10.1038/s41598-024-62585-z
- Dietterich, T. G. (2000). Ensemble Methods in Machine Learning. *MCS 2000*, LNCS 1857, 1–15. doi:10.1007/3-540-45014-9_1
- Elor, Y., Averbuch-Elor, H. (2022). To SMOTE, or not to SMOTE? arXiv:2201.08528 (preprint).
- Geirhos, R. et al. (2020). Shortcut learning in deep neural networks. *Nature Machine Intelligence* 2, 665–673. doi:10.1038/s42256-020-00257-z
- Ke, G. et al. (2017). LightGBM: A Highly Efficient Gradient Boosting Decision Tree. *NeurIPS 30*.
- Kittler, J. et al. (1998). On combining classifiers. *IEEE TPAMI* 20(3), 226–239. doi:10.1109/34.667881
- Kuncheva, L. I., Whitaker, C. J. (2003). Measures of Diversity in Classifier Ensembles and Their Relationship with the Ensemble Accuracy. *Machine Learning* 51, 181–207. doi:10.1023/A:1022859003006
- Lam, L., Suen, C. Y. (1997). Application of majority voting to pattern recognition. *IEEE Trans. SMC-A* 27(5), 553–568. doi:10.1109/3468.618255
- Lemaître, G., Nogueira, F., Aridas, C. K. (2017). Imbalanced-learn. *JMLR* 18(17), 1–5.
- Santos, M. S. et al. (2018). Cross-Validation for Imbalanced Datasets: Avoiding Overoptimistic and Overfitting Approaches. *IEEE Computational Intelligence Magazine* 13(4), 59–76. doi:10.1109/MCI.2018.2866730
- Torralba, A., Efros, A. A. (2011). Unbiased look at dataset bias. *CVPR 2011*, 1521–1528. doi:10.1109/CVPR.2011.5995347
- van den Goorbergh, R. et al. (2022). The harm of class imbalance corrections for risk prediction models. *JAMIA* 29(9), 1525–1534. doi:10.1093/jamia/ocac093
