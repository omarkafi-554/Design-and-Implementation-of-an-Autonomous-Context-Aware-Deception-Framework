# Pre-registration — Bot/Human session classifier, version 2

**Project:** Autonomous Context-Aware Deception Framework (GP1).
**Authors:** Omar Khaled Abdulkafi, Moaz Hassan Al-Dawalibi.

This file is frozen once the SHA-256 of every file listed in §11 has been written to
`reports/v2/PREREG_SHA256.txt` and that file has been e-mailed to the supervisor. The e-mail
timestamp shows that the protocol, the code and the exploration-day reference list existed
before any of the following:
- the new lab data were collected;
- a version-2 model was trained;
- the confirmatory days were downloaded;
- a feature or a prediction was computed on the external human set (§8b).

## 1. Why version 2 exists
The Week 2 classifier results are superseded. Four measurement and design faults were found
and confirmed in the Cowrie source code, on the lab data, and on a local Cowrie v2.9.16
instance at the lab commit.

1. **Command-substitution events.** Cowrie logs every `$(...)` and every backtick
   substitution inside a line as an extra `cowrie.command.input` event about 1 ms later
   (`run_subshell_command → lineReceived`). In the exploration days this affected 34,166 of
   216,063 command sessions (90,250 events).
2. **Piped-output events.** Cowrie's `sh`/`bash` command passes its piped stdin to
   `lineReceived`. The COW160 builds v2–v4 print `Changing password for <user>. Current
   password:` from `passwd`, so `… | passwd | bash` logs that prompt as an input line
   (2,338 events on the exploration days). It was the only piped-output artefact found when
   all 73 template campaign sequences that reached line 3 before this rule were read.
3. **TTY de-duplication.** Cowrie names a TTY log by the SHA-256 of its input bytes and
   deletes the log of any later session with identical input. As a result:
   - 20 of the 21 lab bot sessions lost their TTY logs;
   - the extractor attached the one remaining file to the last bot session;
   - `has_tty` and the bot keystroke features therefore measured logging, not behaviour.
4. **Training/serving skew and unrealistic bots.** Models were trained on whole sessions but
   decide on a prefix, and every lab bot ran the same 9 lines.

## 2. Instruments (frozen)
- **Lab honeypot:** Cowrie v2.9.16, commit 3c909597, run by `cowrie.service` (systemd).
  - There is one local change in `src/cowrie/insults/insults.py`: a duplicate TTY log is
    renamed `<sha256>-<session stem>` instead of being deleted. Backup:
    `insults.py.orig-week3`.
  - One setting differs from the default: `etc/cowrie.cfg` contains
    `[honeypot] interactive_timeout = 900`.
    - The default is 300 s; the option is absent from `cowrie.cfg.dist`.
    - `HoneyPotSSHTransport` starts this timer at login and never resets it. With the
      default, every SSH connection is therefore closed 300 s after login, whatever the
      activity.
    - This was verified on a local Cowrie at the lab commit. An active session (one command
      every 20 s) was closed at 300.0 s; with 900 s it ran until its own `exit` at 330 s.
    - Without the change, any session longer than 5 minutes would be cut. That includes the
      5–10 minute sessions of `TASK_CARD_v2.md` and `bot_sleep` session 18 (scripted at
      301.6 s with `--seed 1`).
    - `idle_timeout` stays at its default of 180 s: a session ends after 180 s in which no
      character is typed.
  - Restarts use `sudo systemctl restart cowrie` only. Cowrie is not updated during GP1.
- **Code:** `scripts/fv2.py`, `scripts/test_fv2.py`, `scripts/09b_template_labels.py`,
  `scripts/10_build_lab_v2.py`, `scripts/11_eval_v2.py`, `scripts/12_external_v2.py`, and
  `bot_v2.py` (run on Kali).
- **Environment:** Python 3.10.12, numpy 2.2.6, pandas 2.3.3, scikit-learn 1.7.2.
  `test_fv2.py` must print `ALL TESTS PASSED` on the VM before any analysis.

## 3. Unit of analysis and decision point
- **Input line.** An input line is a non-empty `cowrie.command.input` event that remains after
  two removals, applied in this order:
  - **(a) substitution artefact.** All three must hold:
    - the current top-level line contains `$(` or a backtick;
    - the event text, with whitespace, quotes and backslashes removed, is a substring of
      that line under the same normalisation;
    - the event arrives ≤ 1.0 s after the previous event.
  - **(b) passwd echo.** All three must hold:
    - the text starts with `Changing password for `;
    - the previous line contains `passwd` and pipes into `sh` or `bash`;
    - the event arrives ≤ 1.0 s after that line.
- **Decision point.** The decision is made at the k-th input line, with k ∈ {3, 4, 5} chosen
  by §6. A session that ends before line k is not classified and stays in Cowrie. There is no
  time-based decision.
- **No look-ahead.** Every feature uses only events up to line k, and keystrokes up to
  t_k + 0.1 s.

## 4. Features (exact code in `fv2.py`)
**Model A** uses JSON features only, which exist in both the lab and COW160:
- `log_first_latency` = log10 of the seconds from `login.success` to line 1.
- `log_gap_median` = log10 of the median gap between lines 1..k.
- `gap_cv` = standard deviation divided by the mean of those gaps (0 if the mean is below 1 ms).
- `log_max_rate` = log10 of the maximum over i ≤ k of len(line_i)/gap_before_i, in chars/s.
  The first gap is the first latency. Typing needs at least one keystroke per character, so
  this is a lower bound on typing speed.
- Every gap and latency is floored at 1 ms.

**Model B** uses the Model A features plus three TTY features:
- `single_char_ratio` = share of keyboard-input writes carrying exactly one byte.
- `log_key_gap_median` = log10 of the median gap between writes inside a line. If every line
  arrives in a single write, this is 1 ms.
- `edit_keys_per_line` = count of backspace, DEL, TAB, Ctrl-U, Ctrl-W and ESC, divided by k.

Missing TTY input is treated as missing, never as 0. Model B is used only when the session
has keyboard input by the decision point; otherwise Model A is used.

**Removed features:** command_count, unique_commands, command_diversity, session_duration,
has_tty, and the whole-session icd_mean/icd_std.

## 5. Labels and data
- **Provenance labels:** login username `p<n>` = Human; `bot*` = Bot; any other username is
  excluded.
- **Groups:** one group per participant, and one per bot class. The bot classes are bot1–bot4
  (semester) plus bot_exec, bot_rtt, bot_sleep, bot_slow and bot_burst (`bot_v2.py`).
- **Splits:**

  | Split | Members | Use |
  |---|---|---|
  | `dev` | p1–p15 and every bot class except bot_mimic | training and selection |
  | `fresh` | p16–p20 | collected only after the models are frozen |
  | `redteam` | bot_mimic | never used for training or selection |

- **New humans:** p11–p20 each run 3 sessions with `TASK_CARD_v2.md`. They work naturally
  (typing or pasting is allowed) after giving verbal informed consent. Nothing is stored
  except the username pN and the session logs.
- **New bots:** each `bot_v2.py` class runs 20 sessions with `--seed 1`, including bot_mimic.
- **Semester sessions:** p1–p10 and bot1–bot4 are kept. Their TTY data are used only where
  `tty_path_status` is `ok`, which leaves 32 sessions (31 humans and the first bot1 session).
  The 20 de-duplicated bot logs are treated as missing.

## 6. Model selection (lab, dev split only)
- **Selection population.** Dev sessions that reach line 5, so k = 3, 4 and 5 are compared on
  the same sessions. For Model B, only those with keyboard input.
- **Candidates.** Each k is combined with each of:
  - RF (200 trees, balanced, seed 42);
  - LogReg (balanced, max_iter 1000);
  - DT (balanced, seed 42);
  - SVM (RBF, balanced).

  Every candidate uses a StandardScaler. The decision is `predict()`, i.e.
  P(Human) ≥ 0.5.
- **Validation.** Leave-one-group-out. The choice is the highest LOGO MCC; ties go to the
  smaller k, then to RF, LogReg, DT, SVM in that order.
- **Unbiased lab estimate.** The whole choice is repeated inside every outer fold (nested
  LOGO). The nested MCC is the lab result that is reported.
- **Baselines.**
  - Majority class.
  - Model A rule: Human iff the max implied rate is ≤ 10 chars/s. This is about 120 WPM,
    the speed of the fastest typists (Dhakal et al., CHI 2018).
  - Model B rule: Human iff single_char_ratio ≥ 0.5.
- **Freezing.** The chosen configuration is refitted on all dev sessions that reach line k and
  saved as `models/model_{A,B}_v2.joblib`. The SHA-256 of each model is recorded before the
  fresh or confirmatory data are opened.

## 7. Metrics and uncertainty
- **Metrics.** Human is the positive class. Report TP, FP, TN, FN, TPR, FPR = FP/(FP+TN),
  specificity, precision and MCC.
- **Lab CIs.** 95 % group bootstrap; human groups and bot groups are resampled separately
  (B = 2000, seed 42, percentile).
- **External CIs.** 95 % cluster bootstrap over families (B = 2000, seed 42).
- Session-level Wilson intervals are not used.

## 8. External confirmatory test (COW160x4, Model A only)
- **Exploration days.** 2025-06-28, 07-09, 07-22, 08-03 and 08-16. These days were used to
  find the artefacts in §1, to design the bot classes and to choose the label below. They
  are not confirmatory.
- **Confirmatory days.**
  - **Draw:** the 45 complete unused days in date order (2025-06-27 and 2025-08-17 are
    partial and excluded) form 5 blocks of 9 consecutive days. One day is drawn per block
    with `numpy.random.default_rng(20261012).integers(9)`.
  - **Result:** 2025-07-03, 2025-07-14, 2025-07-26, 2025-07-31, 2025-08-10.
  - These files are downloaded only after both models are frozen.
- **Analysed sessions.** The quality checks are the same as in Week 2, applied by
  `12_external_v2.py`. Only complete sessions with ≥ 1 input line are analysed.
- **Primary proxy label: template campaign.**
  - A session is labelled campaign if its line sequence, after `fv2.template_line` (URLs, IPv4
    addresses, long letter-and-digit tokens and numbers replaced by placeholders), is observed
    from ≥ 5 distinct source pseudonyms within the confirmatory days.
  - Why template rather than exact: after both rules in §3, on the exploration days the exact
    label leaves only 977 campaign sessions at line 3 (6 sequences, 4 families). The template
    label gives 14,142 (67 sequences, 9 families).
  - Every template sequence was read manually (73 before rule (b), which merges them into 67);
    every one is automated.
  - The exact-sequence label is reported as a sensitivity analysis.
- **Families (cluster unit).** A family is the template of the first input line. Families make
  the clusters closer to independent programs than single sequences: one family on the
  exploration days had 56 sequence variants.
- **Manual check, blind to the model.**
  - `12_external_v2.py inspect` lists every campaign sequence with ≥ 5 sessions at line k,
    before any prediction is made.
  - A sequence judged human-operated goes into `exclusions.txt`, with its reason, before
    `score` is run.
  - Exclusions are reported.
- **Metrics.**
  - **Conditional FPR:** predicted Human ÷ campaign sessions that reach line k.
  - **Operational FPR:** predicted Human ÷ all campaign sessions with ≥ 1 line.
  - **Macro FPR:** mean over families with ≥ 5 sessions at line k. Smaller families are pooled
    and reported separately.
  - **Breakdowns reported:**
    - families seen on the exploration days versus new families;
    - per-sequence statistics (secondary);
    - the exploration days themselves, scored with the frozen model and clearly labelled
      non-confirmatory;
    - g1–g4 shown descriptively, without interpretation.

## 8b. External single-class tests (human set and bot set kept separate)
Training uses the lab data only. Two external sets, each with one class, are used only for
testing and are never pooled into one accuracy figure. This follows cross-dataset evaluation
on single-class sets (Yang et al., AAAI 2020) and avoids mixing sources in training (Hays et
al., WWW 2023; Arp et al., USENIX Security 2022).
- **Human set: KYPO shell commands.**
  - Švábenský, Vykopal, Seda, Čeleda, Data in Brief 2021 (doi:10.1016/j.dib.2021.107398);
    Zenodo 8136017, version 4, `data.zip` MD5 a11b58d28a4c7d16482e84ed9540e238, CC BY 4.0.
  - 267 `*-useractions.json` files, one per trainee, in 7 training definitions (the archive
    also holds 7 `topology.yml` files and a README). No login event, no keystrokes.
  - `timestamp_str` has 6, 3 or 1 fractional digits (0.1 s resolution for 144 bash records),
    except in the training "Junior hacker" (18 trainees, 1,711 bash records), where every
    timestamp is a whole second.
  - Before this section was written, only the file list, the first records of one file, the
    toolset README, the counts of `13_external_human.py inspect` and the timestamp precision
    per training were viewed. No feature or prediction had been computed.
- **Bot set:** the COW160x4 confirmatory days of §8, with the same label and exclusions.
- **Model A3.**
  - Features: `log_gap_median`, `gap_cv` and `log_max_rate`, computed by
    `fv2.json_prefix_features` without a login time. The rate is then the maximum over
    lines 2..k.
  - A3 uses the k and the algorithm frozen for Model A and is fitted on the same dev sessions.
  - Its lab LOGO metrics are reported next to Model A's at the same k and algorithm (feature
    ablation, not nested).
- **KYPO input lines.**
  - Records with `cmd_type = bash-command` and a non-empty command, sorted by timestamp.
  - Exact duplicates (same timestamp and command) are removed.
  - One decision per trainee, on the first k lines of the training.
  - A training whose bash timestamps are all whole seconds ("Junior hacker") is excluded from
    the primary test: two commands within one second would give a gap of 0 and an impossible
    typing rate. Its recall is reported separately. The primary test has 249 trainees.
- **Metrics.**
  - KYPO: human recall = trainees predicted Human ÷ trainees that reach line k, with a 95 %
    bootstrap CI over trainees (B = 2000, seed 42). Also the operational recall (÷ trainees
    with ≥ 1 line) and the recall per training definition.
  - COW160x4: the conditional, operational and family-macro false-human rates of §8, for A3.
- **Procedure.** `13_external_human.py inspect` (counts only), then `fit` right after Model A
  is frozen, then `score` once.

## 9. Acceptance criteria (fixed now; reported whatever the outcome)
- **P1 (lab):** nested-LOGO MCC ≥ 0.80, for Model A and for Model B.
- **P2 (fresh humans):** TPR at the decision point ≥ 0.80. Model B is primary; Model A is also
  reported.
- **P3 (external bots, Model A):** conditional FPR ≤ 10 % and family macro FPR ≤ 10 %. The
  95 % CIs are reported.
- **P4 (external humans, Model A3):** KYPO human recall ≥ 0.80. The 95 % CI is reported.
- **Secondary (no threshold):**
  - operational FPR;
  - red-team TNR on bot_mimic;
  - human decision delay (median seconds from login to line k);
  - the exact-label sensitivity analysis.
- **Failures and deviations.** A failed criterion is reported as failed. No feature, rule,
  threshold, k or model is changed after the fresh or confirmatory data have been seen. Any
  deviation is dated and explained in §10.

## 10. Deviations
None after the freeze. Before the freeze e-mail (14 October 2026), and before any version-2
data were collected, these were added:
- the Cowrie `interactive_timeout` setting (§2), with `~/cowrie/etc/cowrie.cfg` in §11;
- at the supervisor's request, the external single-class tests (§8b, P4), with
  `scripts/13_external_human.py` and the KYPO `data.zip` in §11.

## 11. Frozen files
The SHA-256 of each file below is written to `reports/v2/PREREG_SHA256.txt`, together with the
UTC time of freezing:
- `scripts/fv2.py`
- `scripts/test_fv2.py`
- `scripts/09b_template_labels.py`
- `scripts/10_build_lab_v2.py`
- `scripts/11_eval_v2.py`
- `scripts/12_external_v2.py`
- `bot_v2.py`
- `docs/PREREGISTRATION_v2.md` (this file)
- `docs/TASK_CARD_v2.md`
- `scripts/13_external_human.py`
- `data/external/kypo/data.zip` (KYPO, Zenodo 8136017 v4)
- `~/cowrie/src/cowrie/insults/insults.py` (patched)
- `~/cowrie/etc/cowrie.cfg` (the `interactive_timeout` setting in §2)
- `reports/diagnostics/template_sessions.csv` (the exploration reference list for seen/new)

## Known limitations, stated in advance
- **Participants.** Lab humans are students, not real attackers. Participants who paste
  commands look automated at the keystroke level.
- **External tests.** No public data set has verified humans and bots together.
  - COW160 tests the bot side through proxy labels, without TTY data.
  - KYPO tests the human side, without a login event and without keystrokes. So only A3 can be
    tested externally; Model B cannot.
- **KYPO is not an attack setting.**
  - Trainees follow task instructions, and their commands run on real hosts. The logging
    toolset does not state whether a timestamp is taken when Enter is pressed or after the
    command ends, so a gap may include execution time.
  - Both effects lengthen gaps. KYPO human recall may therefore be higher than recall on real
    attackers.
  - We know of no earlier use of KYPO for bot detection.
- **Exploration influence.** The bot classes and the two artefact rules were derived from the
  exploration days. This is why seen and new families are reported separately.
- **COW160 metadata.**
  - The data are from 2025, while the lab data are from 2026.
  - Source addresses are pseudonymised by an undocumented method. 39.5 % of the pseudonyms
    recur across days, so the mapping is consistent. 1.0 % of pseudonyms map to more than one
    ASN.
  - The group-to-configuration mapping is undocumented.
- **Family imbalance.** One bot family, the Outlaw "mdrfckr" SSH-key bot, dominates the
  external sessions (13,142 of 14,142 template campaign sessions at line 3 on the exploration
  days). The family macro FPR is therefore the primary cluster statistic.
- **Idle logout.** After 180 s in which no character is typed, Cowrie ends the session.
  - The TTY log is still written.
  - Its `cowrie.log.closed` event is emitted outside the session's log context, so Cowrie's
    output layer drops it from `cowrie.json` (verified locally).
  - Such a session gets `tty_path_status = no_log_closed`. Its TTY features are missing,
    and only Model A applies to it.
- **Red team.** bot_mimic, which types character by character with human-like timing, is
  expected to evade both models.
