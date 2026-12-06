# GP1 Week 10 — evaluation metrics (task 1.1)

Written on 05/12/2026, **before** any Week 10 run. Definitions, sources and pass rules are fixed here;
the analysis (eval/analysis.py) computes exactly these and nothing chosen after seeing results.

## Runs
- One **run** = one scenario executed once by one **new attacker address** (Kali alias
  192.168.71.30–99, outside VMware's DHCP range 128–254; S1 .30–39, S2 .40–49, S3 .50–59, S4 .60–69,
  S5 .70–79, B1 .80–89). A new address per run means every run
  measures a fresh decision, a fresh decoy and fresh rules (no REUSE between runs).
- Kali writes one manifest line per run (`eval/out/manifest.jsonl`): run_id, scenario, rep,
  src_ip, t_start, t_end, client-side notes. All metrics join on (src_ip, t_start ≤ ts ≤ t_end + 180 s).
- Measurement setting: `decoys.test_retire_after_s: 120` (decoy retired 120 s after hand-over, so
  the per-address and global caps never block the next run). The production value (0) is restored
  after the runs.
- Pilot: one try-out run per scenario from 192.168.71.20–29 (`--pilot`, eval/out/pilot.jsonl, run ids P…)
  checks the tools only; pilot runs are never analysed.
- Repetitions: **10 per scenario** (plan task 2.1).
- **Operator fault** (added 05/12 before any analysis, after two runners were started at once): a run whose
  [t_start, t_end] overlaps another run, or that started while 3 dedicated decoys of other runs were alive
  (policy cap), is excluded (eval/out/exclusions.csv) and replaced by a new run from .90–99. Every run is kept; a run is excluded only for a
  lab fault outside the system (Kali crash, VM paused) and the exclusion is listed with its reason.

## Scenarios (Week 8 scenarios, repeated)
| ID | Scenario | Attacker actions (Kali) | Expected system behaviour |
|---|---|---|---|
| S1 | SQL probe | nmap -sS on 3306/8080/5432, one TCP handshake on 3306, wait 10 s, a full MySQL login | shared answer, DEPLOY sql, redirect; the login lands in the dedicated decoy |
| S2 | Web probe | one HTTP request to 8080, wait 10 s, a second request | as S1 for web |
| S3 | Brute force | hydra, 1 user, 20 passwords, 4 tasks, against port 22 | no Human verdict, no decoy (stays in Cowrie) |
| S4 | Human SSH | a person types ≥ 5 commands in Cowrie; a second login runs `echo EVAL-<run_id>` | Human, DEPLOY ssh, redirect; the second login lands in the decoy |
| S5 | Mimic bot | test_bot.py bot_mimic, 1 session; then the same second login as S4 | descriptive: verdict rate; when Human, the same pipeline as S4 |

## Performance metrics (part A)
| ID | Metric | Definition | Source |
|---|---|---|---|
| M1 | Decision latency | `decisions.latency_ms` of the run's triggering decision (classifier + policy) | acdf.db |
| M2 | Detection lag | `reason_json.lag_s`: event time in Cowrie/Zeek → orchestrator read it | acdf.db |
| M3 | Deployment time | `DECOY/DEPLOYED.reason_json.trigger_to_ready_s` (decision → decoy accepts connections); also `deploy_s` (container start + seeding) | acdf.db |
| M4 | Redirection success rate | runs whose **next attacker connection after `REDIRECT/ADDED`** appears with the attacker's address in the dedicated decoy's own log (`docker.log`: sshd "Connection from <ip>"; MariaDB "Connect …@<ip>"; nginx access line with <ip>) ÷ runs with a redirect | evidence/<decoy>/docker.log + acdf.db |
| M5 | Leak after redirect | attacker connections to the same port that still reach Cowrie after `REDIRECT/ADDED` (must be 0) | cowrie.json + acdf.db |
| M6 | Correct response | S1/S2/S4: DEPLOY → DEPLOYED → ADDED all present; S3: no DEPLOY and no decoy for the address | acdf.db |
| M7 | Clean retirement | every decoy of the run has `RETIRED`, its `rules.removed` set, 0 peer rules left, evidence directory with SHA256SUMS | acdf.db, acdf-peer list, evidence/ |
| M8 | Resources per decoy | CPU % and memory (MiB) of each dedicated decoy, sampled every 2 s from start to retirement: median and peak per decoy | eval/out/stats.csv (docker stats) |
| M9 | Classification at k | for S4/S5: verdict, p_human and number of lines k at the decision | acdf.db sessions/decisions |

Reported per scenario: n, median, IQR, min–max (M1–M3, M8); counts and rates with a 95 % Wilson
interval (M4–M7, M9). No test of significance between scenarios: they do different things.

## Comparison with a static Cowrie (part B)
Session length and number of commands are **not** compared: in a scripted run the script decides
both, so they would be equal in both conditions by construction. Real dwell time needs real people
(part C).
- **Playbook:** a fixed list of commands a post-login attacker typically runs (recon, files,
  network, privileges, persistence attempts), each with an **expected-output rule written now**
  (`eval/playbook.json`, regex on stdout/stderr, a time limit of 10 s).
- **Conditions:** (B1) orchestrator stopped, Cowrie alone; (B2) orchestrator running: the address is
  classified Human first, then the playbook runs in its dedicated decoy. 10 runs each, new address
  per run.
- **Method:** every command in its own SSH connection (exec), the same for both conditions (the pilot
  showed that Cowrie closes a connection after its first exec command). A connection that fails is
  counted as not realistic and reported apart (`errors`).
- **R1 Realistic answers** = commands whose output meets the rule and shows no give-away ÷ commands.
- **R2 Give-aways** = commands whose output contains a known emulation failure: hang (time limit),
  `Exec format error`, literal `$$`, both branches of `&& … ||`, `command not found` for a program
  that exists on Ubuntu 22.04 server.
- **R3 Commands that work** = commands with exit status 0 where the real system gives 0.
Reported per condition with the per-command table (which commands fail where).

## Human dwell (part C, descriptive only)
Omar and Moaz each attack once per condition (B1, B2) for up to 15 minutes, free play, told only the
address. Reported: time until they stop, commands typed, whether and when they said "this is a
honeypot" and why. Two people: **no statistics**, quoted as observations.

## Known limits of this evaluation
- One lab, one attacker host, addresses in one /24: no internet-scale traffic.
- S4 needs a person each run; S5 shows the mimic bot's verdict rate only on 10 runs.
- `test_retire_after_s` shortens decoy life; it does not change M1–M7.
- The model and its threshold were fixed in October (Amendment 2); they are not tuned here.

**Frozen 05/12/2026** after validation on a reference decoy (30/30): `eval/playbook.json` SHA256 e80b1103f5ca0b0a08dd81ad0d78904c5f40eef1f7b6574ead29469f3c0964c7
