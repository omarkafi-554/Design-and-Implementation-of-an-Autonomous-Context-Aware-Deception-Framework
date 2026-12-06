# Autonomous Context-Aware Deception Framework

Graduation project at the Syrian Private University, Faculty of Artificial Intelligence Engineering, Department of Intelligent Information Systems Security.

- **Students:** Omar Khaled Abdulkafi, Moaz Hassan Al-Dawalibi
- **Supervisors:** Dr. Wassim Juneidi, Eng. Nagham Al-Ashqar

The framework watches SSH and other exposed services in an isolated two-VM lab. It decides from the behaviour of each attacker whether the attacker is a bot or a human. Selected attackers are moved, without noticing it, into isolated Docker decoys that look like the real host.

| Phase | Content | Tag |
|---|---|---|
| Semester project | Monitoring (Zeek), Cowrie honeypot, attack surface analysis (Nmap), first Bot/Human classifier | `v1.0-semester` |
| Graduation Project 1 | Classifier rebuilt under a frozen protocol, adaptive response engine, Docker decoys, traffic redirection, two-speed Moving Target Defense, content from a small language model, final evaluation | `gp1-seminar1`, `gp1-final` |
| Graduation Project 2 | Intent prediction, SHAP explanations, automated forensics, dashboard, red-team validation | planned |

## How it works

1. **Sensing.** Cowrie receives all SSH connections (port 22 is redirected to it). Zeek watches the network, and the script `zeek/acdf-probe-fast.zeek` writes a line as soon as a watched port is probed.
2. **Classification.** At the third input line of an SSH session, Model E decides Bot or Human. Model E is a hard vote of LightGBM, logistic regression and an RBF support vector machine, and it uses three timing features: log median gap, gap coefficient of variation and log maximum input rate.
3. **Policy.** The policy Λ (`orchestrator/policy.py`) combines the verdict, the attack surface report and the probes, and returns KEEP_IN_COWRIE, DEPLOY, SHARED_ANSWER or LOG_ONLY. Every decision is stored with its reason in SQLite.
4. **Decoys.** `orchestrator/decoy_manager.py` starts SSH, MariaDB and nginx decoys from `decoys/`. Each decoy runs with user namespaces, minimal capabilities, a read-only root, resource limits and no outbound traffic. The SSH decoy uses the host's Ubuntu release and identity, and it receives the account the attacker used in Cowrie.
5. **Redirection.** `orchestrator/redirector.py` adds per-attacker DNAT rules, so the attacker's next connection lands in the decoy. Shared decoys answer the first probe of a database or web port at once.
6. **Moving Target Defense.** `orchestrator/mtd.py` changes the application persona of the decoys about once a week, and lets their data grow every 30 ± 10 minutes.
7. **Content.** `llm/` compares small local language models and generates the decoy files offline. Gemma 4 E2B was selected, and templates remain as a fallback.
8. **Evidence.** When a decoy is retired, its logs and changed files are copied to an evidence folder with SHA-256 sums.

## Repository layout

| Folder | Content |
|---|---|
| `scripts/` | Classifier pipelines: `01`–`04` from the semester; `05`–`16`, `fv2.py` and `fetch_resume.py` from GP1 (diagnostics, frozen protocol, external tests, ensemble) |
| `models/` | Frozen models; `model_E_v2.joblib` is the deployed one |
| `data/processed/` | Laboratory sessions and features (`lab_v2_*` for GP1, `sessions.csv` and `labeled.csv` from the semester) |
| `reports/` | Diagnostics, protocol results (`v2/`) and GP1 measurements (`gp1/`) |
| `docs/` | Pre-registration and its amendments, participant task card, evaluation metrics, model switch record, open issues and documented weaknesses |
| `orchestrator/` | Live engine: ingestion, classification, policy, actions, decoy manager, redirector, MTD, state database, tests |
| `decoys/` | Decoy images (ssh, sql, web), network isolation scripts and services, host identity and Cowrie patches |
| `llm/` | Language-model comparison, selection rules and content generation |
| `content/llm/` | Generated decoy content per persona |
| `policy/` | Rotation deferral rule and its replay |
| `eval/` | Final evaluation: scenario runner, attacker playbook, analysis and results (`eval/out/`) |
| `kali/` | Bot generators and helper scripts run on the attacker VM |
| `redteam/` | Isolation check used in the red-team week |
| `zeek/` | Zeek probe script |
| `bin/`, `deploy/`, `tools/` | `acdf` command, systemd unit, audit script and pre-push check |

## Main results (laboratory)

- **Real bots (public data from 160 Cowrie honeypots):** 14 of 15,487 sessions called human (0.09%).
- **Real human trainees (KYPO cyber range):** 234 of 249 recognised (recall 0.94).
- **Final evaluation, 60 valid runs:** median time from decision to ready decoy 0.64 s (SSH), 1.29 s (web) and 2.21 s (SQL). No redirected connection leaked back to Cowrie, and every decoy was retired with checksummed evidence.
- **Realism:** inside the SSH decoy, all 30 typical post-login commands gave realistic answers, against 20 in Cowrie alone.
- **Limits:** a bot that imitates human typing is often called human. All results come from one laboratory.

## Running it

The framework is built for the lab described in the report: an Ubuntu 22.04 defender (192.168.71.128) and a Kali attacker (192.168.71.129) on an isolated VMware NAT network. It must not be exposed to the Internet as it is.

- **Services:** `acdf-net` (decoy network and rules), `acdf-shared` (shared decoys) and `acdf-orchestrator`.
- **Command line:** `acdf check | start | stop | status | logs`.
- **Tests:** `orchestrator/run_tests.sh`, plus the test files next to each decoy image.
- **Full health check:** `bash tools/acdf_audit.sh quick` or `full`.

Python 3.10. The main environment is described by `requirements.txt` (numpy 2.2.6, pandas 2.3.3, scikit-learn 1.7.2, LightGBM 4.7.0, docker 7.1.0, PyYAML 6.0.2). Content generation uses a separate environment, `requirements-llm.txt` (llama-cpp-python 0.3.34).

## Reproducibility

The classifier protocol, its amendments, the scripts and the models were frozen with SHA-256 hashes before the external tests (`SHA256SUMS*`, `reports/v2/*SHA256*.txt`). The files listed in these records are published unchanged.

Two records do not match on purpose:
- **Laboratory tables.** The two tables in `data/processed/` were rebuilt after the first model freeze to add the fresh and red-team sessions, so their hashes in `reports/v2/MODELS_SHA256.txt` no longer match. `docs/PREREG_AMENDMENT_2.md` records this and the check used instead: refitting the frozen configuration on the rebuilt rows gives the frozen model.
- **Protocol document.** The root `SHA256SUMS` and `PREREG_SHA256_superseded_2026-10-11.txt` hold an earlier version of `docs/PREREGISTRATION_v2.md`. The current record is `reports/v2/PREREG_SHA256.txt`.

## Not in this repository

- **External data sets.** Download them from their authors:
  - COW160x4 (Zenodo 21260400; M. Mikuláš et al., *Scientific Data*, 2026, doi: 10.1038/s41597-026-08668-0)
  - KYPO shell commands (Zenodo 8136017; V. Švábenský et al., *Data in Brief*, 2021)
- **Session tables built from the external data sets**: `reports/diagnostics/template_sessions.csv` (made by `scripts/09b_template_labels.py`) and `campaign_sessions.csv` in `reports/v2/external_confirmatory*/` (made by `scripts/12_external_v2.py`). The hash records list them, so `sha256sum -c` reports them as missing until they are rebuilt from the downloaded data.
- **Language-model files** (GGUF). Gemma 4 E2B-it Q4_K_M is the model that was used.
- **The decoy root file system export and SSH host keys**, Cowrie's live configuration, the runtime database and the evidence folders.

All accounts, passwords and data inside the decoys are fake. If the decoys were ever used outside the lab, these honeytokens would have to be replaced, because they are public here.
