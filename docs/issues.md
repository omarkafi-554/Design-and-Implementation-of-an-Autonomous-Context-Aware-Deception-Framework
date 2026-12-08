# GP1 integration issues (Week 8, task 4.1)

One row per fault: what was seen, the cause, the fix, and how it was checked.
Status: **closed** = fixed and verified on the VM; **documented** = known limit, kept on purpose.

| # | Week | Symptom | Cause | Fix | Status |
|---|---|---|---|---|---|
| 1 | 5 | A redirect rule was not found again on removal | `grep` treated the decoy id as a pattern | `grep -F` in acdf-redirect | closed |
| 2 | 5 | Ctrl+C on the orchestrator also killed the helper calls | children shared the terminal's process group | `start_new_session=True` in redirector.py | closed |
| 3 | 6 | SSH skeleton files named a database and an account that changed with the persona | the persona renamed the base database | base database `customers` and account `backup` fixed in all personas | closed |
| 4 | 6 | The same persona came back after one epoch (A-B-A) | only the last persona was excluded | the last two personas are excluded | closed |
| 5 | 7 | test_honeyfiles failed on the VM only | an old `orchestrator/content_gen.py` hid `llm/content_gen.py` | `llm/` first on `sys.path` | closed |
| 6 | 7 | audit rows dated later than `NOW()` | template rows ran to 23:59 of the day | rows after the epoch start are dropped | closed |
| 7 | 7 | a decoy created mid-epoch had other base dates than the shared one | base content dated on the day it was applied | base content dated on the epoch start day | closed |
| 8 | 7 | two tests failed once content was cached | they assumed no `content/llm` | tests use templates explicitly | closed |
| 9 | 7b | the grammar did not load (segmentation fault) | llama-cpp-python 0.3.34 does not convert `\d` | `[0-9]` in the pattern | closed |
| 10 | 7b | one log took 580 s | a 120-character bound became deeply nested grammar rules | no length bound in the grammar; VALID() checks it | closed |
| 11 | 7b | two spacing formats in one app.log | tick lines used `INFO [x]`, history `INFO  [x]` | level padded to 5 everywhere | closed |
| 12 | 7b | the deployed log was silent for 42 h | the model wrote its history in the first hours | the block is shifted to end 5-40 min before the epoch start | closed |
| 13 | 7b | gaps inside the model's own log history | the model decides its time stamps | kept (content is never rewritten) | documented |
| 14 | 8 | a wrong `--runtime` path silently used the built-in defaults | missing file was not reported | warning at start-up | closed |
| 15 | 8 | two orchestrators could run at once (service + manual) | no single-instance guard | lock file `orchestrator/.orchestrator.lock` | closed |
| 16 | 8 | a dead log-reader thread would leave the orchestrator running blind | reader threads were not watched | watchdog stops the loop, exit code 3, systemd restarts | closed |

## Found during the Week 8 end-to-end runs
| # | Scenario | Symptom | Cause | Fix | Status |
|---|---|---|---|---|---|
| 17 | kill -9 during an attack | the attacker's dedicated decoy is retired at restart; what he changed inside it is lost | per-attacker state is in memory; start-up CLEANUP | his next connection gets a new decoy with the same persona | documented |
| 18 | nmap -sS -p- | 2222, 2223 (Cowrie defaults), 9991, 27760 (Zeek) showed "filtered" | DROP rules | REJECT tcp-reset (live rules, /etc/iptables/rules.v4, acdf-net.sh); now "closed" like any port | closed |
| 19 | acdf check | probe_fast.log reported missing | Zeek creates the file with the first probe and rotates it hourly | check that the script is loaded in local.zeek | closed |
| 20 | acdf status | sudo lines mixed with the orchestrator output | sudo logs into the unit's journal | SyslogIdentifier=acdf, journal filtered with -t acdf | closed |
| 21 | manual session | ps aux shows busybox syslogd and sshd as PID 1; process start times do not match | container process list | Week 9 (manual detection) | documented |
| 22 | manual session | /var/www missing while the host serves nginx on 80 | decoy file system | Week 9 | documented |
| 23 | nmap -sV, then a human SSH session | no SSH decoy when the address already has 2 decoys | per_ip_cap = 2 | by design | documented |
| 24 | second SSH login, other password | the decoy rejects it | the decoy accepts only the password used in Cowrie, like a real server | by design | documented |

## Week 9 red team (details: docs/weaknesses.md)
| # | Week | Symptom | Cause | Fix | Status |
|---|---|---|---|---|---|
| 25 | 9 | decoys of different attackers reached each other | br_netfilter not loaded: iptables never saw bridged traffic | nftables bridge table acdf_iso + acdf-peer | closed |
| 26 | 9 | a killed decoy kept its rules for 30 min | the monitor only knew idle and age | container state checked every 60 s | closed |
| 27 | 9b | project name readable in the SSH decoy | build paths and helper names | neutral names, build-time check | closed |
| 28 | 9b | Cowrie and the decoy differed on hosts, resolv.conf, /proc, hostname -I, date, -bash | different sources for the same host | one source for both; cowrie_patch ACDF-9b | closed |
| 29 | 9b | br-acdf and docker0 lost their addresses | NetworkManager adopted the bridges | bridges unmanaged; acdf check tests it | closed |
| 30 | 9b | image build had no network | consequence of 29 | fixed with 29 | closed |
| 31 | 9b | orchestrator not started after reboot; crashed Zeek not restarted | unit disabled; no zeekctl cron | acdf enable, boot order, zeekctl cron | closed |
| 32 | 9b | DEPLOY failed for an account not in the image | docker exec looks names up in the image | exec as uid:gid | closed |
| 33 | 9b | after a failed DEPLOY every Human verdict was REUSE | only DecoyError freed the slot | any error frees it and retires the container | closed |
| 34 | 9b | test_decoy_manager failed while the service ran | list() compared with equality | subset check | closed |
| 35 | 9b | bot_mimic called Human about half of the time | timing can be imitated | none (safe-side error) | documented |
| 36 | 10 | crontab: command not found in the SSH decoy, answered by Cowrie | no cron in Docker's Ubuntu image | cron in the image, tmpfs spool, test 12d | closed |
| 37 | 10 | Cowrie and the decoy showed different kernels after a reboot | Cowrie's identity is a snapshot; the decoy shares the host kernel | rebuild identity; acdf check compares kernels | closed |
| 38 | 10 | A normal account read /etc/shadow and listed /root in Cowrie (C9; rated low in Week 9 from a check that had run in the decoy) | Cowrie 2.9.16 has no permission checks for reads | ACDF-10 permission checks from the pickle's owners and modes; test_cowrie_patch 11a-11d | closed |
| 39 | 10 | t_bot_mimic listed in Cowrie's /etc/passwd to later logins | ACDF-4b kept every login account in the process-wide passwd | accounts of other logins hidden (ACDF-10); test 12a/12b | closed |
| 40 | 10 | `wc -l FILE` printed nothing in Cowrie | upstream bug (first file skipped) | ACDF-10 wc fix | closed |
| 41 | 10 | Wilson lower bound printed as -0.000 when k = 0 | floating-point rounding | clamp to [0, 1] in eval/analysis.py | closed |

## Code review before the code committee (Dec 2026)
| # | Week | Symptom | Cause | Fix | Status |
|---|---|---|---|---|---|
| 42 | CR | files the attacker downloaded or uploaded in Cowrie never reached his SSH decoy (keys and history did) | `cowrie.session.file_download` / `file_upload` were not in the reader's WANTED list; the test fed events past the reader | both events read; Cowrie's relative `outfile` resolved against the Cowrie home; test through `CowrieReader.parse` | closed |
| 43 | CR | the features behind each verdict were not stored (`sessions.features_json` always empty) | the classifier did not return them | classifier returns them, stored with the session | closed |
| 44 | CR | an error while copying evidence left the decoy running and untracked | `collect_evidence` raised before stop/remove | decoy paused (memory kept), marked `evidence_failed`, collected again at the next start-up | closed |
| 45 | CR | SQL decoys kept no database evidence; the shared SQL persona was dropped at every rotation | evidence list empty for sql | `mariadb-dump` into the evidence folder at retire and before each epoch change (`MTD_SNAPSHOT`) | closed |
| 46 | CR | a failed redirect left a decoy counted against the caps but unreachable | error only printed | decoy retired, `REDIRECT_FAILED` logged | closed |
| 47 | CR | an allow-listed address could still get a decoy (only the redirect was refused) | protection checked after deploy | checked before deploy, `DEPLOY_SKIPPED` | closed |
| 48 | CR | a failed standby was never refilled | no retry | retried every monitor period, `STANDBY_FAILED` | closed |
| 49 | CR | deploy mode started without decoy isolation when acdf-peer was missing (warning only) | fail-open | refuses to start, like the preflight | closed |
| 50 | CR | a failed `acdf-peer allow` left half of a decoy's rules | no roll-back | rules of that decoy removed, error raised | closed |
| 51 | CR | keys written with `echo ... \| tee` or `$HOME/...` were not handed over; per-address memory grew without bound | parser covered `echo >` and `~` only | tee, `$HOME`, `${HOME}`; caps on pending downloads and accounts | closed |
| 52 | CR | minor: probe de-duplication memory grew without bound and the source filter was written twice; Zeek lines before the header were dropped uncounted; NoExecutor lacked two methods; truncation of a followed log was untested | - | fixed; tests in test_review_fixes.py (a dead IP check in llm/honeyfiles.py is left unchanged: the file is frozen by the Week 7 SHA-256 records) | closed |
| 53 | CR | every Human SSH session gets the rich profile; `theta_high` / `p_human` never change the decision for SSH; Uncertain stays in Cowrie | rule rich = HIGH risk or p >= theta, and ssh is HIGH | by design (logged for analysis) | documented |
| 54 | CR | redirection is IPv4 only and keyed on the source address (a shared NAT address moves everyone behind it); a failed baseline check runs without redirection | design | kept | documented |
| 55 | CR | MTD pins are not saved across restarts (see #17); an epoch may open no alias port | design | kept | documented |
| 56 | CR | one SQLite connection and lock; no retention or archiving | sized for the lab | kept | documented |
| 57 | CR | every interactive logout from the SSH decoy hung after `logout` (an attacker would notice); `script` kept spinning one CPU | the keystroke logger was a process substitution, so it was a child of `script`, which waited for it while holding its input open | logger reads a FIFO and is detached (double fork, no terminal); test runs a session in a pseudo-terminal | closed |
| 58 | CR | a file uploaded to `/tmp/x` reached the decoy as `~/x` | only the base name of Cowrie's `filename` was used | path resolved against the session's directory; still limited to home and /tmp | closed |
| 59 | CR | Cowrie (Kali OpenSSH 10) warns about a non post-quantum key exchange; the SSH decoy (OpenSSH 8.9) does not, so the two look different before login | Cowrie's SSH library has no sntrup761/mlkem key exchange | Cowrie limitation | documented |
| 60 | CR | `wget`/`curl` to a private address fail inside Cowrie, so file downloads cannot be tested in the lab (uploads can) | Cowrie blocks private, loopback and link-local destinations in its source (no setting) | lab test uses scp upload | documented |
| 61 | CR | `test_identity.py` / `diff_shell.py` stopped with ConnectionRefused | the host firewall (/etc/iptables/rules.v4, loaded at boot) accepts port 2222 only through the 22 redirect; the tests connect to 127.0.0.1:2222 directly | the tests check first and print the temporary loopback rule (acdf:test-local) to add and remove; 19/19 identity checks pass with it after the session-audit rebuild | closed |
