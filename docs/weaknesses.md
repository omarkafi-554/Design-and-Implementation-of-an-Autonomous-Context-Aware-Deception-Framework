# GP1 Week 9 - red team: weaknesses found (task 4.1)

The red team played a careful attacker on the running system (Kali 192.168.71.129 -> VM 192.168.71.128,
04/12/2026): container break-out and egress, lateral movement between decoys, resource abuse, a bot that
types like a person (bot_mimic), and honeypot detection by hand in Cowrie and in the SSH decoy.
Severity: **high** = gives the decoy away or breaks the response, **medium** = a careful attacker can
notice, **low** = needs a deliberate comparison. Status: **fixed** = changed and re-tested on the VM
(Week 9 / 9b), **limit** = kept and documented.

## Isolation and robustness (all checked by redteam/isolation_check.sh and by hand)
| ID | Finding | Severity | Status |
|---|---|---|---|
| R1 | Decoy -> internet, VM, Kali: blocked from every decoy | - | holds |
| R2 | Decoy -> decoy: br_netfilter is not loaded, so `acdf:fwd-intra` had no effect; any decoy reached any other | high | fixed: nftables bridge table `acdf_iso`, per-attacker allow rules (`acdf-peer`); another attacker's decoys and the shared decoys' own traffic are dropped |
| R3 | Fork bomb in the SSH decoy | - | holds: pids capped at 128, VM unaffected |
| R4 | `docker kill` of a decoy: its redirect and isolation rules stayed until the 30 min idle timeout; new SSH connections went to a dead address | high | fixed: the monitor asks Docker every 60 s and retires a stopped decoy at once |
| R5 | NetworkManager had adopted br-acdf and docker0 and removed their addresses: decoys unreachable, image builds without network | high | fixed: docker bridges unmanaged (`/etc/NetworkManager/conf.d/99-acdf-docker-unmanaged.conf`); `acdf check` refuses to start without 172.30.0.1 on br-acdf; survives reboot |
| R6 | After a reboot the orchestrator did not start (unit disabled); no restart for a crashed Zeek | high | fixed: `acdf enable`, boot order after acdf-net/acdf-shared, `zeekctl cron` every 5 min; reboot test passed |

## Pipeline (bot_mimic and new accounts)
| ID | Finding | Severity | Status |
|---|---|---|---|
| P1 | bot_mimic (keystroke-level human timing) is called Human about half of the time | medium | limit: the error is on the safe side - the bot gets an isolated decoy, the cost is resources |
| P2 | An account the attacker invented (not in the image) made DEPLOY fail: `docker exec -u NAME` looks the name up in the image, not in the decoy's tmpfs /etc | high | fixed: exec as numeric uid:gid; integration test seeds a new account |
| P3 | After that failure the container stayed up and every later Human verdict of the address was REUSE without a decoy | high | fixed: any error frees the slot and retires the container; test_deploy_fail |

## Honeypot detection - Cowrie (first login)
| ID | Finding | Severity | Status |
|---|---|---|---|
| C1 | `grep -E "a\| b"` (quoted pipe in a pattern) hangs the shell | high | limit (Cowrie shell parser) |
| C2 | `echo $$` prints `$$`; `cmd && A \|\| B` prints both; `cat f \| head` prints nothing; `2>&1` breaks a pipe | high | limit (Cowrie shell parser) |
| C3 | Programs without emulation answer "Exec format error" (`getent`) | medium | limit |
| C4 | `ps` / `ps -ef` / `top` / `ulimit` / `busybox` differ from the decoy; `ls -l /bin` follows the link | medium | limit |
| C5 | `hostname -I` -> "you must be root to change the host name" | medium | fixed (cowrie_patch ACDF-9b) |
| C6 | `date`, `last`: day zero-padded (`Dec 04`) | low | fixed (ACDF-9b) |
| C7 | `/proc/1/cgroup`, `/proc/self/status` missing | high | fixed (taken from the decoy at build time) |
| C8 | `/etc/resolv.conf` empty | medium | fixed (the host's resolver file, same as the decoy) |
| C9 | No permission model: a normal account could `cat /etc/shadow`, list and enter `/root`, list `/var/lib/provision` (Week 9 rated this low; that check had been run in the decoy by mistake - corrected in Week 10) | high | fixed (cowrie_patch ACDF-10: cat, head, tail, grep, wc, base64, cut, `<` and `>` redirects, ls, cd, find, cp, tab completion answer "Permission denied" as Ubuntu; root unchanged; test_cowrie_patch 11a-11d). Left: awk and dd say "No such file or directory"; Cowrie's sudo asks no password (playbook `sudon`) |
| C10 | An account made at login stayed in `/etc/passwd` / `/etc/group` for every later login (the lab account t_bot_mimic was listed to test; one attacker's login names would be shown to the next) | medium | fixed (ACDF-10: listed only to its own sessions; test 12a; 12b checks no t_bot_* in honeyfs) |
| C11 | `wc -l FILE` printed nothing (Cowrie 2.9.16 skipped the first file name) | medium | fixed for `wc -l/-w/-c FILE` (GNU form `33 /etc/passwd`); bare `wc FILE` still prints nothing (limit) |

## Honeypot detection - SSH decoy and the move between the two
| ID | Finding | Severity | Status |
|---|---|---|---|
| D1 | The project name was readable: `/opt/acdf`, `/opt/skel`, `acdf-login`, `acdf-session`, `zz-acdf.sh`, `logger -t acdf-*` inside `/usr/bin/sudo` | high | fixed: `/var/lib/provision` (root only), neutral names, build fails if "acdf/cowrie/decoy/honeypot" appears in a readable script |
| D2 | First login (Cowrie) and second login (decoy) on the same host name differed: `/etc/hosts`, `/etc/resolv.conf`, `bin -> /usr/bin` | high | fixed: same files on both sides |
| D3 | `resolv.conf` said "Generated by Docker Engine", nameserver 127.0.0.11 | medium | fixed: host's file mounted read-only |
| D4 | Errors read `bash: x: command not found` (not a login shell) | high | fixed: shell started as `-bash`, test 12c |
| D5 | The container is new: process start times and `/.dockerenv` date = minutes ago, uptime = hours | medium | limit (a decoy is created on demand) |
| D6 | Container traces: `/.dockerenv`, overlay mount, tmpfs `/etc`, `/proc` owned by nobody | low | limit (shared by every container-based decoy; same on both sides) |
| D7 | No internet from the decoy | low | limit (safety first) |
| D8 | `sudo` is a readable shell script; `session-audit` visible in `w` / `ps` | low | limit (names are neutral now) |
| D9 | Cowrie always shows 172.30.0.2; a decoy that gets another address (two attackers at once) shows a different one | low | limit (needs a per-attacker address design) |
| D10 | `crontab` missing in the SSH decoy (Docker's Ubuntu image has no cron) while Cowrie answers it: "command not found" on the second login (found 05/12 by the Week 10 playbook check) | medium | fixed: cron installed, /var/spool/cron on tmpfs and kept as evidence, test 12d |
| D11 | After a kernel update + reboot the decoy showed 6.8.0-149 (the host's kernel) and Cowrie still 6.8.0-138 (its identity is a snapshot) | high | fixed: identity rebuilt; `acdf check` refuses to start when Cowrie's kernel differs from `uname -r` |

## Re-test (same commands, after Week 9b)
Cowrie and the decoy now give identical answers for hostname -I, date, os-release, resolv.conf, hosts,
/opt, /proc/1/cgroup, Cap lines and "command not found"; no project name is readable on either side.
diff_shell.py (54 commands, both sides): 26 identical before, 28 after; the rest are values that change
by themselves (memory, times), test-harness artefacts (the test decoy runs on 172.17.x) and the Cowrie
limits C1-C4.
