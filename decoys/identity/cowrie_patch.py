#!/usr/bin/env python3
"""cowrie_patch.py - small fixes in Cowrie 2.9.16 for identity alignment (GP1 Week 4b, tasks 1, 3, 5).

A login name that is not in Cowrie's /etc/passwd (e.g. accepted by a '*' or /regex/ line in
userdb.txt) is a "temporary" account in Cowrie. Three things gave it away:
  1  pwd.py   setpwentry() gave it a uid (seed(crc32(name)); randint(1500, 10000)) but never put
              it in /etc/passwd or /etc/group: `id` showed uid=2668(test), `cat /etc/passwd` did
              not list test, and `ls -la` showed the number 2668 as owner. It also reseeded
              Python's global random generator with a value derived from the attacker's name.
     fix:     a private Random(crc32(name)) gives the SAME uid (no global reseed); the account
              is added to /etc/passwd and /etc/group for the rest of this Cowrie process, with
              the same line format as the decoy's acdf-login.
  2  fs.py    `cat /etc/passwd` / `cat /etc/group` show those live contents.
  3  session.py  the home directory was created with mode 755 written in decimal (= 0o1363,
              shown as d-wxrw--wt). Now stat.S_IFDIR | 0o700 (what the decoy shows, Ubuntu's
              skel copy + go-rwx), also when an earlier login of this process created the account.
     (Cowrie upstream fixed the mode in 2026, PR #40612; the uid formula stays the same, so the
      decoy can compute it: cowrie_identity.cowrie_uid.)
  4  honeypot.py  a bare `~` was not expanded (`ls -la ~` -> "cannot access /root/~", `echo ~`
              printed ~): bash expands ~ and ~/... to $HOME. Found by test_identity (29/10/2026).
              The logged input line is unchanged (cowrie.command.input), so the classifier
              sees exactly what it saw before.
  5  commands/fs.py  mkdir: "-p" was taken for a directory name (mkdir -p ~/.ssh made ./-p, a
              known honeypot tell and the usual first step of key planting), only the first
              operand was made, and a missing parent crashed the command. Now GNU coreutils 8.32
              mkdir as in the decoy: -p -m -v, every operand, the decoy's messages (C locale).
              Found in the Week 4b hand-over test (30/10/2026); compared by test_identity 10.
  Week 4b, task 5 (ACDF-4b5): differences found by diff_shell.py (Cowrie vs decoy, 30/10/2026):
     head -N / tail -N (old form) were "invalid option"; sort did not exist ("Exec format
     error"); uname -a printed the machine once (GNU: -m -p -i) and lost the trailing blank of
     the 64-character kernel version; which printed every PATH hit; emulated commands ran
     although the program is not installed (ifconfig, netstat: Ubuntu 22.04 has neither); PATH
     of a normal account differed; /dev/shm missing; /proc/uptime, /proc/loadavg empty and
     /proc/cpuinfo, /proc/meminfo not the host's (the decoy shares the host's kernel, so both
     now show the host's own files); free, uptime, w, who, ls -l in the procps-ng / coreutils
     layout of Ubuntu 22.04 (C locale). txtcmds: df, mount, dmesg, locale, lscpu, nproc, ip,
     ss print what the decoy prints (captured by capture_txtcmds.py into txtcmds/), instead
     of "cannot execute binary file: Exec format error".
  Week 9b (red team, 04/12/2026): `hostname -I` answered "hostname: you must be root to change the
     host name" (2.9.16 took every argument for a new name). Now net-tools hostname 3.23 as in the
     decoy: -I / -i print the decoy's address, -s / -f / --fqdn the name, -d / -a an empty line,
     -V the version, an unknown option the error; a bare name still needs root.
     date and last print the day space-padded ("Dec  4"), as GNU date and util-linux last.
  Week 10 (ACDF-10, red team C9, corrected): a normal account could read /etc/shadow and list /root.
     The session's account is given to the file system at login; cat, head, tail, grep, wc, base64,
     cut, bash FILE, ./script, `<` and `>` redirects, ls, cd, find, cp and tab completion check the
     owners and modes of the pickle (the decoy's) and answer "Permission denied" as Ubuntu does.
     Root is never checked. An account made at login is listed in /etc/passwd and /etc/group only
     to its own sessions (t_bot_mimic was listed to every later login). wc -l FILE printed nothing
     (2.9.16 skipped the first file).
  The edits are checked one by one (already in place / still to do), so --apply on a Cowrie
  that has the earlier ACDF-4b edits only adds the new ones; --revert restores the original.

Usage (Cowrie keeps running until you restart it):
    python3 decoys/identity/cowrie_patch.py --status
    python3 decoys/identity/cowrie_patch.py --apply        # backup first, then patch
    sudo systemctl restart cowrie
    python3 decoys/identity/cowrie_patch.py --revert       # restores the backed-up files
The files are found by importing cowrie with Cowrie's own Python (<cowrie>/cowrie-env/bin/python),
so the copy that systemd runs is the one that is patched. Every edit replaces an exact piece of
the 2.9.16 code: if a piece is not found (other Cowrie version), nothing is changed.
An upgrade of Cowrie removes the patch: run --status after any upgrade.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys

MARK = "ACDF-4b"

EDITS = {
    "shell/pwd.py": [
        ("from random import randint, seed\n",
         "from random import Random, randint, seed  # noqa: F401  (ACDF-4b: Random)\n"),
        ('''        # ensure consistent uid and gid
        seed_id = crc32(name.encode("utf-8"))
        seed(seed_id)
''',
         '''        # ensure consistent uid and gid
        # ACDF-4b: a private generator with the same seed gives the same uid; the global one
        # is no longer reseeded with a value derived from the attacker's login name
        rng = Random(crc32(name.encode("utf-8")))
'''),
        ('''        e["pw_uid"] = randint(1500, 10000)
        e["pw_gid"] = e["pw_uid"]
        self.passwd.append(e)
        return e
''',
         '''        e["pw_uid"] = rng.randint(1500, 10000)
        e["pw_gid"] = e["pw_uid"]
        self.passwd.append(e)
        acdf_add_account(name, e["pw_uid"])  # ACDF-4b
        return e
'''),
        ('''                self.group.append(e)

    def save(self) -> None:''',
         '''                self.group.append(e)
        for line in ACDF_GROUP_EXTRA:  # ACDF-4b: accounts created at login
            gr_name, _, gr_gid, gr_mem = line.split(":")
            self.group.append({"gr_name": gr_name, "gr_gid": int(gr_gid), "gr_mem": gr_mem})

    def save(self) -> None:'''),
    ],
    "shell/fs.py": [
        ('''        f: Any = self.getfile(path)
        if f[A_TYPE] == T_DIR:
            raise IsADirectoryError
        if f[A_TYPE] == T_FILE and f[A_REALFILE]:''',
         '''        f: Any = self.getfile(path)
        if f[A_TYPE] == T_DIR:
            raise IsADirectoryError
        if path in ("/etc/passwd", "/etc/group"):  # ACDF-4b: with the accounts created at login
            from cowrie.shell import pwd as acdf_pwd

            live = acdf_pwd.acdf_live_file(path)
            if live is not None:
                return live
        if f[A_TYPE] == T_FILE and f[A_REALFILE]:'''),
    ],
    "commands/fs.py": [
        ('    def call(self) -> None:\n        for f in self.args:\n            pname = self.fs.resolve_path(f, self.protocol.cwd)\n            if self.fs.exists(pname):\n                self.errorWrite(f"mkdir: cannot create directory `{f}\': File exists\\n")\n                return\n            try:\n                self.fs.mkdir(\n                    pname, self.protocol.user.uid, self.protocol.user.gid, 4096, 16877\n                )\n            except fs.FileNotFound:\n                self.errorWrite(\n                    f"mkdir: cannot create directory `{f}\': No such file or directory\\n"\n                )\n            return\n',
         '    # ACDF-4b: GNU coreutils 8.32 mkdir, as in the SSH decoy (Ubuntu 22.04, C locale: ASCII quotes).\n    # 2.9.16 took "-p" for a directory name, stopped after the first operand (return inside the\n    # loop) and caught FileNotFound where fs.mkdir raises OSError (a missing parent crashed it).\n    ACDF_VERSION = (\n        "mkdir (GNU coreutils) 8.32\\n"\n        "Copyright (C) 2020 Free Software Foundation, Inc.\\n"\n        "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\\n"\n        "This is free software: you are free to change and redistribute it.\\n"\n        "There is NO WARRANTY, to the extent permitted by law.\\n"\n        "\\n"\n        "Written by David MacKenzie.\\n"\n    )\n    ACDF_LONG = ("--parents", "--verbose", "--mode", "--context", "--help", "--version")\n\n    def acdf_usage(self, msg: str) -> None:\n        self.errorWrite(f"mkdir: {msg}\\nTry \'mkdir --help\' for more information.\\n")\n\n    @staticmethod\n    def acdf_mode(text: str) -> int | None:\n        if re.fullmatch(r"[0-7]{1,4}", text):\n            return int(text, 8) & 0o7777\n        mode = 0o777                                   # symbolic modes start from a=rwx\n        bits = {"r": 0o444, "w": 0o222, "x": 0o111, "X": 0o111, "s": 0o6000, "t": 0o1000}\n        who_bits = {"u": 0o4700, "g": 0o2070, "o": 0o1007, "a": 0o7777}\n        for clause in text.split(","):\n            m = re.fullmatch(r"([ugoa]*)([-+=])([rwxXst]*)", clause)\n            if not m:\n                return None\n            who = 0\n            for c in m.group(1) or "a":\n                who |= who_bits[c]\n            perm = 0\n            for c in m.group(3):\n                perm |= bits[c]\n            perm &= who\n            if m.group(2) == "+":\n                mode |= perm\n            elif m.group(2) == "-":\n                mode &= ~perm\n            else:\n                mode = (mode & ~who) | perm\n        return mode & 0o7777\n\n    def acdf_make(self, shown: str, path: str, mode: int, verbose: bool) -> bool:\n        try:\n            self.fs.mkdir(path, self.protocol.user.uid, self.protocol.user.gid, 4096, 0o040000 | mode)\n        except OSError as e:\n            self.errorWrite(f"mkdir: cannot create directory \'{shown}\': {os.strerror(e.errno or 2)}\\n")\n            return False\n        if verbose:\n            self.write(f"mkdir: created directory \'{shown}\'\\n")\n        return True\n\n    def call(self) -> None:\n        parents = verbose = False\n        mode = 0o755\n        names: list[str] = []\n        args = list(self.args)\n        i, opts = 0, True\n        while i < len(args):\n            a = args[i]\n            i += 1\n            if not opts or a == "-" or not a.startswith("-"):\n                names.append(a)\n            elif a == "--":\n                opts = False\n            elif a.startswith("--"):\n                key, eq, val = a.partition("=")\n                hit = [o for o in self.ACDF_LONG if o == key] or [o for o in self.ACDF_LONG if o.startswith(key)]\n                if len(hit) != 1:\n                    self.acdf_usage(f"unrecognized option \'{a}\'")\n                    return\n                o = hit[0]\n                if o == "--parents":\n                    parents = True\n                elif o == "--verbose":\n                    verbose = True\n                elif o == "--version":\n                    self.write(self.ACDF_VERSION)\n                    return\n                elif o == "--mode":\n                    if not eq:\n                        if i >= len(args):\n                            self.acdf_usage("option \'--mode\' requires an argument")\n                            return\n                        val, i = args[i], i + 1\n                    m = self.acdf_mode(val)\n                    if m is None:\n                        self.errorWrite(f"mkdir: invalid mode \'{val}\'\\n")\n                        return\n                    mode = m\n            else:\n                j = 1\n                while j < len(a):\n                    c = a[j]\n                    if c == "p":\n                        parents = True\n                    elif c == "v":\n                        verbose = True\n                    elif c == "Z":\n                        pass\n                    elif c == "m":\n                        val = a[j + 1:]\n                        if not val:\n                            if i >= len(args):\n                                self.acdf_usage("option requires an argument -- \'m\'")\n                                return\n                            val, i = args[i], i + 1\n                        m = self.acdf_mode(val)\n                        if m is None:\n                            self.errorWrite(f"mkdir: invalid mode \'{val}\'\\n")\n                            return\n                        mode = m\n                        break\n                    else:\n                        self.acdf_usage(f"invalid option -- \'{c}\'")\n                        return\n                    j += 1\n        if not names:\n            self.acdf_usage("missing operand")\n            return\n        for name in names:\n            path = self.fs.resolve_path(name, self.protocol.cwd)\n            if not parents:\n                if self.fs.exists(path):\n                    self.errorWrite(f"mkdir: cannot create directory \'{name}\': File exists\\n")\n                elif not self.fs.isdir(os.path.dirname(path)):\n                    parent = self.fs.exists(os.path.dirname(path))\n                    why = "Not a directory" if parent else "No such file or directory"\n                    self.errorWrite(f"mkdir: cannot create directory \'{name}\': {why}\\n")\n                else:\n                    self.acdf_make(name, path, mode, verbose)\n                continue\n            parts = name.split("/")\n            for k in range(1, len(parts) + 1):\n                shown = "/".join(parts[:k])\n                if not shown.strip("/") or parts[k - 1] in ("", "."):\n                    continue\n                p = self.fs.resolve_path(shown, self.protocol.cwd)\n                if self.fs.isdir(p):\n                    continue\n                if self.fs.exists(p):\n                    self.errorWrite(f"mkdir: cannot create directory \'{name}\': Not a directory\\n")\n                    break\n                if not self.acdf_make(shown, p, mode if k == len(parts) or not "/".join(parts[k:]).strip("/") else 0o755, verbose):\n                    break\n\n'),
    ],
    "shell/honeypot.py": [
        ('''                tokens.append(tok)
            except Exception as e:
''',
         '''                if tok == "~" or tok.startswith("~/"):  # ACDF-4b: tilde expansion, as bash
                    tok = self.environ.get("HOME", "~") + tok[1:]
                tokens.append(tok)
            except Exception as e:
'''),
    ],
    "shell/session.py": [
        ('''from __future__ import annotations

from twisted.conch.interfaces import ISession''',
         '''from __future__ import annotations

import stat  # ACDF-4b

from twisted.conch.interfaces import ISession'''),
        ('''        if self.avatar.temporary:
            self.server.fs.mkdir(self.avatar.home, self.uid, self.gid, 4096, 755)''',
         '''        # ACDF-4b: a real directory mode (755 was decimal = 0o1363) equal to the decoy's 0700,
        # also for an account that an earlier login of this Cowrie process created
        if self.avatar.temporary or not self.server.fs.exists(self.avatar.home):
            self.server.fs.mkdir(self.avatar.home, self.uid, self.gid, 4096, stat.S_IFDIR | 0o700)'''),
    ],
}

BUILTINS_4B5 = ("cd", "echo", "exit", "logout", "export", "history", "kill", "pwd", "ulimit",
                "printf", "set", "unset", "alias", "unalias", "type", "jobs", "help", "source",
                ".", "true", "false", "test", "[", "umask", "exec", "read", "eval", "wait",
                "hash", "times", "trap", "shift", "let", "declare", "local", "readonly", "enable",
                "command", "builtin", "bg", "fg", "disown", "suspend", "shopt", "dirs", "pushd",
                "popd", "compgen", "complete", "caller", "getopts", "mapfile")

EDITS_4B5 = {
    "commands/fs.py": [
        ('''commands: dict[str, Callable] = {}
''',
         '''commands: dict[str, Callable] = {}


def acdf_num_opt(args: list[str]) -> list[str]:
    """ACDF-4b5: GNU head and tail accept the old form -N (head -15 = head -n 15)."""
    out: list[str] = []
    for a in args:
        if len(a) > 1 and a[0] == "-" and a[1:].isdigit():
            out += ["-n", a[1:]]
        else:
            out.append(a)
    return out
'''),
        ('''                optlist, args = getopt.getopt(self.args, "n:")''',
         '''                optlist, args = getopt.getopt(acdf_num_opt(self.args), "n:")  # ACDF-4b5'''),
        ('''                optlist, args = getopt.getopt(self.args, "c:n:")''',
         '''                optlist, args = getopt.getopt(acdf_num_opt(self.args), "c:n:")  # ACDF-4b5'''),
        ('''commands["/bin/mkdir"] = Command_mkdir
''',
         '''class Command_sort(HoneyPotCommand):
    """ACDF-4b5: GNU sort in the C locale (byte order) for the usual options -r -n -u -f
    -k N -t C; Cowrie 2.9.16 had no sort, so `env | sort` printed "Exec format error"."""

    def call(self) -> None:
        try:
            opts, args = getopt.gnu_getopt(self.args, "rnufk:t:")
        except getopt.GetoptError as err:
            self.errorWrite(f"sort: invalid option -- '{err.opt}'\\nTry 'sort --help' for more information.\\n")
            return
        o = dict(opts)
        if self.input_data is not None and not args:
            data = self.input_data
        else:
            data = b""
            for name in args:
                try:
                    data += self.fs.file_contents(self.fs.resolve_path(name, self.protocol.cwd))
                except Exception:
                    self.errorWrite(f"sort: cannot read: {name}: No such file or directory\\n")
                    return
        lines = data.decode("utf-8", errors="replace").split("\\n")
        if lines and lines[-1] == "":
            lines.pop()
        sep = o.get("-t")
        field = int(o["-k"].split(",")[0].split(".")[0]) if o.get("-k", "").split(",")[0].isdigit() else 0

        def key(line: str) -> Any:
            k = line
            if field:
                parts = line.split(sep) if sep else line.split()
                k = parts[field - 1] if len(parts) >= field else ""
            if "-f" in o:
                k = k.upper()
            if "-n" in o:
                m = re.match(r"\\s*(-?\\d+(?:\\.\\d+)?)", k)
                return (float(m.group(1)) if m else 0.0, line)
            return (k.encode("utf-8", errors="replace"), line.encode("utf-8", errors="replace"))

        out = sorted(lines, key=key, reverse="-r" in o)
        if "-u" in o:
            seen, uniq = set(), []
            for line in out:
                if key(line)[0] not in seen:
                    seen.add(key(line)[0])
                    uniq.append(line)
            out = uniq
        if out:
            self.write("\\n".join(out) + "\\n")


commands["/usr/bin/sort"] = Command_sort
commands["/bin/sort"] = Command_sort
commands["sort"] = Command_sort
commands["/bin/mkdir"] = Command_mkdir
'''),
        ('''from typing import TYPE_CHECKING
''',
         '''from typing import TYPE_CHECKING, Any  # noqa: F401  (ACDF-4b5: Any for sort)
'''),
    ],
    "commands/uname.py": [
        ('''def kernel_build_string() -> str:
    return CowrieConfig.get(
        "shell", "kernel_build_string", fallback="#1 SMP Debian 3.2.68-1+deb7u1"
    )''',
         '''def kernel_build_string() -> str:
    s = CowrieConfig.get(
        "shell", "kernel_build_string", fallback="#1 SMP Debian 3.2.68-1+deb7u1"
    )
    # ACDF-4b5: a 64-character uts version keeps its last blank (configparser stripped it)
    return s + " " if len(s) == 63 else s'''),
        ('''            "node": False,
            "machine": False,
        }''',
         '''            "node": False,
            "machine": False,
            "processor": False,  # ACDF-4b5: -p and -i are separate fields, as in GNU uname
            "platform": False,
        }'''),
        ('''            (["m", "machine", "p", "processor", "i", "hardware-platform"], "machine"),''',
         '''            (["m", "machine"], "machine"),
            (["p", "processor"], "processor"),
            (["i", "hardware-platform"], "platform"),'''),
        ('''        if opts["machine"]:
            output.append(hardware_platform())
        if opts["os"]:''',
         '''        if opts["machine"]:
            output.append(hardware_platform())
        if opts["processor"]:
            output.append(hardware_platform())
        if opts["platform"]:
            output.append(hardware_platform())
        if opts["os"]:'''),
    ],
    "commands/which.py": [
        ('''                if self.fs.exists(resolved):
                    self.write(f"{path}/{f}\\n")''',
         '''                if self.fs.exists(resolved):
                    self.write(f"{path}/{f}\\n")
                    break  # ACDF-4b5: first match only, as which(1) without -a'''),
    ],
    "shell/protocol.py": [
        ('''        if cmd in self.commands:
            return self.commands[cmd]
        if cmd[0] in (".", "/"):''',
         '''        if cmd in self.commands:
            # ACDF-4b5: a bare name runs only if its program exists on PATH in this file system
            # (built from the decoy image), as in a real shell; builtins always run
            if "/" in cmd or cmd in ACDF_BUILTINS or any(
                self.fs.exists(f"{self.fs.resolve_path(x, self.cwd)}/{cmd}") for x in paths
            ):
                return self.commands[cmd]
            return None
        if cmd[0] in (".", "/"):'''),
        ('''from typing import ClassVar
''',
         '''from typing import ClassVar

ACDF_BUILTINS = frozenset(''' + repr(BUILTINS_4B5) + ''')  # ACDF-4b5: bash builtins
'''),
    ],
    "shell/session.py": [
        ('''            self.environ["PATH"] = (
                "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"
            )''',
         '''            self.environ["PATH"] = (  # ACDF-4b5: the decoy's PATH
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games"
            )'''),
        ('''            self.server.fs.mkdir(self.avatar.home, self.uid, self.gid, 4096, stat.S_IFDIR | 0o700)''',
         '''            self.server.fs.mkdir(self.avatar.home, self.uid, self.gid, 4096, stat.S_IFDIR | 0o700)
        if self.server.fs.exists("/dev") and not self.server.fs.exists("/dev/shm"):  # ACDF-4b5
            self.server.fs.mkdir("/dev/shm", 0, 0, 40, stat.S_IFDIR | 0o1777)'''),
        ('''            self.server.fs.mkdir("/dev/shm", 0, 0, 40, stat.S_IFDIR | 0o1777)
''',
         '''            self.server.fs.mkdir("/dev/shm", 0, 0, 40, stat.S_IFDIR | 0o1777)
        acdf_dev = self.server.fs.getfile("/dev")  # ACDF-4b5: the node that getfile() sees
        if acdf_dev is not None and not self.server.fs.exists("/dev/shm"):
            acdf_dev[7].append(["shm", 1, 0, 0, 40, stat.S_IFDIR | 0o1777, __import__("time").time(), [], None, None])
'''),
        ('''            acdf_dev[7].append(["shm", 1, 0, 0, 40, stat.S_IFDIR | 0o1777, __import__("time").time(), [], None, None])
''',
         '''            acdf_dev[7].append(["shm", 1, 0, 0, 40, stat.S_IFDIR | 0o1777, __import__("time").time(), [], None, None])
        if acdf_dev is not None and not self.server.fs.exists("/dev/shm"):  # a broken /dev/shm link
            acdf_dev[7][:] = [x for x in acdf_dev[7] if x[0] != "shm"]
            acdf_dev[7].append(["shm", 1, 0, 0, 40, stat.S_IFDIR | 0o1777, __import__("time").time(), [], None, None])
'''),
    ],
    "shell/fs.py": [
        ('''        path: str = self.resolve_path(target, os.path.dirname(target))
        if not path or not self.exists(path):
            raise FileNotFound
''',
         '''        path: str = self.resolve_path(target, os.path.dirname(target))
        if not path or not self.exists(path):
            raise FileNotFound
        if path in ("/proc/uptime", "/proc/loadavg", "/proc/meminfo", "/proc/cpuinfo"):  # ACDF-4b5
            try:
                with open(path, "rb") as acdf_f:
                    return acdf_f.read()
            except OSError:
                pass
'''),
    ],
    "commands/free.py": [
        ('''FREE_OUTPUT = """              total        used        free      shared  buff/cache   available
Mem:{MemTotal:>15}{calc_total_used:>12}{MemFree:>12}{Shmem:>12}{calc_total_buffers_and_cache:>12}{MemAvailable:>12}
Swap:{SwapTotal:>14}{calc_swap_used:>12}{SwapFree:>12}
"""''',
         '''FREE_OUTPUT = """               total        used        free      shared  buff/cache   available
Mem:    {MemTotal:>12}{calc_total_used:>12}{MemFree:>12}{Shmem:>12}{calc_total_buffers_and_cache:>12}{MemAvailable:>12}
Swap:   {SwapTotal:>12}{calc_swap_used:>12}{SwapFree:>12}
"""  # ACDF-4b5: procps-ng 3.3.17 (Ubuntu 22.04)


def acdf_human(kib: int) -> str:
    """procps-ng 3.3.17 scale_size() for -h: at most 4 characters before the "i"."""
    b = kib * 1024
    if len(f"{b}B") <= 4:
        return f"{b}B"
    if len(f"{kib}K") <= 4:
        return f"{kib}Ki"
    for i, u in enumerate("MGTPE", 2):
        v = b / 1024**i
        if len(f"{v:.1f}{u}") <= 4:
            return f"{v:.1f}{u}i"
        if len(f"{int(v + 0.5)}{u}") <= 4:
            return f"{int(v + 0.5)}{u}i"
    return f"{b}B"'''),
        ('''        raw_mem_stats["calc_total_buffers_and_cache"] = (
            raw_mem_stats["Buffers"] + raw_mem_stats["Cached"]
        )
        raw_mem_stats["calc_total_used"] = raw_mem_stats["MemTotal"] - (
            raw_mem_stats["MemFree"] + raw_mem_stats["calc_total_buffers_and_cache"]
        )''',
         '''        raw_mem_stats["calc_total_buffers_and_cache"] = (  # ACDF-4b5: + SReclaimable
            raw_mem_stats["Buffers"] + raw_mem_stats["Cached"] + raw_mem_stats.get("SReclaimable", 0)
        )
        raw_mem_stats["calc_total_used"] = raw_mem_stats["MemTotal"] - (
            raw_mem_stats["MemFree"] + raw_mem_stats["calc_total_buffers_and_cache"]
        )
        if raw_mem_stats["calc_total_used"] < 0:
            raw_mem_stats["calc_total_used"] = raw_mem_stats["MemTotal"] - raw_mem_stats["MemFree"]'''),
        ('''        if fmt == "megabytes":
            # Transform KB to MB
            for key, value in raw_mem_stats.items():
                raw_mem_stats[key] = int(value / 1000)

        if fmt == "human":''',
         '''        if fmt == "megabytes":
            # ACDF-4b5: MiB = 1024 KiB (procps)
            for key, value in raw_mem_stats.items():
                raw_mem_stats[key] = int(value // 1024)

        if fmt == "human":  # ACDF-4b5: procps-ng 3.3.17 units
            self.write(FREE_OUTPUT.format(**{k: acdf_human(v) for k, v in raw_mem_stats.items()}))
            return
        if fmt == "human":'''),
        ('''            "Shmem",
            "MemAvailable",
        ]''',
         '''            "Shmem",
            "MemAvailable",
            "SReclaimable",  # ACDF-4b5
        ]'''),
    ],
    "commands/uptime.py": [
        ('''class Command_uptime(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            "{}  up {},  1 user,  load average: 0.00, 0.00, 0.00\\n".format(
                time.strftime("%H:%M:%S"), utils.uptime(self.protocol.uptime())
            )
        )''',
         '''def acdf_uptime_line(users: int = 1) -> str:
    """ACDF-4b5: procps-ng sprint_uptime() with the host's /proc/uptime and /proc/loadavg."""
    try:
        with open("/proc/uptime") as f:
            up = float(f.read().split()[0])
        with open("/proc/loadavg") as f:
            la = [float(x) for x in f.read().split()[:3]]
    except (OSError, ValueError, IndexError):
        up, la = 0.0, [0.0, 0.0, 0.0]
    days, hours, mins = int(up // 86400), int(up % 86400 // 3600), int(up % 3600 // 60)
    s = f" {time.strftime('%H:%M:%S')} up "
    if days:
        s += f"{days} day{'s' if days != 1 else ''}, "
    s += f"{hours:2d}:{mins:02d}, " if hours else f"{mins} min, "
    s += f"{users:2d} user{'s' if users != 1 else ''},  load average: {la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}"
    return s + "\\n"


class Command_uptime(HoneyPotCommand):
    def call(self) -> None:
        self.write(acdf_uptime_line())  # ACDF-4b5'''),
    ],
    "commands/base.py": [
        ('''class Command_w(HoneyPotCommand):
    def call(self) -> None:
        self.write(
            f" {time.strftime('%H:%M:%S')} up {utils.uptime(self.protocol.uptime())},  1 user,  load average: 0.00, 0.00, 0.00\\n"
        )
        self.write(
            "USER     TTY      FROM              LOGIN@   IDLE   JCPU   PCPU WHAT\\n"
        )
        self.write(
            f"{self.protocol.user.username:8s} pts/0    {self.protocol.clientIP[:17].ljust(17)} {time.strftime('%H:%M', time.localtime(self.protocol.logintime))}    0.00s  0.00s  0.00s w\\n"
        )''',
         '''class Command_w(HoneyPotCommand):
    def call(self) -> None:  # ACDF-4b5: procps-ng 3.3.17 layout, the host's uptime and load
        from cowrie.commands.uptime import acdf_uptime_line

        self.write(acdf_uptime_line())
        self.write("USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\\n")
        login = time.strftime("%H:%M", time.localtime(self.protocol.logintime))
        self.write(
            f"{self.protocol.user.username:<8} {'pts/0':<8} {self.protocol.clientIP[:16]:<16} "
            f"{login:<7} {'0.00s':>6} {'0.00s':>6} {'0.00s':>6} w\\n"
        )'''),
        ('''            f"{self.protocol.user.username:8s} pts/0        {time.strftime('%Y-%m-%d', time.localtime(self.protocol.logintime))} {time.strftime('%H:%M', time.localtime(self.protocol.logintime))} ({self.protocol.clientIP})\\n"''',
         '''            f"{self.protocol.user.username:<8} {'pts/0':<12} {time.strftime('%b %e %H:%M', time.localtime(self.protocol.logintime))} ({self.protocol.clientIP})\\n"  # ACDF-4b5: C locale'''),
    ],
    "commands/ls.py": [
        ('''        for i, file in enumerate(files):
            if file[fs.A_NAME].startswith(".") and not self.showHidden:
                continue
''',
         '''        # ACDF-4b5: GNU ls -l: total, link counts, C-locale dates
        def acdf_nlink(f: Any) -> int:
            if f[fs.A_TYPE] != fs.T_DIR:
                return 1
            try:
                kids = f[fs.A_CONTENTS] or []
                return 2 + sum(1 for k in kids if k[fs.A_TYPE] == fs.T_DIR)
            except Exception:
                return 2

        def acdf_when(t: float) -> str:
            now = time.time()
            fmt = "%b %e %H:%M" if now - 15778476 <= t <= now + 3600 else "%b %e  %Y"
            return time.strftime(fmt, time.localtime(t))

        shown = [f for f in files if self.showHidden or not f[fs.A_NAME].startswith(".")]
        nlink_extent = max((len(str(acdf_nlink(f))) for f in shown), default=1)
        if self.protocol.fs.isdir(path) and not self.showDirectories:
            total = sum(-(-f[fs.A_SIZE] // 4096) * 4 for f in shown
                        if f[fs.A_TYPE] in (fs.T_FILE, fs.T_DIR) and f[fs.A_SIZE])
            self.write(f"total {total}K\\n" if self.showHumanReadable and total else f"total {total}\\n")

        for i, file in enumerate(files):
            if file[fs.A_NAME].startswith(".") and not self.showHidden:
                continue
'''),
        ('''            line = "{} 1 {} {} {} {} {}{}".format(
                permstr,
                self.uid2name(file[fs.A_UID]).ljust(user_name_str_extent),
                self.gid2name(file[fs.A_GID]).ljust(group_name_str_extent),
                formatted_sizes[i].rjust(filesize_str_extent),
                time.strftime("%Y-%m-%d %H:%M", ctime),
                file[fs.A_NAME],
                linktarget,
            )''',
         '''            line = "{} {} {} {} {} {} {}{}".format(  # ACDF-4b5
                permstr,
                str(acdf_nlink(file)).rjust(nlink_extent),
                self.uid2name(file[fs.A_UID]).ljust(user_name_str_extent),
                self.gid2name(file[fs.A_GID]).ljust(group_name_str_extent),
                formatted_sizes[i].rjust(filesize_str_extent),
                acdf_when(file[fs.A_CTIME]),
                file[fs.A_NAME],
                linktarget,
            )
            del ctime'''),
        ('''import time

from cowrie.shell import fs''',
         '''import time
from typing import Any  # ACDF-4b5

from cowrie.shell import fs'''),
    ],
}
for _rel, _edits in EDITS_4B5.items():
    EDITS.setdefault(_rel, []).extend(_edits)

EDITS_9B = {
    "commands/base.py": [
        ('''class Command_hostname(HoneyPotCommand):
    def call(self) -> None:
        if self.args:
            if self.protocol.user.username == "root":
''',
         '''class Command_hostname(HoneyPotCommand):
    # ACDF-9b: net-tools hostname 3.23 (Ubuntu 22.04) options; the address is the one `ip a` shows
    ACDF_ADDR = "172.30.0.2"

    def call(self) -> None:
        if self.args and self.args[0].startswith("-") and self.args[0] != "-":
            o = self.args[0]
            if o in ("-I", "--all-ip-addresses"):
                self.write(f"{self.ACDF_ADDR} \\n")
            elif o in ("-i", "--ip-address"):
                self.write(f"{self.ACDF_ADDR}\\n")
            elif o in ("-s", "--short", "-f", "--fqdn", "--long", "-A", "--all-fqdns"):
                self.write(f"{self.protocol.hostname}\\n")
            elif o in ("-d", "--domain", "-a", "--alias", "-y", "--yp", "--nis"):
                self.write("\\n")
            elif o in ("-V", "--version"):
                self.write("hostname 3.23\\n")
            else:
                self.errorWrite(f"hostname: invalid option -- '{o.lstrip('-')[:1]}'\\n"
                                "Usage: hostname [-b] {hostname|-F file}         set host name (from file)\\n")
            return
        if self.args:
            if self.protocol.user.username == "root":
'''),
    ],
}
EDITS_9B["commands/base.py"].append(
    ("time.strftime('%a %b %d %H:%M:%S UTC %Y')", "time.strftime('%a %b %e %H:%M:%S UTC %Y')"))
EDITS_9B["commands/last.py"] = [
    ('"%a %b %d %H:%M", time.localtime(self.protocol.logintime)',
     '"%a %b %e %H:%M", time.localtime(self.protocol.logintime)  # ACDF-9b'),
    ('"%a %b %d %H:%M:%S %Y",', '"%a %b %e %H:%M:%S %Y",  # ACDF-9b'),
]
for _rel, _edits in EDITS_9B.items():
    EDITS.setdefault(_rel, []).extend(_edits)

EDITS_10 = {
    "shell/fs.py": [
        ('''class HoneyPotFilesystem:
    def __init__(self, arch: str, home: str) -> None:
''',
         '''class AcdfDenied(FileNotFound, PermissionDenied):
    """ACDF-10: EACCES for a normal account. A subclass of FileNotFound too, so a command that only
    knows FileNotFound still answers (and never crashes); the patched commands say Permission denied."""

    acdf_eacces = True


class HoneyPotFilesystem:
    # ACDF-10: the session's account (session.py sets it); 0 = root = no checks
    acdf_uid: int = 0
    acdf_gids: frozenset = frozenset({0})
    acdf_user: str | None = None

    def __init__(self, arch: str, home: str) -> None:
'''),
        ('''    def file_contents(self, target: str) -> bytes:
''',
         '''    def acdf_set_user(self, name: str, uid: int, gid: int) -> None:
        """ACDF-10: the account of this session; supplementary groups from /etc/group."""
        gids = {int(gid)}
        try:
            for line in self.file_contents("/etc/group").decode("utf-8", "replace").splitlines():
                parts = line.split(":")
                if len(parts) >= 4 and name in parts[3].split(","):
                    gids.add(int(parts[2]))
        except Exception:
            pass
        self.acdf_user, self.acdf_uid, self.acdf_gids = name, int(uid), frozenset(gids)

    def acdf_ok(self, node: Any, bits: int) -> bool:
        """ACDF-10: all of `bits` (4 r, 2 w, 1 x) allowed on node for this session's account."""
        if self.acdf_uid == 0:
            return True
        if node[A_UID] == self.acdf_uid:
            shift = 6
        elif node[A_GID] in self.acdf_gids:
            shift = 3
        else:
            shift = 0
        return (node[A_MODE] >> shift) & bits == bits

    def acdf_search_denied(self, path: str) -> bool:
        """ACDF-10: a directory above path lacks search (x) permission."""
        if self.acdf_uid == 0:
            return False
        cur = ""
        for piece in [p for p in path.split("/") if p][:-1]:
            cur += "/" + piece
            node = self.getfile(cur)
            if node is None:
                return False                    # the caller reports "No such file"
            if node[A_TYPE] == T_DIR and not self.acdf_ok(node, 1):
                return True
        return False

    def acdf_denied(self, path: str, bits: int) -> bool:
        """ACDF-10: True when this session's account may not use `bits` on path."""
        if self.acdf_uid == 0:
            return False
        if self.acdf_search_denied(path):
            return True
        node = self.getfile(path)
        return node is not None and not self.acdf_ok(node, bits)

    def acdf_denied_write(self, path: str, node: Any) -> bool:
        """ACDF-10: an output redirect to path is not allowed (file not writable, or a new file in
        a directory that is not writable)."""
        if self.acdf_uid == 0:
            return False
        if self.acdf_search_denied(path):
            return True
        if node is not None:
            return not self.acdf_ok(node, 2)
        parent = self.getfile(os.path.dirname(path) or "/")
        return parent is not None and not self.acdf_ok(parent, 3)

    def acdf_raw_contents(self, target: str) -> bytes:
        """ACDF-10: a read done by Cowrie itself (not by the attacker's command)."""
        return self.acdf_file_contents(target)

    def file_contents(self, target: str) -> bytes:
        """ACDF-10: Cowrie's file_contents (now acdf_file_contents) behind the permission check of
        the session's account; /etc/passwd and /etc/group without the accounts of other logins."""
        if self.acdf_uid != 0 or self.acdf_user is not None:
            path = self.resolve_path(target, os.path.dirname(target))
            if path and self.exists(path) and not self.isdir(path):
                if (self.acdf_uid != 0 and not path.startswith(("/proc/", "/sys/"))
                        and self.acdf_denied(path, 4)):
                    raise AcdfDenied
                if path in ("/etc/passwd", "/etc/group") and self.acdf_user is not None:
                    from cowrie.shell import pwd as acdf_pwd

                    live = acdf_pwd.acdf_live_file(path, self.acdf_user)
                    if live is not None:
                        return live
        return self.acdf_file_contents(target)

    def acdf_file_contents(self, target: str) -> bytes:
'''),
    ],
    "shell/session.py": [
        ('''        self.server.initFileSystem(self.avatar.home)

        # ACDF-4b: a real directory mode''',
         '''        self.server.initFileSystem(self.avatar.home)
        self.server.fs.acdf_set_user(self.username, self.uid, self.gid)  # ACDF-10

        # ACDF-4b: a real directory mode'''),
    ],
    "shell/pwd.py": [
        ('''ACDF_GROUP_EXTRA: list[str] = []
''',
         '''ACDF_GROUP_EXTRA: list[str] = []
ACDF_ADDED: set[str] = set()  # ACDF-10: accounts made at login (shown only to their own sessions)
'''),
        ('''        line = f"{name}:x:{uid}:{uid}::/home/{name}:/bin/bash"
''',
         '''        ACDF_ADDED.add(name)  # ACDF-10
        line = f"{name}:x:{uid}:{uid}::/home/{name}:/bin/bash"
'''),
        ('''def acdf_live_file(path: str) -> bytes | None:
    if path == "/etc/passwd":
        return "\\n".join(Passwd.passwd_contents).encode()
    if path == "/etc/group":
        with open(Group.group_file, encoding="ascii") as f:
            text = f.read()
        if ACDF_GROUP_EXTRA:
            if text and not text.endswith("\\n"):
                text += "\\n"
            text += "\\n".join(ACDF_GROUP_EXTRA) + "\\n"
        return text.encode()
''',
         '''def acdf_live_file(path: str, user: str | None = None) -> bytes | None:
    # ACDF-10: an account made at login of ANOTHER session is not listed (red team: t_bot_mimic was
    # shown to every later login; one attacker's login names leaked to the next). No session
    # (user None, e.g. a test) = all accounts, as before.
    hide = ACDF_ADDED - {user} if user is not None else set()
    if path == "/etc/passwd":
        return "\\n".join(x for x in Passwd.passwd_contents if x.split(":")[0] not in hide).encode()
    if path == "/etc/group":
        with open(Group.group_file, encoding="ascii") as f:
            text = f.read()
        extra = [x for x in ACDF_GROUP_EXTRA if x.split(":")[0] not in hide]
        if extra:
            if text and not text.endswith("\\n"):
                text += "\\n"
            text += "\\n".join(extra) + "\\n"
        return text.encode()
'''),
    ],
    "shell/pipe.py": [
        ('''            data = self.protocol.fs.file_contents(path)
        except fs.FileNotFound:
''',
         '''            data = self.protocol.fs.file_contents(path)
        except fs.AcdfDenied:  # ACDF-10
            self._emit_redirection_error(f"-bash: {target}: Permission denied\\n")
            return
        except fs.FileNotFound:
'''),
        ('''        start_size = p[fs.A_SIZE] if p and append else 0
''',
         '''        if self.protocol.fs.acdf_denied_write(outfile, p):  # ACDF-10
            self._emit_redirection_error(f"-bash: {target}: Permission denied\\n")
            return None
        start_size = p[fs.A_SIZE] if p and append else 0
'''),
    ],
    "shell/honeypot.py": [
        ('''        if not self.protocol.fs.exists(r):
            return

        files = []
''',
         '''        if not self.protocol.fs.exists(r) or self.protocol.fs.acdf_denied(r, 5):  # ACDF-10
            return

        files = []
'''),
    ],
    "shell/protocol.py": [
        ('''                    contents = self_cmd.fs.file_contents(path)
                except Exception:
                    self_cmd.errorWrite(
                        f"-bash: {path}: No such file or directory\\n"
                    )
''',
         '''                    contents = self_cmd.fs.file_contents(path)
                except Exception as acdf_e:
                    self_cmd.errorWrite(
                        f"-bash: {path}: Permission denied\\n"  # ACDF-10
                        if getattr(acdf_e, "acdf_eacces", False)
                        else f"-bash: {path}: No such file or directory\\n"
                    )
'''),
    ],
    "commands/cat.py": [
        ('''                except FileNotFound:
                    self.errorWrite(f"cat: {arg}: No such file or directory\\n")
''',
         '''                except FileNotFound as acdf_e:
                    if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                        self.errorWrite(f"cat: {arg}: Permission denied\\n")
                    else:
                        self.errorWrite(f"cat: {arg}: No such file or directory\\n")
'''),
    ],
    "commands/fs.py": [
        ('''        except Exception:
            self.errorWrite(f"grep: {filename}: No such file or directory\\n")
''',
         '''        except Exception as acdf_e:
            if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                self.errorWrite(f"grep: {filename}: Permission denied\\n")
            else:
                self.errorWrite(f"grep: {filename}: No such file or directory\\n")
'''),
        ('''        except Exception:
            self.errorWrite(
                f"tail: cannot open `{filename}' for reading: No such file or directory\\n"
            )
''',
         '''        except Exception as acdf_e:
            if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                self.errorWrite(f"tail: cannot open '{filename}' for reading: Permission denied\\n")
                return
            self.errorWrite(
                f"tail: cannot open `{filename}' for reading: No such file or directory\\n"
            )
'''),
        ('''        except fs.FileNotFound:
            self.errorWrite(
                f"head: cannot open `{filename}' for reading: No such file or directory\\n"
            )
''',
         '''        except fs.FileNotFound as acdf_e:
            if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                self.errorWrite(f"head: cannot open '{filename}' for reading: Permission denied\\n")
                return
            self.errorWrite(
                f"head: cannot open `{filename}' for reading: No such file or directory\\n"
            )
'''),
        ('''        if inode[fs.A_TYPE] != fs.T_DIR:
            self.errorWrite(f"bash: cd: {pname}: Not a directory\\n")
            return
        self.protocol.cwd = newpath
''',
         '''        if inode[fs.A_TYPE] != fs.T_DIR:
            self.errorWrite(f"bash: cd: {pname}: Not a directory\\n")
            return
        if self.fs.acdf_denied(newpath, 1):  # ACDF-10
            self.errorWrite(f"-bash: cd: {pname}: Permission denied\\n")
            return
        self.protocol.cwd = newpath
'''),
        ('''                self.errorWrite(f"cp: omitting directory `{src}'\\n")
                continue
''',
         '''                self.errorWrite(f"cp: omitting directory `{src}'\\n")
                continue
            if self.fs.acdf_denied(resolv(src), 4):  # ACDF-10
                self.errorWrite(f"cp: cannot open '{src}' for reading: Permission denied\\n")
                continue
'''),
    ],
    "commands/ls.py": [
        ('''    def get_dir_files(self, path):
        try:
''',
         '''    def get_dir_files(self, path):
        acdf_fs = self.protocol.fs  # ACDF-10: permissions of a normal account
        if acdf_fs.acdf_search_denied(path):
            self.errorWrite(f"ls: cannot access '{path}': Permission denied\\n")
            return
        if acdf_fs.isdir(path) and not self.showDirectories and acdf_fs.acdf_denied(path, 4):
            self.errorWrite(f"ls: cannot open directory '{path}': Permission denied\\n")
            return
        try:
'''),
    ],
    "commands/wc.py": [
        ('''            files = self.check_arguments("wc", args[1:])
''',
         '''            files = self.check_arguments("wc", args)  # ACDF-10: upstream skipped the first file
'''),
        ('''            contents = self.fs.file_contents(filename)
            self.wc_application(contents, optlist)
''',
         '''            contents = self.fs.file_contents(filename)
            acdf_write = self.write  # ACDF-10: GNU wc names the file ("33 /etc/passwd")
            self.write = lambda s: acdf_write(f"{s[:-1]} {filename}\\n" if s[:-1].isdigit() else s)
            try:
                self.wc_application(contents, optlist)
            finally:
                self.write = acdf_write
'''),
        ('''        except Exception:
            self.errorWrite(f"wc: {filename}: No such file or directory\\n")
''',
         '''        except Exception as acdf_e:
            if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                self.errorWrite(f"wc: {filename}: Permission denied\\n")
            else:
                self.errorWrite(f"wc: {filename}: No such file or directory\\n")
'''),
    ],
    "commands/base64.py": [
        ('''                except Exception as e:
                    log.err(str(e))
                    self.errorWrite(f"base64: {args[0]}: No such file or directory\\n")
''',
         '''                except Exception as e:
                    if getattr(e, "acdf_eacces", False):  # ACDF-10
                        self.errorWrite(f"base64: {args[0]}: Permission denied\\n")
                    else:
                        log.err(str(e))
                        self.errorWrite(f"base64: {args[0]}: No such file or directory\\n")
'''),
    ],
    "commands/cut.py": [
        ('''                except Exception:
                    self.errorWrite(f"cut: {arg}: No such file or directory\\n")
''',
         '''                except Exception as acdf_e:
                    if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                        self.errorWrite(f"cut: {arg}: Permission denied\\n")
                    else:
                        self.errorWrite(f"cut: {arg}: No such file or directory\\n")
'''),
    ],
    "commands/bash.py": [
        ('''        except (FileNotFound, FileNotFoundError):
            self.errorWrite(f"bash: {filename}: No such file or directory\\n")
            return
''',
         '''        except (FileNotFound, FileNotFoundError) as acdf_e:
            if getattr(acdf_e, "acdf_eacces", False):  # ACDF-10
                self.errorWrite(f"bash: {filename}: Permission denied\\n")
            else:
                self.errorWrite(f"bash: {filename}: No such file or directory\\n")
            return
'''),
    ],
    "commands/find.py": [
        ('''            if self.fs.isdir(path):
                for entry in self.fs.listdir(path):
''',
         '''            if self.fs.isdir(path):
                if self.fs.acdf_denied(path, 5):  # ACDF-10: read + search
                    self.errorWrite(f"find: '{path}': Permission denied\\n")
                    return
                for entry in self.fs.listdir(path):
'''),
    ],
    "commands/groups.py": [
        ('''        users = self.fs.file_contents("/etc/shadow")
''',
         '''        users = self.fs.acdf_raw_contents("/etc/shadow")  # ACDF-10: Cowrie's own read
'''),
    ],
}
for _rel, _edits in EDITS_10.items():
    EDITS.setdefault(_rel, []).extend(_edits)

PWD_APPEND = '''

# ACDF-4b (GP1 deception framework): an account created at login stays a real account for the rest
# of this Cowrie process: it is in /etc/passwd and /etc/group (cat, ls, id) in every later
# session, in the same line format as the SSH decoy's acdf-login, so nothing changes when the
# attacker is moved to the decoy.
ACDF_GROUP_EXTRA: list[str] = []


def acdf_add_account(name: str, uid: int) -> None:
    lines = Passwd.passwd_contents
    if not any(x.split(":")[0] == name for x in lines if x):
        line = f"{name}:x:{uid}:{uid}::/home/{name}:/bin/bash"
        if lines and lines[-1] == "":
            lines.insert(len(lines) - 1, line)
        else:
            lines.append(line)
    if not any(x.split(":")[0] == name for x in ACDF_GROUP_EXTRA):
        ACDF_GROUP_EXTRA.append(f"{name}:x:{uid}:")


def acdf_live_file(path: str) -> bytes | None:
    if path == "/etc/passwd":
        return "\\n".join(Passwd.passwd_contents).encode()
    if path == "/etc/group":
        with open(Group.group_file, encoding="ascii") as f:
            text = f.read()
        if ACDF_GROUP_EXTRA:
            if text and not text.endswith("\\n"):
                text += "\\n"
            text += "\\n".join(ACDF_GROUP_EXTRA) + "\\n"
        return text.encode()
    return None
'''


def cowrie_pkg(cowrie_dir):
    """Directory of the cowrie package that Cowrie's own Python imports."""
    for py in ("cowrie-env/bin/python", "cowrie-env/bin/python3"):
        exe = os.path.join(cowrie_dir, py)
        if os.path.exists(exe):
            p = subprocess.run([exe, "-c", "import cowrie, os; print(os.path.dirname(cowrie.__file__))"],
                               capture_output=True, text=True, cwd=cowrie_dir)
            if p.returncode == 0 and p.stdout.strip():
                return p.stdout.strip()
    src = os.path.join(cowrie_dir, "src", "cowrie")
    if os.path.isdir(src):
        return src
    raise SystemExit(f"[-] cannot find the cowrie package under {cowrie_dir}")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def simulate(rel, text):
    """(final text, status per edit) of one file: 'done' (already in place), 'todo' (applied in
    the simulation), 'missing' (neither the original nor the patched piece is there)."""
    st = []
    if rel == "shell/pwd.py":
        if "def acdf_add_account" in text:
            st.append("done")
        else:
            text = text.rstrip("\n") + "\n" + PWD_APPEND
            st.append("todo")
    for old, new in EDITS[rel]:
        if new in text:
            st.append("done")
        elif text.count(old) == 1:
            text = text.replace(old, new)
            st.append("todo")
        else:
            st.append("missing")
    return text, st


def state(pkg):
    out = {}
    for rel in EDITS:
        _, st = simulate(rel, open(os.path.join(pkg, rel)).read())
        if "missing" in st:
            out[rel] = "unknown version"
        elif "todo" not in st:
            out[rel] = "patched"
        elif "done" in st:
            out[rel] = f"partly patched ({st.count('todo')} new edits)"
        else:
            out[rel] = "original 2.9.16"
    tx = txtcmds_state(pkg)
    out["data/txtcmds"] = tx
    return out


TXT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "txtcmds")
TXT_PREFIXES = ("usr/bin", "usr/sbin", "bin", "sbin")


def txtcmds_wanted():
    """{relative path under data/txtcmds: bytes} from decoys/identity/txtcmds (capture_txtcmds.py)."""
    want = {}
    if os.path.isdir(TXT_DIR):
        for name in sorted(os.listdir(TXT_DIR)):
            data = open(os.path.join(TXT_DIR, name), "rb").read()
            for pre in TXT_PREFIXES:
                want[f"{pre}/{name}"] = data
    return want


def txtcmds_state(pkg):
    want = txtcmds_wanted()
    if not want:
        return "patched"
    base = os.path.join(pkg, "data", "txtcmds")
    same = sum(1 for r, d in want.items()
               if os.path.exists(os.path.join(base, r)) and open(os.path.join(base, r), "rb").read() == d)
    return "patched" if same == len(want) else f"partly patched ({len(want) - same} txtcmds to install)"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--status", action="store_true")
    g.add_argument("--apply", action="store_true")
    g.add_argument("--revert", action="store_true")
    ap.add_argument("--cowrie-dir", default=os.path.expanduser("~/cowrie"))
    ap.add_argument("--pkg", help="cowrie package directory (default: found via Cowrie's Python)")
    a = ap.parse_args()
    pkg = os.path.abspath(a.pkg or cowrie_pkg(a.cowrie_dir))
    st = state(pkg)
    print(f"[+] cowrie package: {pkg}")
    for rel, s in st.items():
        print(f"    {rel:18} {s}")
    if a.status:
        sys.exit(1 if any(s == "unknown version" for s in st.values()) else 0)

    last = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cowrie_patch_last.json")
    if a.revert:
        if not os.path.exists(last):
            raise SystemExit("[-] no backup recorded (cowrie_patch_last.json)")
        rec = json.load(open(last))
        for rel, info in rec["files"].items():
            dst = os.path.join(rec["pkg"], rel)
            if sha(dst) != info["after"]:
                raise SystemExit(f"[-] {rel} changed since the patch; not reverting it blindly")
        for rel, info in rec["files"].items():
            src = info.get("backup") or os.path.join(rec["backup_dir"], rel.replace("/", "_"))
            shutil.copy2(src, os.path.join(rec["pkg"], rel))
            print(f"    restored {rel}")
        for rel, info in rec.get("txtcmds", {}).items():
            dst = os.path.join(rec["pkg"], "data", "txtcmds", rel)
            if info.get("backup"):
                shutil.copy2(info["backup"], dst)
            elif os.path.exists(dst):
                os.remove(dst)
        if rec.get("txtcmds"):
            print(f"    restored {len(rec['txtcmds'])} txtcmds")
        os.remove(last)
        print("[+] reverted; now: sudo systemctl restart cowrie")
        return

    if any(s == "unknown version" for s in st.values()):
        raise SystemExit("[-] this is not the Cowrie 2.9.16 code the patch was written for; nothing changed")
    todo = [rel for rel, s in st.items() if s != "patched" and rel in EDITS]
    want = txtcmds_wanted()
    tbase = os.path.join(pkg, "data", "txtcmds")
    tx_todo = [r for r, d in want.items() if not (os.path.exists(os.path.join(tbase, r))
                                                and open(os.path.join(tbase, r), "rb").read() == d)]
    if not todo and not tx_todo:
        print("[+] already patched")
        return
    texts = {}
    for rel in todo:
        texts[rel] = simulate(rel, open(os.path.join(pkg, rel)).read())[0]
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bdir = os.path.join(os.path.expanduser("~"), "backups", f"cowrie_patch_{stamp}")
    n = 1
    while os.path.exists(bdir):
        bdir = os.path.join(os.path.expanduser("~"), "backups", f"cowrie_patch_{stamp}_{n}")
        n += 1
    os.makedirs(bdir)
    rec = {"time": stamp, "pkg": pkg, "backup_dir": bdir, "files": {}}
    if os.path.exists(last):
        old = json.load(open(last))
        if old.get("pkg") == pkg:
            for rel, info in old["files"].items():
                info.setdefault("backup", os.path.join(old["backup_dir"], rel.replace("/", "_")))
                rec["files"][rel] = info
    for rel in todo:
        compile(texts[rel], rel, "exec")
    for rel in todo:
        p = os.path.join(pkg, rel)
        shutil.copy2(p, os.path.join(bdir, rel.replace("/", "_")))
        before = sha(p)
        with open(p, "w") as f:
            f.write(texts[rel])
        if rel in rec["files"]:
            rec["files"][rel]["after"] = sha(p)
        else:
            rec["files"][rel] = {"before": before, "after": sha(p),
                                 "backup": os.path.join(bdir, rel.replace("/", "_"))}
        print(f"    patched {rel}")
    rec.setdefault("txtcmds", {})
    if os.path.exists(last):
        rec["txtcmds"] = {**json.load(open(last)).get("txtcmds", {}), **rec["txtcmds"]}
    for r in tx_todo:
        dst = os.path.join(tbase, r)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if r not in rec["txtcmds"]:
            bk = None
            if os.path.exists(dst):
                bk = os.path.join(bdir, "txtcmds_" + r.replace("/", "_"))
                shutil.copy2(dst, bk)
            rec["txtcmds"][r] = {"backup": bk}
        with open(dst, "wb") as f:
            f.write(want[r])
    if tx_todo:
        print(f"    installed {len(tx_todo)} txtcmds")
    json.dump(rec, open(last, "w"), indent=1)
    print(f"[+] backup: {bdir}\n[+] next: sudo systemctl restart cowrie, then "
          "python3 decoys/identity/test_cowrie_patch.py")


if __name__ == "__main__":
    main()
