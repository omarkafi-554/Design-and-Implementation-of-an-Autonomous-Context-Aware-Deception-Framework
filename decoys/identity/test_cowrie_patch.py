#!/usr/bin/env python3
import json
import os
import random
import re
import stat
import sys
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
COWRIE_DIR = os.environ.get("ACDF_COWRIE_DIR", os.path.expanduser("~/cowrie"))


def reexec():
    try:
        import cowrie
        return
    except ImportError:
        pass
    for py in ("cowrie-env/bin/python", "cowrie-env/bin/python3"):
        exe = os.path.join(COWRIE_DIR, py)
        if os.path.exists(exe):
            os.chdir(COWRIE_DIR)
            os.execv(exe, [exe, os.path.abspath(__file__)] + sys.argv[1:])
    raise SystemExit(f"[-] Cowrie's Python not found under {COWRIE_DIR}")


def cowrie_uid(name):
    return random.Random(zlib.crc32(name.encode("utf-8"))).randint(1500, 10000)


results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"   ({detail})"))


def main():
    reexec()
    from cowrie.shell import fs, pwd, session

    probe = f"acdfprobe{random.randint(1000, 9999)}"
    random.seed(12345)
    want = random.random()
    random.seed(12345)
    e = pwd.Passwd().setpwentry(probe)
    got = random.random()
    uid = e["pw_uid"]
    check("1 uid = Cowrie's formula; global random not reseeded",
          uid == cowrie_uid(probe) and e["pw_gid"] == uid and got == want, (uid, cowrie_uid(probe), got, want))

    try:
        ok2 = pwd.Passwd().getpwnam(probe)["pw_uid"] == uid and pwd.Group().getgrgid(uid)["gr_name"] == probe
    except KeyError as err:
        ok2 = False
        e2 = err
    check("2 the account exists for later sessions (getpwnam, getgrgid)", ok2, locals().get("e2"))

    fsys = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
    pw_text = fsys.file_contents("/etc/passwd").decode()
    gr_text = fsys.file_contents("/etc/group").decode()
    line = f"{probe}:x:{uid}:{uid}::/home/{probe}:/bin/bash"
    check("3 cat /etc/passwd and /etc/group show it (acdf-login format)",
          line in pw_text.splitlines() and f"{probe}:x:{uid}:" in gr_text.splitlines(),
          (line, pw_text[-200:], gr_text[-120:]))

    class Srv:
        arch = "linux-x64-lsb"

        def initFileSystem(self, home):
            self.fs = fs.HoneyPotFilesystem(self.arch, home)

    class Av:
        server = Srv()
        uid = gid = 0
        username = ""
        home = ""
        temporary = True

    av = Av()
    av.uid = av.gid = uid
    av.username, av.home = probe, f"/home/{probe}"
    session.SSHSessionForCowrieUser(av)
    node = av.server.fs.getfile(av.home)
    check("4 home created as drwx------ owned by the account",
          node is not None and node[fs.A_MODE] == stat.S_IFDIR | 0o700 and node[fs.A_UID] == uid,
          node[:6] if node else None)

    try:
        from cowrie.shell.protocol import HoneyPotInteractiveProtocol
        from cowrie.test.fake_server import FakeAvatar, FakeServer
        from cowrie.test.fake_transport import FakeTransport
    except ImportError:
        print("SKIP  5 (cowrie.test is not installed with this Cowrie)")
    else:
        srv = FakeServer()
        srv.fs = av.server.fs
        proto = HoneyPotInteractiveProtocol(FakeAvatar(srv))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        tr.clear()
        proto.lineReceived(f"ls -la /home/{probe}\n".encode())
        out = tr.value().decode(errors="replace")
        proto.connectionLost()
        dot = next((ln for ln in out.splitlines() if ln.rstrip().endswith(" .")), "")
        f = dot.split()
        check("5 ls -la: drwx------ with the account's name as owner and group",
              len(f) > 3 and f[0] == "drwx------" and f[2] == probe and f[3] == probe, dot)
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        tr.clear()
        proto.lineReceived(b"echo ~\n")
        e1 = tr.value().decode(errors="replace")
        tr.clear()
        proto.lineReceived(b"ls -la ~\n")
        e2 = tr.value().decode(errors="replace")
        proto.connectionLost()
        check("7 ~ expanded as in bash (echo ~, ls -la ~)",
              e1.startswith("/root\n") and "cannot access" not in e2
              and any(ln.rstrip().endswith(" .") for ln in e2.splitlines()), (e1[:40], e2[:80]))
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        outs = {}
        for line in ("mkdir -p ~/.ssh", "mkdir x8a x8b", "mkdir -pv /tmp/a8/b", "mkdir /tmp", "mkdir /x8/y", "mkdir"):
            tr.clear()
            proto.lineReceived(line.encode() + b"\n")
            outs[line] = tr.value().decode(errors="replace")
        made = {d: proto.fs.isdir(d) for d in ("/root/.ssh", "/root/x8a", "/root/x8b", "/tmp/a8/b", "/root/-p")}
        proto.connectionLost()
        want = {"mkdir -pv /tmp/a8/b": "mkdir: created directory '/tmp/a8'\nmkdir: created directory '/tmp/a8/b'",
                "mkdir /tmp": "mkdir: cannot create directory '/tmp': File exists",
                "mkdir /x8/y": "mkdir: cannot create directory '/x8/y': No such file or directory",
                "mkdir": "mkdir: missing operand\nTry 'mkdir --help' for more information."}
        msg_ok = all(w in outs[k].replace("\r", "") for k, w in want.items())
        check("8 mkdir as GNU coreutils (-p, several operands, messages)",
              msg_ok and made == {"/root/.ssh": True, "/root/x8a": True, "/root/x8b": True,
                                  "/tmp/a8/b": True, "/root/-p": False}, (made, outs))

        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        o9 = {}
        for line in ("cat /etc/passwd | head -1", "uname -a", "which ls", "ifconfig", "netstat -an",
                     "free -m", "uptime", "ls -la /", "ls -la /dev/shm", "printf 'b\\na\\n' | sort",
                     "cat /proc/cpuinfo | grep processor | wc -l", "df -h", "ip a", "locale",
                     "hostname -I", "hostname -i", "hostname -s", "hostname", "date"):
            tr.clear()
            proto.lineReceived(line.encode() + b"\n")
            o9[line] = tr.value().decode(errors="replace").replace("\r", "")
        proto.connectionLost()
        with open("/proc/cpuinfo") as f:
            host_cpus = sum(1 for ln in f if ln.startswith("processor"))
        bad = {k: v[:120] for k, v in o9.items() if "Exec format error" in v or "invalid option" in v}
        want9 = {
            "head -1": o9["cat /etc/passwd | head -1"].startswith("root:"),
            "uname -a": "x86_64 x86_64 x86_64 GNU/Linux" in o9["uname -a"],
            "which": o9["which ls"].count("/ls") == 1,
            "ifconfig absent": "command not found" in o9["ifconfig"],
            "netstat absent": "command not found" in o9["netstat -an"],
            "free -m": o9["free -m"].startswith("               total        used"),
            "uptime": re.match(r"^ \d\d:\d\d:\d\d up .*,  load average: \d+\.\d\d, ", o9["uptime"]) is not None,
            "ls total": o9["ls -la /"].startswith("total "),
            "/dev/shm": av.server.fs.isdir("/dev/shm"),
            "sort": o9["printf 'b\\na\\n' | sort"].startswith("a\nb"),
            "cpuinfo": o9["cat /proc/cpuinfo | grep processor | wc -l"].strip().startswith(str(host_cpus)),
        }
        check("9 ACDF-4b5 shell fixes (head -N, uname, which, absent programs, free, uptime, ls, "
              "/dev/shm, sort, /proc, txtcmds)", all(want9.values()) and not bad,
              ({k: v for k, v in want9.items() if not v}, bad))
        import datetime as _dt
        day = _dt.datetime.now(_dt.timezone.utc).strftime("%a %b %e ")
        check("10b ACDF-9b date: day space-padded like GNU date", o9["date"].startswith(day), o9["date"][:40])
        hn = proto.hostname
        check("10 ACDF-9b hostname -I / -i / -s like net-tools 3.23",
              o9["hostname -I"].startswith("172.30.0.2 \n") and o9["hostname -i"].startswith("172.30.0.2\n")
              and o9["hostname -s"].startswith(hn + "\n") and o9["hostname"].startswith(hn + "\n")
              and "must be root" not in o9["hostname -I"] and not hn.startswith("-"),
              {k: o9[k][:60] for k in ("hostname -I", "hostname -i", "hostname -s", "hostname")})

    try:
        from cowrie.shell.protocol import HoneyPotInteractiveProtocol as HPI
        from cowrie.test.fake_server import FakeAvatar as FA, FakeServer as FS
        from cowrie.test.fake_transport import FakeTransport as FT
    except ImportError:
        print("SKIP  11-12 (cowrie.test is not installed with this Cowrie)")
    else:
        def run(avatar_fs, who, lines):
            srv = FS()
            if avatar_fs is not None:
                srv.fs = avatar_fs
            a = FA(srv)
            if who is not None:
                a.username, a.uid, a.gid, a.home = who
                a.environ.update({"USER": who[0], "LOGNAME": who[0], "HOME": who[3]})
            p = HPI(a)
            t = FT("", "31337")
            p.makeConnection(t)
            out = {}
            for ln in lines:
                t.clear()
                p.lineReceived(ln.encode() + b"\n")
                out[ln] = t.value().decode(errors="replace").replace("\r", "")
            p.connectionLost()
            return out

        base = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        sh, rt = base.getfile("/etc/shadow"), base.getfile("/root")
        pre = {"/etc/shadow": (sh[fs.A_UID], oct(sh[fs.A_MODE] & 0o7777)) if sh else None,
               "/root": (rt[fs.A_UID], oct(rt[fs.A_MODE] & 0o7777)) if rt else None}
        check("11a pickle: /etc/shadow root 0640, /root root 0700",
              pre == {"/etc/shadow": (0, "0o640"), "/root": (0, "0o700")}, pre)

        user = f"acdfperm{random.randint(1000, 9999)}"
        ent = pwd.Passwd().setpwentry(user)
        uid = ent["pw_uid"]
        avu = Av()
        avu.server = Srv()
        avu.uid = avu.gid = uid
        avu.username, avu.home = user, f"/home/{user}"
        session.SSHSessionForCowrieUser(avu)
        ufs = avu.server.fs
        check("11b login gives the file system the session's account", ufs.acdf_uid == uid and ufs.acdf_user == user,
              (ufs.acdf_uid, ufs.acdf_user))

        cmds = ["cat /etc/shadow", "head -1 /etc/shadow", "tail -1 /etc/shadow", "grep root /etc/shadow",
                "wc -l /etc/shadow", "base64 /etc/shadow", "cut -d: -f1 /etc/shadow", "cat < /etc/shadow",
                "ls /root", "ls -la /root", "ls /root/.bashrc", "cd /root", "find /root", "cp /etc/shadow /tmp/s1",
                "echo x > /etc/passwd", "echo x > /root/x1",
                "cat /etc/passwd | head -1", "ls -l /etc/shadow", "echo hi > ~/f1", "cat ~/f1", "ls -la ~", "cd /tmp", "pwd",
                "groups", "wc -l /etc/passwd"]
        o = run(ufs, (user, uid, uid, f"/home/{user}"), cmds)
        want = {
            "cat /etc/shadow": "cat: /etc/shadow: Permission denied\n",
            "head -1 /etc/shadow": "head: cannot open '/etc/shadow' for reading: Permission denied\n",
            "tail -1 /etc/shadow": "tail: cannot open '/etc/shadow' for reading: Permission denied\n",
            "grep root /etc/shadow": "grep: /etc/shadow: Permission denied\n",
            "wc -l /etc/shadow": "wc: /etc/shadow: Permission denied\n",
            "base64 /etc/shadow": "base64: /etc/shadow: Permission denied\n",
            "cut -d: -f1 /etc/shadow": "cut: /etc/shadow: Permission denied\n",
            "cat < /etc/shadow": "-bash: /etc/shadow: Permission denied\n",
            "ls /root": "ls: cannot open directory '/root': Permission denied\n",
            "ls -la /root": "ls: cannot open directory '/root': Permission denied\n",
            "ls /root/.bashrc": "ls: cannot access '/root/.bashrc': Permission denied\n",
            "cd /root": "-bash: cd: /root: Permission denied\n",
            "find /root": "find: '/root': Permission denied\n",
            "cp /etc/shadow /tmp/s1": "cp: cannot open '/etc/shadow' for reading: Permission denied\n",
            "echo x > /etc/passwd": "-bash: /etc/passwd: Permission denied\n",
            "echo x > /root/x1": "-bash: /root/x1: Permission denied\n",
        }
        badw = {k: o[k][:90] for k, w in want.items() if w not in o[k]}
        okr = {"passwd readable": o["cat /etc/passwd | head -1"].startswith("root:"),
               "ls -l shadow": "shadow" in o["ls -l /etc/shadow"] and "denied" not in o["ls -l /etc/shadow"],
               "own file": o["cat ~/f1"].startswith("hi\n"),
               "own home": "denied" not in o["ls -la ~"] and " ." in o["ls -la ~"],
               "cd /tmp": o["pwd"].startswith("/tmp"),
               "wc file": o["wc -l /etc/passwd"].split("\n")[0].endswith(" /etc/passwd"),
               "groups": "Traceback" not in o["groups"] and "denied" not in o["groups"],
               "not written": not ufs.exists("/tmp/s1") and not ufs.exists("/root/x1")}
        leak = [k for k, v in o.items() if re.search(r"^root:[^:]*:\d+:", v, re.M) and "shadow" in k]
        check("11c normal account: shadow, /root, redirects denied as on Ubuntu; own files and /tmp fine",
              not badw and all(okr.values()) and not leak, (badw, {k: v for k, v in okr.items() if not v}, leak))
        r = run(None, None, ["cat /etc/shadow", "ls /root"])
        check("11d root still reads /etc/shadow and lists /root",
              r["cat /etc/shadow"].startswith("root:") and "denied" not in r["ls /root"], (r["cat /etc/shadow"][:40],))

        other = f"acdfother{random.randint(1000, 9999)}"
        pwd.Passwd().setpwentry(other)
        pw_u = ufs.file_contents("/etc/passwd").decode()
        gr_u = ufs.file_contents("/etc/group").decode()
        ofs = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        ofs.acdf_set_user(other, 0 + pwd.Passwd().getpwnam(other)["pw_uid"], pwd.Passwd().getpwnam(other)["pw_gid"])
        pw_o = ofs.file_contents("/etc/passwd").decode()
        names_u = [x.split(":")[0] for x in pw_u.splitlines()]
        check("12a /etc/passwd, /etc/group: own account listed, accounts of other logins not",
              user in names_u and other not in names_u and f"{other}:x:" not in gr_u
              and other in [x.split(":")[0] for x in pw_o.splitlines()], (names_u[-4:], gr_u[-80:]))
        from cowrie.core.config import CowrieConfig
        hp = os.path.join(CowrieConfig.get("honeypot", "contents_path"), "etc", "passwd")
        lab = []
        if os.path.exists(hp):
            lab = [x.split(":")[0] for x in open(hp).read().splitlines() if x.startswith("t_bot")]
        home = fs.HoneyPotFilesystem("linux-x64-lsb", "/root").get_path("/home") or []
        lab += [f"/home/{x[fs.A_NAME]}" for x in home if x[fs.A_NAME].startswith("t_bot")]
        check("12b no lab test account (t_bot_*) in honeyfs /etc/passwd or /home", not lab, lab)

    ident_path = os.path.join(HERE, "identity.json")
    accounts = json.load(open(ident_path)).get("accounts", []) if os.path.exists(ident_path) else []
    bad = []
    full = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
    for acc in accounts:
        u = acc["user"]
        try:
            ent = pwd.Passwd().getpwnam(u)
        except KeyError:
            bad.append(f"{u}: not in /etc/passwd")
            continue
        h = full.getfile(f"/home/{u}") if full.exists(f"/home/{u}") else None
        if ent["pw_uid"] != cowrie_uid(u) or h is None or h[fs.A_MODE] != stat.S_IFDIR | 0o700 or h[fs.A_UID] != ent["pw_uid"]:
            bad.append(f"{u}: uid {ent['pw_uid']} home {h[:6] if h else None}")
    check(f"6 pre-registered accounts ({', '.join(a['user'] for a in accounts) or 'none'})", not bad, bad)

    print(f"{sum(results)} passed, {len(results) - sum(results)} failed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
