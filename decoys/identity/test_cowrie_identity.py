#!/usr/bin/env python3
import io
import os
import pickle
import random
import stat
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cowrie_identity as ci

fails = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"   ({detail})"))
    if not ok:
        fails.append(name)


def main():
    text = "[honeypot]\n# frozen lab setting\ninteractive_timeout = 900\nhostname = svr04\n\n[output_jsonlog]\nenabled = true\n"
    new = ci.set_cfg_keys(text, {"honeypot": {"hostname": "app02", "contents_path": "/x/honeyfs_acdf"},
                                 "ssh": {"version": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13"}})
    check("1 cfg: replaced, appended, new section; rest unchanged",
          "hostname = app02" in new and "svr04" not in new and "# frozen lab setting" in new
          and "interactive_timeout = 900" in new and "[output_jsonlog]\nenabled = true" in new
          and new.index("contents_path") < new.index("[output_jsonlog]")
          and new.rstrip().endswith("version = SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.13"), new)

    tmp = tempfile.mkdtemp(prefix="acdf_ci_")
    tp = os.path.join(tmp, "rootfs.tar")
    with tarfile.open(tp, "w") as tf:
        def add(name, data=None, mode=0o644, uid=0, gid=0, typ=tarfile.REGTYPE, link=""):
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.mode, ti.uid, ti.gid, ti.type, ti.linkname = 1761000000, mode, uid, gid, typ, link
            if data is not None:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            else:
                tf.addfile(ti)
        for d, m in [("etc", 0o755), ("etc/ssh", 0o755), ("etc/skel", 0o755), ("usr", 0o755), ("usr/lib", 0o755),
                     ("usr/bin", 0o755), ("opt", 0o755), ("var", 0o755), ("var/lib", 0o755),
                     ("var/lib/provision", 0o700), ("var/lib/provision/skel", 0o755),
                     ("var/lib/provision/skel/admin", 0o755), ("var/lib/provision/skel/admin/notes", 0o755),
                     ("var/lib/provision/skel/deploy", 0o755), ("root", 0o700),
                     ("home", 0o755), ("home/admin", 0o755), ("proc", 0o555), ("tmp", 0o1777)]:
            add(d, mode=m, typ=tarfile.DIRTYPE)
        add("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\n"
                          b"deploy:x:1001:1001::/home/deploy:/bin/bash\n")
        add("etc/shadow", b"root:*:20000:0:99999:7:::\n", mode=0o640, gid=42)
        add("usr/lib/os-release", b'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n')
        add("etc/os-release", typ=tarfile.SYMTYPE, link="../usr/lib/os-release", mode=0o777)
        add("etc/ssh/ssh_host_rsa_key", b"-----BEGIN RSA PRIVATE KEY-----\nX\n", mode=0o600)
        add("etc/ssh/ssh_host_rsa_key.pub", b"ssh-rsa AAAA\n")
        add("etc/skel/.bashrc", b"# bashrc\n")
        add("var/lib/provision/skel/admin/notes/todo.txt", b"TODO (ops)\n")
        add("var/lib/provision/skel/deploy/.env", b"DB_HOST=db01.internal\n")
        add("var/lib/provision/etc.tar", b"x" * 100, mode=0o600)
        add("usr/bin/bash", b"\x7fELF\x02\x01\x01\0" + b"\0" * 64, mode=0o755)
        add("usr/bin/rbash", typ=tarfile.LNKTYPE, link="usr/bin/bash", mode=0o755)
        add("bin", typ=tarfile.SYMTYPE, link="usr/bin", mode=0o777)
        add("home/admin/.bashrc", b"# image copy\n", uid=1000, gid=1000)
    root = ci.tar_to_tree(tp)
    f = lambda p: ci._find(root, p)
    sh = f("etc/shadow")
    check("2 owners, modes, symlinks, hard links, embedding",
          sh[ci.A_GID] == 42 and stat.S_IMODE(sh[ci.A_MODE]) == 0o640 and sh[ci.A_CONTENTS].startswith(b"root:")
          and f("etc/os-release")[ci.A_TYPE] == ci.T_LINK and f("etc/os-release")[ci.A_TARGET] == "/usr/lib/os-release"
          and f("bin")[ci.A_TARGET] == "usr/bin" and f("usr/bin/rbash")[ci.A_SIZE] == f("usr/bin/bash")[ci.A_SIZE]
          and f("etc/ssh/ssh_host_rsa_key")[ci.A_CONTENTS] == [] and f("etc/ssh/ssh_host_rsa_key.pub")[ci.A_CONTENTS]
          and f("usr/bin/bash")[ci.A_CONTENTS] == [] and f("proc") is None,
          [f("etc/os-release")[ci.A_TARGET], f("etc/ssh/ssh_host_rsa_key")[ci.A_CONTENTS]])

    old = ci._node("/", ci.T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, 1365163380,
                   contents=[ci._node("proc", ci.T_DIR, 0, 0, 0, stat.S_IFDIR | 0o555, 1365163392,
                                      contents=[ci._node("version", ci.T_FILE, 0, 0, 0, stat.S_IFREG | 0o444, 1365163392)]),
                             ci._node("dev", ci.T_DIR, 0, 0, 0, stat.S_IFDIR | 0o755, 1365163392)])
    ci.graft_old(root, old, mtime=1761500000)
    check("3 /proc and /dev from the old pickle, dated at boot",
          f("proc/version") is not None and f("proc")[ci.A_CTIME] == 1761500000
          and f("proc/version")[ci.A_CTIME] == 1761500000 and f("dev") is not None and root[ci.A_CTIME])

    users = ci.parse_passwd(ci.tar_read(tp, "etc/passwd").decode())
    ci.set_homes(root, tp, {u: users[u] for u in ("admin", "deploy")}, 1761500000)
    names = sorted(c[ci.A_NAME] for c in f("home")[ci.A_CONTENTS])
    todo = f("home/admin/notes/todo.txt")
    check("4 /home = decoy users with skel + honey files, 0700, owned by the user",
          names == ["admin", "deploy"] and todo and todo[ci.A_UID] == 1000 and todo[ci.A_CONTENTS] == b"TODO (ops)\n"
          and stat.S_IMODE(f("home/admin")[ci.A_MODE]) == 0o700 and f("home/deploy/.env")[ci.A_UID] == 1001
          and f("home/admin/.bashrc")[ci.A_CONTENTS] == b"# bashrc\n", names)

    pp = os.path.join(tmp, "fs.pickle")
    ci.write_pickle(root, pp)
    back = pickle.load(open(pp, "rb"))
    check("5 pickle round trip", ci.count(back) == ci.count(root) and ci.count(root) > 20, ci.count(root))

    from binascii import crc32
    names = ["test", "root", "t_bot_1", "oracle", "x" * 32]
    same = []
    for n in names:
        random.seed(crc32(n.encode("utf-8")))
        same.append(random.randint(1500, 10000) == ci.cowrie_uid(n))
    check("6 cowrie_uid = Cowrie's formula; test = 2668", all(same) and ci.cowrie_uid("test") == 2668,
          (same, ci.cowrie_uid("test")))

    udb = ("# comment\nroot:x:!root\nroot:x:*\ntest:x:*\nguest:x:!*\n*:x:somepass\n/^t_bot_[0-9]+$/:x:*\n"
           "oracle:x:/./\nbad name:x:*\nTest:x:*\ntest:x:other\nadmin:x:admin123\n")
    got = ci.parse_userdb(udb)
    check("7 userdb: literal names with an allowed password, in order", got == ["root", "test", "oracle", "admin"], got)

    base = "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\n"
    acc = ci.accounts_for(got, base)
    clash = False
    try:
        ci.accounts_for(["test"], base + f"other:x:{ci.cowrie_uid('test')}:1::/home/o:/bin/sh\n")
    except ValueError:
        clash = True
    check("8 accounts: image users skipped, Cowrie's uid, clash refused",
          [(x["user"], x["uid"], x["gid"]) for x in acc] == [("test", 2668, 2668), ("oracle", ci.cowrie_uid("oracle"),
                                                                                     ci.cowrie_uid("oracle"))]
          and clash, acc)

    lines = ci.account_lines(acc[0], 20390)
    root2 = ci.tar_to_tree(tp)
    users2 = ci.parse_passwd(base + lines["passwd"] + "\n")
    ci.set_homes(root2, tp, {u: users2[u] for u in ("admin", "test")}, 1761500000)
    h = ci._find(root2, "home/test")
    check("9 lines like acdf-login; pre-registered home 0700 with skel, owned by the account",
          lines == {"passwd": "test:x:2668:2668::/home/test:/bin/bash", "group": "test:x:2668:",
                    "shadow": "test:*:20390:0:99999:7:::", "gshadow": "test:!::"}
          and h is not None and h[ci.A_MODE] == stat.S_IFDIR | 0o700 and h[ci.A_UID] == 2668
          and ci._find(root2, "home/test/.bashrc")[ci.A_UID] == 2668, (lines, h[:6] if h else None))

    hosts = ci.docker_hosts("app02", "172.30.0.2", {"db01.internal": "172.30.0.250"}).decode()
    proc = ci._find(root, "proc")
    proc[ci.A_CONTENTS] += [ci._node("self", ci.T_LINK, 0, 0, 64, stat.S_IFLNK | 0o777, 0, target="/proc/2541"),
                            ci._node("1", ci.T_DIR, 0, 0, 0, stat.S_IFDIR | 0o555, 0)]
    ci.set_proc_file(root, "proc/self/status", b"Name:\tcat\nTgid:\t57\nPid:\t57\nPPid:\t0\nCapEff:\t0000000000000000\n")
    ci.set_proc_file(root, "proc/1/cgroup", b"0::/\n")
    ci.empty_dir(root, "var/lib/provision")
    st = f("proc/2541/status")
    check("10 hosts like Docker; /proc/self/status behind the link with its pid; cgroup; build dir empty",
          hosts.splitlines()[-2:] == ["172.30.0.250\tdb01.internal", "172.30.0.2\tapp02"] and hosts.endswith("app02\n")
          and hosts.startswith("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n")
          and st is not None and b"Pid:\t2541\n" in st[ci.A_CONTENTS] and b"Tgid:\t2541" in st[ci.A_CONTENTS]
          and f("proc/self")[ci.A_TYPE] == ci.T_LINK and f("proc/1/cgroup")[ci.A_CONTENTS] == b"0::/\n"
          and f("var/lib/provision")[ci.A_CONTENTS] == [] and f("opt")[ci.A_CONTENTS] == [],
          (hosts, st[ci.A_CONTENTS] if st else None))

    print(f"{10 - len(fails)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
