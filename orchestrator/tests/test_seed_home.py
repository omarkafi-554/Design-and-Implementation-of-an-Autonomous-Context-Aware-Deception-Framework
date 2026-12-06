#!/usr/bin/env python3
import os
import pwd
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import decoy_manager as D

ME = pwd.getpwuid(os.getuid()).pw_name
HOME = "/root" if ME == "root" else f"/home/{ME}"


class FakeCont:
    labels = {"acdf.svc": "ssh"}
    id = "fake-container"

    def __init__(self, root):
        self.root, self.calls, self.users = root, [], set()

    def exec_run(self, cmd, user=None):
        self.calls.append(cmd)
        if cmd[0] == "/usr/local/sbin/provision-user":
            assert user == "0", user
            return 0, b"ok"
        self.users.add(user)
        cmd = [self.root + c if c.startswith(("/home/", "/tmp/", "/root/")) else c for c in cmd]
        p = subprocess.run(cmd, capture_output=True)
        return p.returncode, p.stdout + p.stderr


def make(root):
    dm = D.DecoyManager(client=object(), out=lambda *_: None)
    cont = FakeCont(root)
    dm._container = lambda did: cont
    D.crypt_sha512 = lambda pw: "$6$x$y"
    return dm, cont


def test_history_appends_only_new_lines_and_files_land_with_mode():
    root = tempfile.mkdtemp()
    os.makedirs(root + HOME)
    os.makedirs(root + "/tmp")
    dm, cont = make(root)
    src = os.path.join(root, "payload.bin")
    data = os.urandom(200_000)
    open(src, "wb").write(data)
    login = {"user": ME, "password": "p", "keys": ["ssh-rsa AAAA k"], "history": ["ls", "id"],
             "files": [{"path": "/tmp/payload.bin", "src": src}, {"path": "/etc/evil", "src": src}]}
    r = dm.prepare_account("ssh-1", login)
    assert (r["keys"], r["history"], r["files"], r["skipped"]) == (1, 2, 1, ["/etc/evil"]), r
    login2 = dict(login, history=["ls", "id", "w"])
    r2 = dm.prepare_account("ssh-1", login2)
    assert (r2["keys"], r2["history"], r2["files"]) == (0, 1, 0), r2
    hist = open(root + f"{HOME}/.bash_history").read()
    assert hist == "ls\nid\nw\n", hist
    assert open(root + "/tmp/payload.bin", "rb").read() == data
    assert stat.S_IMODE(os.stat(root + "/tmp/payload.bin").st_mode) == 0o644
    assert stat.S_IMODE(os.stat(root + f"{HOME}/.bash_history").st_mode) == 0o600
    me_ids = f"{os.getuid()}:{os.getgid()}"
    assert cont.users == {me_ids, "0"}, cont.users
    root_calls = [c for c in cont.calls if c[:2] == ["getent", "passwd"]]
    assert len(root_calls) == 1, root_calls
    logins = [c for c in cont.calls if c[0] == "/usr/local/sbin/provision-user"]
    assert not any("ssh-rsa AAAA k" in c for c in logins)
    ak = root + f"{HOME}/.ssh/authorized_keys"
    assert open(ak).read() == "ssh-rsa AAAA k\n"
    assert stat.S_IMODE(os.stat(ak).st_mode) == 0o644


def test_big_files_and_missing_sources_are_skipped():
    root = tempfile.mkdtemp()
    os.makedirs(root + "/tmp")
    dm, cont = make(root)
    big = os.path.join(root, "big")
    with open(big, "wb") as f:
        f.truncate(D.SEED_MAX_FILE + 1)
    r = dm.seed_home("ssh-2", "root", [], [{"path": "/tmp/big", "src": big}, {"path": "/tmp/x", "src": "/nope"}])
    assert r["files"] == 0 and r["skipped"] == ["/tmp/big", "/tmp/x"], r


def test_retire_forgets_the_seed_state():
    dm, _ = make(tempfile.mkdtemp())
    dm._seeded[("ssh-9", "root")] = {"hist": 3, "keys": set(), "files": set()}
    dm._container = lambda did: None
    dm.db = None
    dm.retire("ssh-9")
    assert ("ssh-9", "root") not in dm._seeded


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
