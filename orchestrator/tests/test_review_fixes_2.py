#!/usr/bin/env python3
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import handover as H

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SESSION = os.path.join(ROOT, "decoys", "ssh", "acdf-session")


def test_upload_keeps_its_directory():
    hs = H.HandoverState()
    hs.on_login("s", "1.2.3.4", "test")
    hs.on_file("s", {"eventid": "cowrie.session.file_upload", "filename": "/tmp/a.sh", "outfile": "/v/1"})
    hs.on_file("s", {"eventid": "cowrie.session.file_upload", "filename": "b.sh", "outfile": "/v/2"})
    hs.on_file("s", {"eventid": "cowrie.session.file_upload", "filename": "/etc/c", "outfile": "/v/3"})
    hs.on_file("s", {"eventid": "cowrie.session.file_upload", "filename": "../../tmp/d", "outfile": "/v/4"})
    files = hs.acc[("1.2.3.4", "test")]["files"]
    assert files == {"/tmp/a.sh": "/v/1", "/home/test/b.sh": "/v/2", "/tmp/d": "/v/4"}, files


def run_session(script, log):
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(SSH_TTY="/dev/pts/9", SSH_CLIENT="1.2.3.4 5 22", HOME=tempfile.gettempdir(), PS1="$ ",
                          PATH=os.path.dirname(log) + ":" + os.environ.get("PATH", ""))
        os.execv(script, [script])
    time.sleep(1.0)
    os.write(fd, b"echo marker-42\n")
    time.sleep(0.5)
    os.write(fd, b"exit\n")
    t0 = time.time()
    while time.time() - t0 < 5:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                if not os.read(fd, 4096):
                    break
            except OSError:
                break
    else:
        subprocess.run(["pkill", "-f", script])
        return None
    os.waitpid(pid, 0)
    return time.time() - t0


def test_interactive_logout_closes_and_keystrokes_are_logged():
    if not (shutil.which("script") and shutil.which("stdbuf")):
        print("    (skipped: script/stdbuf missing)")
        return
    d = tempfile.mkdtemp(prefix="acdf_audit_")
    log = os.path.join(d, "logger")
    with open(log, "w") as f:
        f.write(f'#!/bin/bash\ncase "$*" in *audit-ttyin*) cat >> {d}/keys.txt ;; esac\n')
    os.chmod(log, 0o755)
    took = run_session(SESSION, log)
    assert took is not None and took < 2, f"logout hung ({took})"
    time.sleep(0.5)
    with open(os.path.join(d, "keys.txt")) as f:
        assert "echo marker-42" in f.read()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  PASS {t.__name__}")
    print(f"[+] {len(tests)} tests passed")
