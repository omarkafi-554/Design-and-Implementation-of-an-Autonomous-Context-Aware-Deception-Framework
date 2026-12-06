#!/usr/bin/env python3
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "orchestrator"))
from decoy_manager import DecoyManager

CAPTURE = {"df": "df -h", "mount": "mount", "dmesg": "dmesg", "locale": "locale", "lscpu": "lscpu",
           "nproc": "nproc", "ip": "ip a", "ss": "ss -tlnp"}
USER = "admin"


def main():
    out_dir = os.path.join(HERE, "txtcmds")
    os.makedirs(out_dir, exist_ok=True)
    dm = DecoyManager(out=lambda *_: None, evidence_dir=os.path.join("/tmp", "acdf_capture_evidence"))
    info = dm.deploy("ssh")
    cont = dm.client.containers.get(info["container_id"])
    try:
        for name, cmd in CAPTURE.items():
            rc, where = cont.exec_run(["sh", "-c", f"command -v {name}"], user=USER)
            if rc != 0:
                print(f"    {name:7} not in the decoy: no txtcmd (Cowrie: command not found)")
                if os.path.exists(os.path.join(out_dir, name)):
                    os.remove(os.path.join(out_dir, name))
                continue
            rc, data = cont.exec_run(["sh", "-c", f"{cmd} 2>&1"], user=USER)
            with open(os.path.join(out_dir, name), "wb") as f:
                f.write(data)
            print(f"    {name:7} <- `{cmd}` ({len(data)} bytes, exit {rc})")
    finally:
        dm.retire(info["decoy_id"])
    subprocess.run(["sha256sum"] + sorted(os.listdir(out_dir)), cwd=out_dir)
    print(f"[+] txtcmds in {out_dir}; next: python3 decoys/identity/cowrie_patch.py --apply")


if __name__ == "__main__":
    main()
