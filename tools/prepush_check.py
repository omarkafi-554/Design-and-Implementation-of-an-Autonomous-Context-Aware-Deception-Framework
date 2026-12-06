#!/usr/bin/env python3
import os, re, subprocess, sys

FAIL_PATHS = [
    (r"(^|/)\.venv/", "Python virtual environment"),
    (r"(^|/)venv/", "Python virtual environment"),
    (r"(^|/)__pycache__/", "Python cache"),
    (r"^data/external/", "external datasets (COW160x4, KYPO): link them, do not upload"),
    (r"^decoys/identity/build/", "decoy root file system export (contains the honeypot's SSH host keys)"),
    (r"(^|/)rootfs\.tar$", "decoy root file system export"),
    (r"\.pickle$", "Cowrie file-system pickle"),
    (r"(^|/)evidence/", "evidence collected from decoys"),
    (r"\.(db|sqlite|sqlite3)$", "runtime database"),
    (r"(^|/)ssh_host_[a-z0-9]+_key$", "SSH host private key"),
    (r"\.(pem|key)$", "private key file"),
    (r"(^|/)id_(rsa|ecdsa|ed25519)$", "SSH private key"),
    (r"(^|/)cowrie\.cfg$", "live Cowrie configuration (keep it local; the frozen hash is enough)"),
]
KEY_RE = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n[A-Za-z0-9+/=]{40,}")
OPENSSH_RE = re.compile(rb"b3BlbnNzaC1" rb"rZXktdjE")
MB = 1024 * 1024

def staged():
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
                         capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]

def main():
    try:
        files = staged()
    except Exception as e:
        print("[-] not a git repository or git failed:", e); return 1
    if not files:
        print("[-] nothing is staged. Run `git add -A` first."); return 1
    fails, warns, total = [], [], 0
    for p in files:
        for pat, why in FAIL_PATHS:
            if re.search(pat, p):
                fails.append(f"{p}  ->  {why}")
                break
        if not os.path.isfile(p):
            continue
        size = os.path.getsize(p); total += size
        if size > 50 * MB:
            fails.append(f"{p}  ->  {size/MB:.1f} MB (too large)")
        elif size > 10 * MB:
            warns.append(f"{p}  ->  {size/MB:.1f} MB (large; is it needed?)")
        if re.search(r"(^|/)\.env$", p) and not p.startswith("decoys/"):
            warns.append(f"{p}  ->  .env outside decoys/ (check it holds no real secret)")
        if size <= 20 * MB:
            with open(p, "rb") as f:
                b = f.read()
            if KEY_RE.search(b) or OPENSSH_RE.search(b):
                fails.append(f"{p}  ->  contains a real private key")
    print(f"[i] staged files: {len(files)}, total {total/MB:.1f} MB")
    for w in warns: print("[!] WARN ", w)
    for f in fails: print("[x] FAIL ", f)
    if fails:
        print("\n[-] NOT OK. Unstage these files: git restore --staged <path>  (and add them to .gitignore)")
        return 1
    print("\n[+] OK: no keys, no forbidden paths, no oversized files.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
