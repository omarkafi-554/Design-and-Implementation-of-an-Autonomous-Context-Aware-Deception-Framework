#!/usr/bin/env python3
"""build_identity.py - ONE host identity for Cowrie and the SSH decoy (GP1 Week 3b-2; accounts: Week 4b;
red-team fixes: Week 9b).

Problem: after escalation the attacker's next SSH connection to the same address reaches the SSH
decoy instead of Cowrie. Anything that differs between the two (host key, version string,
pre-login banner, OS, kernel, host name, users, files) tells the attacker that something changed.
This script makes both show the same host. Run from ~/deception-framework:

    python3 decoys/identity/build_identity.py --stage images    # Docker work, no sudo
    python3 decoys/identity/build_identity.py --stage cowrie    # writes Cowrie files, no sudo
    sudo systemctl restart cowrie
    python3 decoys/identity/test_identity.py

--stage images
  1  host facts: release (/etc/os-release), kernel (uname -r / -v / -m), /proc/version
  2  pins ubuntu:<host release> by digest -> decoys/BASE_IMAGE_HOSTREL.txt
  3  builds acdf/ssh:0.5 (generic) from decoys/ssh (needs a temporary egress rule for docker0: the
     lab firewall blocks all container traffic to the internet; see the Week 9b runbook)
  4  builds acdf/ssh:0.5-id = 0.5 + Cowrie's SSH host keys (rsa, ecdsa, ed25519) + the release's own
     MOTD + the accounts Cowrie accepts (userdb.txt, Week 4b): each with the uid Cowrie gives it
     (cowrie_identity.cowrie_uid), the same passwd/group lines and a home directory
     + a fresh snapshot of /etc and /root
  5  starts it once (hardened, 127.0.0.1 only) to read the real version string and `ssh -V`,
     and (Week 9b) /proc/1/cgroup and /proc/self/status as a normal user sees them
  6  exports its file system (decoys/identity/build/rootfs.tar) for the Cowrie stage
  7  writes decoys/identity/identity.json (the single source of truth for the identity)
     + decoys/identity/build/resolv.conf = the host's own resolver file (Week 9b): decoy_manager
     mounts it in every SSH decoy and Cowrie shows the same file
--stage cowrie
  8  new Cowrie file system pickle from rootfs.tar (+ /proc, /dev, /sys of the old pickle,
     /home = the decoy's users and the pre-registered accounts) -> <cowrie>/var/lib/cowrie/fs_acdf.pickle
  9  new honeyfs <cowrie>/honeyfs_acdf: passwd, group, EMPTY issue.net (= no pre-login banner),
     /proc/version, cpuinfo, meminfo of the host
     Week 9b: /etc/hosts and /etc/resolv.conf exactly as the SSH decoy shows them, /proc/1/cgroup,
     /proc/self/status, an empty /var/lib/provision (root only in the decoy)
 10  backs up etc/cowrie.cfg (~/backups/cowrie_identity_<time>/) and sets: host name, kernel
     strings, `ssh -V` string, SSH version string, ciphers / MACs / compression of OpenSSH, the
     new honeyfs and pickle. Nothing else in the file changes; the old honeyfs and pickle stay.
Rollback: copy the backed-up cowrie.cfg back and `sudo systemctl restart cowrie`.
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import cowrie_identity as ci

IDENT_PATH = os.path.join(HERE, "identity.json")
BUILD = os.path.join(HERE, "build")
ROOTFS = os.path.join(BUILD, "rootfs.tar")
RESOLV = os.path.join(BUILD, "resolv.conf")
PROV = "/var/lib/provision"
BASE_PIN = os.path.join(ROOT, "decoys", "BASE_IMAGE_HOSTREL.txt")
IMG_GENERIC, IMG_ID = "acdf/ssh:0.5", "acdf/ssh:0.5-id"
KEY_TYPES = ("rsa", "ecdsa", "ed25519")
DECOY_USERS = ("admin", "deploy")
CIPHERS = "aes128-ctr,aes192-ctr,aes256-ctr"
MACS = "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
COMPRESSION = "none,zlib@openssh.com"
TMPFS = ["--tmpfs", "/etc:rw,nosuid,nodev,noexec,size=16m", "--tmpfs", "/root:rw,nosuid,nodev,noexec,size=16m",
         "--tmpfs", "/run:rw,nosuid,nodev,size=8m", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
         "--tmpfs", "/home:rw,noexec,nosuid,nodev,size=32m"]
CAPS = ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "NET_BIND_SERVICE", "KILL", "AUDIT_WRITE"]
HARDEN = (["--read-only", "--cap-drop", "ALL"] + sum((["--cap-add", c] for c in CAPS), [])
          + ["--security-opt", "no-new-privileges", "--memory", "256m", "--cpus", "0.5", "--pids-limit", "128"]
          + TMPFS + ["--label", "acdf=1", "--label", "acdf.test=1"])


def say(msg):
    print(msg, flush=True)


def sh(*cmd, inp=None, check=True, capture=True):
    p = subprocess.run(cmd, input=inp, text=True, capture_output=capture)
    if check and p.returncode != 0:
        raise SystemExit(f"[-] {' '.join(cmd)} failed:\n{(p.stderr or '')[-2000:]}")
    return p.stdout or ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fingerprint(pub_line):
    blob = base64.b64decode(pub_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def host_facts():
    osr = dict(l.rstrip("\n").split("=", 1) for l in open("/etc/os-release") if "=" in l)
    osr = {k: v.strip('"') for k, v in osr.items()}
    if osr.get("ID") != "ubuntu":
        raise SystemExit(f"[-] host is {osr.get('ID')}, this script expects an Ubuntu host")
    u = os.uname()
    return {"release": osr["VERSION_ID"], "host_pretty_name": osr.get("PRETTY_NAME", ""),
            "kernel_release": u.release, "kernel_version": u.version, "machine": u.machine,
            "proc_version": open("/proc/version").read()}


def cowrie_keys(cowrie_dir):
    cp = ci.load_config(cowrie_dir)
    keys = {}
    for kt in KEY_TYPES:
        priv = ci.cfg_path(cp, cowrie_dir, "ssh", f"{kt}_private_key", f"var/lib/cowrie/ssh_host_{kt}_key")
        pub = ci.cfg_path(cp, cowrie_dir, "ssh", f"{kt}_public_key", f"var/lib/cowrie/ssh_host_{kt}_key.pub")
        for p in (priv, pub):
            if not os.access(p, os.R_OK):
                raise SystemExit(f"[-] cannot read Cowrie key {p} (is --cowrie-dir right? does Cowrie run as you?)")
        keys[kt] = {"private": priv, "public": pub, "pub_line": open(pub).read().strip()}
    return keys


def wait_banner(port, timeout=15):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as s:
                s.settimeout(1.0)
                line = s.recv(256).decode(errors="replace").strip()
                if line.startswith("SSH-"):
                    return line
        except OSError:
            pass
        time.sleep(0.2)
    return None


def userdb_info(cowrie_dir):
    """(path, sha256 or None, literal login names) of the userdb.txt Cowrie uses."""
    cd = os.path.abspath(cowrie_dir)
    cp = ci.load_config(cd)
    path = os.path.join(ci.cfg_path(cp, cd, "honeypot", "etc_path", "etc"), "userdb.txt")
    if not os.path.exists(path):
        return path, None, []
    data = open(path, "rb").read()
    return path, hashlib.sha256(data).hexdigest(), ci.parse_userdb(data.decode("ascii", "replace"))


def stage_images(a):
    facts = host_facts()
    say(f"[1] host: Ubuntu {facts['release']}, kernel {facts['kernel_release']} {facts['kernel_version']}")
    keys = cowrie_keys(a.cowrie_dir)
    say("[1] Cowrie host keys: " + ", ".join(f"{k} {fingerprint(v['pub_line'])}" for k, v in keys.items()))

    tag = f"ubuntu:{facts['release']}"
    say(f"[2] pulling {tag} and pinning it by digest")
    sh("docker", "pull", "-q", tag)
    digest = sh("docker", "image", "inspect", tag, "--format", "{{index .RepoDigests 0}}").strip()
    if "@sha256:" not in digest:
        raise SystemExit(f"[-] no digest for {tag}: {digest}")
    with open(BASE_PIN, "w") as f:
        f.write(digest + "\n")
    say(f"    {digest}  -> {os.path.relpath(BASE_PIN, ROOT)}")

    say(f"[3] building {IMG_GENERIC}")
    subprocess.run(["docker", "build", "--build-arg", f"BASE={digest}", "-t", IMG_GENERIC,
                    os.path.join(ROOT, "decoys", "ssh")], check=True)

    def cat(path):
        return sh("docker", "run", "--rm", "--entrypoint", "cat", IMG_GENERIC, path)
    osr = dict(l.split("=", 1) for l in cat("/etc/os-release").splitlines() if "=" in l)
    pretty = osr["PRETTY_NAME"].strip('"')
    if osr.get("VERSION_ID", "").strip('"') != facts["release"]:
        raise SystemExit(f"[-] image release {osr.get('VERSION_ID')} != host release {facts['release']}")
    motd = cat(f"{PROV}/motd.build")
    if not motd.startswith("Welcome to"):
        say("    (no MOTD from update-motd.d; using the standard Ubuntu header)")
        motd = (f"Welcome to {pretty} (GNU/Linux {facts['kernel_release']} {facts['machine']})\n\n"
                " * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n"
                " * Support:        https://ubuntu.com/pro\n")
    if facts["kernel_release"] not in motd.splitlines()[0]:
        raise SystemExit(f"[-] MOTD header does not name the running kernel: {motd.splitlines()[0]}")
    sudo_version = cat(f"{PROV}/sudo_version").strip()
    say(f"    image: {pretty}; sudo {sudo_version}; MOTD: {motd.splitlines()[0]}")

    udb_path, udb_sha, names = userdb_info(a.cowrie_dir)
    if a.accounts is not None:
        chosen = [n.strip() for n in a.accounts.split(",") if n.strip()]
        bad = [n for n in chosen if not ci.LOGIN_RE.match(n)]
        if bad:
            raise SystemExit(f"[-] invalid account names: {bad}")
        unknown = [n for n in chosen if n not in names]
        if unknown:
            say(f"    note: {unknown} not accepted by userdb.txt as literal names (pre-registered anyway)")
        skipped = [n for n in names if n not in chosen]
        if skipped:
            say(f"    not pre-registered (handled at login by the Cowrie patch): {len(skipped)} names, "
                f"e.g. {', '.join(skipped[:6])}")
        names = chosen
    if udb_sha is None:
        say(f"    (no {udb_path}: Cowrie uses its built-in defaults; only root, admin, deploy are pre-registered,"
            " other logins are handled by the Cowrie patch)")
    try:
        accounts = ci.accounts_for(names, cat("/etc/passwd"))
    except ValueError as e:
        raise SystemExit(f"[-] {e}: change the login name in userdb.txt")
    say(f"    accounts from {udb_path}: " + (", ".join(f"{x['user']}={x['uid']}" for x in accounts) or "none"))

    say(f"[4] building {IMG_ID} with Cowrie's host keys and the accounts")
    acct_text = "\n".join(f"{x['user']}:{x['uid']}" for x in accounts)
    ident_inputs = hashlib.sha256(("\n".join(keys[k]["pub_line"] for k in KEY_TYPES) + motd + a.hostname
                                   + acct_text).encode()).hexdigest()
    days = int(time.time() // 86400)
    ctx = tempfile.mkdtemp(prefix="acdf_id_")
    try:
        os.chmod(ctx, 0o700)
        for kt, v in keys.items():
            shutil.copyfile(v["private"], os.path.join(ctx, f"ssh_host_{kt}_key"))
            shutil.copyfile(v["public"], os.path.join(ctx, f"ssh_host_{kt}_key.pub"))
        with open(os.path.join(ctx, "motd"), "w") as f:
            f.write(motd)
        for kind in ("passwd", "group", "shadow", "gshadow"):
            with open(os.path.join(ctx, f"acct.{kind}"), "w") as f:
                f.write("".join(ci.account_lines(x, days)[kind] + "\n" for x in accounts))
        with open(os.path.join(ctx, "acct.list"), "w") as f:
            f.write("".join(x["user"] + "\n" for x in accounts))
        names = " ".join(f"ssh_host_{k}_key ssh_host_{k}_key.pub" for k in KEY_TYPES)
        with open(os.path.join(ctx, "Dockerfile"), "w") as f:
            f.write(f"""FROM {IMG_GENERIC}
COPY {names} motd acct.passwd acct.group acct.shadow acct.gshadow acct.list {PROV}/id/
RUN cd {PROV}/id \\
 && for k in {' '.join(KEY_TYPES)}; do \\
        install -o root -g root -m 0600 ssh_host_${{k}}_key /etc/ssh/ssh_host_${{k}}_key; \\
        install -o root -g root -m 0644 ssh_host_${{k}}_key.pub /etc/ssh/ssh_host_${{k}}_key.pub; \\
    done \\
 && install -o root -g root -m 0644 motd /etc/motd \\
 && cat acct.passwd >> /etc/passwd && cat acct.group >> /etc/group \\
 && cat acct.shadow >> /etc/shadow && cat acct.gshadow >> /etc/gshadow \\
 && install -o root -g root -m 0644 acct.list {PROV}/accounts \\
 && cd / && rm -rf {PROV}/id \\
 && tar --numeric-owner -cpf {PROV}/etc.tar -C / \\
        --exclude=etc/hostname --exclude=etc/hosts --exclude=etc/resolv.conf etc root
LABEL acdf.version="0.5-id" acdf.identity="{ident_inputs}"
""")
        subprocess.run(["docker", "build", "-t", IMG_ID, ctx], check=True)
    finally:
        shutil.rmtree(ctx, ignore_errors=True)

    say("[5] starting it once to read the version string")
    name = "acdf-identity-probe"
    sh("docker", "rm", "-f", name, check=False)
    try:
        sh("docker", "run", "-d", "--name", name, "--hostname", a.hostname, "-p", "127.0.0.1:2299:22",
           *HARDEN, IMG_ID)
        banner = wait_banner(2299)
        if not banner:
            raise SystemExit("[-] decoy did not answer:\n" + sh("docker", "logs", name, check=False)[-1500:])
        p = subprocess.run(["docker", "exec", name, "ssh", "-V"], capture_output=True, text=True)
        ssh_v = (p.stderr or p.stdout).strip()
        uname_in = sh("docker", "exec", name, "uname", "-r").strip()
        ps_text = sh("docker", "exec", name, "ps", "-eo",
                     "user:20,pid,%cpu,%mem,vsz,rss,tty,stat,stime,time,args", "--no-headers")
        proc_files = {"proc/1/cgroup": sh("docker", "exec", "-u", "admin", name, "cat", "/proc/1/cgroup"),
                      "proc/self/status": sh("docker", "exec", "-u", "admin", name, "cat", "/proc/self/status")}
    finally:
        sh("docker", "rm", "-f", name, check=False)
    if uname_in != facts["kernel_release"]:
        raise SystemExit(f"[-] kernel inside the container {uname_in} != host {facts['kernel_release']}")
    say(f"    version string: {banner}\n    ssh -V: {ssh_v}")

    say("[6] exporting the decoy file system for Cowrie")
    os.makedirs(BUILD, exist_ok=True)
    sh("docker", "rm", "-f", "acdf-identity-export", check=False)
    sh("docker", "create", "--name", "acdf-identity-export", IMG_ID)
    try:
        sh("docker", "export", "-o", ROOTFS, "acdf-identity-export")
    finally:
        sh("docker", "rm", "-f", "acdf-identity-export", check=False)
    os.chmod(ROOTFS, 0o600)
    with open(RESOLV, "wb") as f:
        f.write(open("/etc/resolv.conf", "rb").read())
    os.chmod(RESOLV, 0o644)
    say(f"    + {os.path.relpath(RESOLV, ROOT)} (the host's /etc/resolv.conf, mounted in every SSH decoy)")

    img = json.loads(sh("docker", "image", "inspect", IMG_ID))[0]
    ident = {
        "hostname": a.hostname, "release": facts["release"], "pretty_name": pretty,
        "kernel_release": facts["kernel_release"], "kernel_version": facts["kernel_version"],
        "machine": facts["machine"], "ssh_banner": banner, "ssh_version": ssh_v,
        "sudo_version": sudo_version, "motd": motd, "ps_rows": ci.ps_rows(ps_text),
        "host_key_fingerprints": {k: fingerprint(v["pub_line"]) for k, v in keys.items()},
        "image": IMG_ID, "image_id": img["Id"], "base_image": digest, "identity_inputs_sha256": ident_inputs,
        "cowrie_dir": os.path.abspath(a.cowrie_dir), "rootfs_sha256": sha256_file(ROOTFS),
        "accounts": accounts, "userdb": udb_path, "userdb_sha256": udb_sha,
        "proc_files": proc_files, "resolv_conf": RESOLV, "provision_dir": PROV,
        "built_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }
    with open(IDENT_PATH, "w") as f:
        json.dump(ident, f, indent=1)
    say(f"[7] {os.path.relpath(IDENT_PATH, ROOT)} written ({IMG_ID} {img['Id'][:19]})")
    say("next: python3 decoys/identity/build_identity.py --stage cowrie")


def stage_cowrie(a):
    if not os.path.exists(IDENT_PATH) or not os.path.exists(ROOTFS):
        raise SystemExit("[-] run --stage images first")
    ident = json.load(open(IDENT_PATH))
    if sha256_file(ROOTFS) != ident["rootfs_sha256"]:
        raise SystemExit("[-] rootfs.tar does not match identity.json; run --stage images again")
    cd = os.path.abspath(a.cowrie_dir)
    cfg = os.path.join(cd, "etc", "cowrie.cfg")
    cp = ci.load_config(cd)
    state = ci.cfg_path(cp, cd, "honeypot", "state_path", "var/lib/cowrie")
    old_pickle = ci.cfg_path(cp, cd, "shell", "filesystem", "src/cowrie/data/fs.pickle")
    new_pickle = os.path.join(state, "fs_acdf.pickle")
    honeyfs = os.path.join(cd, "honeyfs_acdf")
    facts = host_facts()
    if facts["kernel_release"] != ident["kernel_release"] or facts["kernel_version"] != ident["kernel_version"]:
        raise SystemExit("[-] the host kernel changed since --stage images (reboot after an update?); "
                         "run --stage images again")
    if userdb_info(cd)[1] != ident.get("userdb_sha256"):
        raise SystemExit("[-] userdb.txt changed since --stage images (accounts); run --stage images again")

    say(f"[8] Cowrie file system from the decoy (old pickle: {os.path.relpath(old_pickle, cd)})")
    old_root = ci.load_pickle(old_pickle)
    root = ci.tar_to_tree(ROOTFS)
    btime = next(int(l.split()[1]) for l in open("/proc/stat") if l.startswith("btime"))
    ci.graft_old(root, old_root, mtime=btime)
    passwd = ci.tar_read(ROOTFS, "etc/passwd").decode()
    users = ci.parse_passwd(passwd)
    homes = list(DECOY_USERS) + [x["user"] for x in ident.get("accounts", [])]
    missing = [u for u in homes if u not in users]
    if missing:
        raise SystemExit(f"[-] users missing in the decoy's /etc/passwd: {missing}")
    if not ident.get("proc_files"):
        raise SystemExit("[-] identity.json is from before Week 9b; run --stage images again")
    now = int(time.time())
    ci.set_homes(root, ROOTFS, {u: users[u] for u in homes}, now)
    say(f"    /home: {', '.join(homes)}")
    ci.set_file(root, "etc/hostname", (ident["hostname"] + "\n").encode(), now)
    ci.set_file(root, "etc/hosts", ci.docker_hosts(ident["hostname"], ci.DECOY_ADDR,
                                                   {"db01.internal": ci.SHARED_SQL_ADDR}), now)
    if os.path.exists(RESOLV):
        ci.set_file(root, "etc/resolv.conf", open(RESOLV, "rb").read(), now)
    for rel, text in ident.get("proc_files", {}).items():
        ci.set_proc_file(root, rel, text.encode(), now)
    ci.empty_dir(root, ident.get("provision_dir", PROV).strip("/"))
    host_proc = {"proc/version": facts["proc_version"].encode(),
                 "proc/cpuinfo": open("/proc/cpuinfo", "rb").read(),
                 "proc/meminfo": open("/proc/meminfo", "rb").read()}
    for p, data in host_proc.items():
        ci.set_file(root, p, data, now, mode=0o444)
    ci.write_pickle(root, new_pickle)
    say(f"    {ci.count(root)} entries -> {os.path.relpath(new_pickle, cd)}")
    new_ps = os.path.join(state, "cmdoutput_acdf.json")
    with open(new_ps, "w") as f:
        json.dump({"command": {"ps": ident.get("ps_rows", [])}}, f, indent=1)
    os.chmod(new_ps, 0o644)
    say(f"    ps: {len(ident.get('ps_rows', []))} resting processes of the decoy -> {os.path.relpath(new_ps, cd)}")

    say(f"[9] honeyfs {os.path.relpath(honeyfs, cd)}")
    if os.path.isdir(honeyfs):
        shutil.rmtree(honeyfs)
    files = {"etc/passwd": passwd.encode(), "etc/group": ci.tar_read(ROOTFS, "etc/group"),
             "etc/issue.net": b"", **host_proc}
    for rel, data in files.items():
        p = os.path.join(honeyfs, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, 0o644)
    for d, _, _ in os.walk(honeyfs):
        os.chmod(d, 0o755)
    say("    " + ", ".join(sorted(files)) + "  (issue.net empty: no pre-login banner)")

    say("[10] cowrie.cfg")
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    bdir = os.path.join(os.path.expanduser("~"), "backups", f"cowrie_identity_{stamp}")
    os.makedirs(bdir, exist_ok=True)
    old_text = open(cfg).read() if os.path.exists(cfg) else ""
    if old_text:
        shutil.copy2(cfg, os.path.join(bdir, "cowrie.cfg"))
    updates = {
        "honeypot": {"hostname": ident["hostname"], "contents_path": honeyfs},
        "shell": {"filesystem": new_pickle, "processes": new_ps, "kernel_version": ident["kernel_release"],
                  "kernel_build_string": ident["kernel_version"], "hardware_platform": ident["machine"],
                  "operating_system": "GNU/Linux", "ssh_version": ident["ssh_version"]},
        "ssh": {"version": ident["ssh_banner"], "ciphers": CIPHERS, "macs": MACS, "compression": COMPRESSION},
    }
    new_text = ci.set_cfg_keys(old_text, updates)
    with open(cfg, "w") as f:
        f.write(new_text)
    rep = {"time": stamp, "cowrie_cfg": cfg, "backup_dir": bdir,
           "cfg_sha256_before": hashlib.sha256(old_text.encode()).hexdigest() if old_text else None,
           "cfg_sha256_after": hashlib.sha256(new_text.encode()).hexdigest(),
           "pickle": new_pickle, "pickle_sha256": sha256_file(new_pickle), "pickle_entries": ci.count(root),
           "old_pickle": old_pickle, "honeyfs": honeyfs, "updates": updates, "identity": IDENT_PATH}
    with open(os.path.join(bdir, "identity_change.json"), "w") as f:
        json.dump(rep, f, indent=1)
    with open(os.path.join(HERE, "cowrie_change_last.json"), "w") as f:
        json.dump(rep, f, indent=1)
    for sec, kv in updates.items():
        for k, v in kv.items():
            say(f"    [{sec}] {k} = {v}")
    say(f"    backup: {bdir}  (rollback: cp {bdir}/cowrie.cfg {cfg})")
    say("next: sudo systemctl restart cowrie && python3 decoys/identity/test_identity.py")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", choices=["images", "cowrie"], required=True)
    ap.add_argument("--cowrie-dir", default=os.path.expanduser("~/cowrie"))
    ap.add_argument("--hostname", default="app02", help="host name of the defended host (Cowrie and all decoys)")
    ap.add_argument("--accounts", help="comma-separated accounts to pre-register on both sides (default: every "
                    "literal name in userdb.txt). Lab accounts (p1, bot_sleep, ...) should not appear in /home.")
    a = ap.parse_args()
    (stage_images if a.stage == "images" else stage_cowrie)(a)


if __name__ == "__main__":
    main()
