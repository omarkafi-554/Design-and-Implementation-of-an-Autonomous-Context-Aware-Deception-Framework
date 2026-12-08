#!/usr/bin/env python3
import base64
import hashlib
import inspect
import io
import json
import os
import posixpath
import random
import socket
import subprocess
import tarfile
import time
import uuid
import zlib

import docker
from docker.errors import DockerException, NotFound

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
NETWORK, SUBNET_PREFIX = "decoynet", "172.30.0."
DNS = ["192.0.2.1"]
MEM = "256m"
NANO_CPUS = 500_000_000
TMP = "rw,noexec,nosuid,nodev"
IDENTITY_PATH = os.path.join(ROOT, "decoys", "identity", "identity.json")
RESOLV_PATH = os.path.join(ROOT, "decoys", "identity", "build", "resolv.conf")
LOGIN_HELPER = "/usr/local/sbin/provision-user"


def load_identity(path=IDENTITY_PATH):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


IDENTITY = load_identity()
HOSTNAME = IDENTITY.get("hostname", "app02")

CATALOG = {
    "ssh": {"image": IDENTITY.get("image", "acdf/ssh:0.5-id"), "port": 22, "pids": 128, "hostname": HOSTNAME,
            "caps": ["CHOWN", "SETUID", "SETGID", "SYS_CHROOT", "NET_BIND_SERVICE", "KILL",
                     "AUDIT_WRITE"],
            "tmpfs": {"/etc": TMP + ",size=16m", "/root": TMP + ",size=16m",
                      "/run": "rw,nosuid,nodev,size=8m", "/tmp": TMP + ",size=32m",
                      "/home": TMP + ",size=32m", "/var/spool/cron": TMP + ",size=1m"},
            "env": {},
            "evidence": [("admin", "/home/admin"), ("deploy", "/home/deploy"), ("0", "/root"), ("0", "/tmp"),
                         ("0", "/var/spool/cron")]},
    "web": {"image": "acdf/web:0.1", "port": 8080, "pids": 64, "hostname": HOSTNAME, "caps": [],
            "tmpfs": {"/tmp": TMP + ",size=32m"}, "env": {"DECOY_ORG": "ACME Corp"},
            "evidence": []},
    "sql": {"image": "acdf/sql:0.1", "port": 3306, "pids": 64, "hostname": HOSTNAME, "caps": [],
            "tmpfs": {"/tmp": TMP + ",size=96m"}, "env": {},
            "evidence": []},
}
LOGIN_RE = __import__("re").compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
DEFAULT_SHARED = {"sql": {"port": 3306, "addr": "172.30.0.250"},
                  "web": {"port": 8080, "addr": "172.30.0.251"}}
SHARED_READY_S = 30.0
SEED_MAX_FILE = 1 << 20
SEED_CHUNK = 65536


def cowrie_uid(name):
    return random.Random(zlib.crc32(name.encode("utf-8"))).randint(1500, 10000)


def crypt_sha512(password):
    p = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=password + "\n",
                       capture_output=True, text=True)
    if p.returncode != 0 or not p.stdout.startswith("$6$"):
        raise DecoyError(f"openssl passwd failed: {p.stderr.strip()}")
    return p.stdout.strip()


class DecoyError(RuntimeError):
    pass


def _call(fn, *args, **kw):
    params = inspect.signature(fn).parameters
    if not any(p.kind == p.VAR_KEYWORD for p in params.values()):
        kw = {k: v for k, v in kw.items() if k in params}
    return fn(*args, **kw)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class DecoyManager:
    def __init__(self, db=None, client=None, network=NETWORK, ready_timeout=5.0,
                 evidence_dir=os.path.join(ROOT, "evidence"), out=print):
        self.db, self.network, self.ready_timeout = db, network, ready_timeout
        self.evidence_dir, self.out = evidence_dir, out
        self.client = client or docker.from_env()
        self._seeded = {}
        self._uids = {}

    def preflight(self):
        problems = []
        try:
            net = self.client.networks.get(self.network).attrs
            subnet = net["IPAM"]["Config"][0]["Subnet"]
            if not subnet.startswith(SUBNET_PREFIX):
                problems.append(f"{self.network} subnet {subnet}")
            if net["Options"].get("com.docker.network.bridge.enable_ip_masquerade") != "false":
                problems.append(f"{self.network} masquerade is not off")
        except NotFound:
            problems.append(f"network {self.network} missing (sudo systemctl start acdf-net)")
        st = subprocess.run(["systemctl", "is-active", "acdf-net"], capture_output=True, text=True)
        if st.stdout.strip() != "active":
            problems.append("acdf-net.service is not active (firewall rules)")
        for svc, c in CATALOG.items():
            try:
                img = self.client.images.get(c["image"])
            except NotFound:
                problems.append(f"image {c['image']} missing")
                continue
            if svc == "ssh":
                want = IDENTITY.get("identity_inputs_sha256")
                got = (img.labels or {}).get("acdf.identity")
                if not want:
                    problems.append("identity.json missing (decoys/identity/build_identity.py)")
                elif got != want:
                    problems.append(f"{c['image']} was built for another identity (rebuild the identity)")
        return problems

    def _run_kwargs(self, svc, decoy_id, attacker_ip, profile):
        c = CATALOG[svc]
        env = dict(c["env"])
        env.update((profile or {}).get("env", {}))
        return dict(
            image=c["image"], name=f"acdf-{decoy_id}", detach=True,
            hostname=(profile or {}).get("hostname", c["hostname"]),
            environment=env, network=self.network, dns=DNS,
            read_only=True, tmpfs=dict(c["tmpfs"]),
            cap_drop=["ALL"], cap_add=list(c["caps"]) or None,
            security_opt=["no-new-privileges"],
            mem_limit=MEM, memswap_limit=MEM, nano_cpus=NANO_CPUS, pids_limit=c["pids"],
            labels={"acdf": "1", "acdf.decoy_id": decoy_id, "acdf.svc": svc,
                    "acdf.attacker_ip": attacker_ip or ""},
            extra_hosts={"db01.internal": DEFAULT_SHARED["sql"]["addr"]} if svc == "ssh" else None,
            volumes=({RESOLV_PATH: {"bind": "/etc/resolv.conf", "mode": "ro"}}
                     if svc == "ssh" and os.path.exists(RESOLV_PATH) else None))

    def _wait_ready(self, addr, port, timeout):
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            try:
                with socket.create_connection((addr, port), timeout=0.5):
                    return time.monotonic() - t0
            except OSError:
                time.sleep(0.05)
        return None

    def add_login(self, decoy_id, user, password=None, keys=(), crypt_hash=None):
        if not LOGIN_RE.match(user or ""):
            raise DecoyError(f"{decoy_id}: user name {user!r} cannot be created in the decoy")
        cont = self._container(decoy_id)
        if cont is None or cont.labels.get("acdf.svc") != "ssh":
            raise DecoyError(f"{decoy_id}: no running SSH decoy")
        h = crypt_hash or crypt_sha512(password)
        keys = [k for k in keys if k and "\n" not in k]
        rc, out = cont.exec_run([LOGIN_HELPER, "-u", str(cowrie_uid(user)), user, h, *keys],
                                user="0")
        if rc != 0:
            raise DecoyError(f"{decoy_id}: provision-user {user} failed: {out.decode(errors='replace').strip()}")
        return user

    def prepare_account(self, decoy_id, login):
        user = login["user"]
        st = self._seeded.setdefault((decoy_id, user), {"hist": 0, "keys": set(), "files": set()})
        keys = [k for k in login.get("keys", ()) if k and "\n" not in k and k not in st["keys"]]
        self.add_login(decoy_id, user, login.get("password"), (), login.get("crypt_hash"))
        if keys:
            cont = self._container(decoy_id)
            home = "/root" if user == "root" else f"/home/{user}"
            self._put(cont, f"{home}/.ssh/authorized_keys", ("\n".join(keys) + "\n").encode(), user, "644",
                      append=True)
            st["keys"].update(keys)
        seeded = self.seed_home(decoy_id, user, login.get("history", ()), login.get("files", ()))
        return {"user": user, "keys": len(keys), **seeded}

    def seed_home(self, decoy_id, user, history=(), files=()):
        cont = self._container(decoy_id)
        if cont is None or cont.labels.get("acdf.svc") != "ssh":
            raise DecoyError(f"{decoy_id}: no running SSH decoy")
        st = self._seeded.setdefault((decoy_id, user), {"hist": 0, "keys": set(), "files": set()})
        home = "/root" if user == "root" else f"/home/{user}"
        out = {"history": 0, "files": 0, "skipped": []}
        new = [h for h in history[st["hist"]:] if h and "\n" not in h]
        if new:
            self._put(cont, f"{home}/.bash_history", ("\n".join(new) + "\n").encode(), user, "600", append=True)
            st["hist"] = len(history)
            out["history"] = len(new)
        for f in files:
            path = posixpath.normpath(f["path"])
            if path in st["files"]:
                continue
            if not (path.startswith(home + "/") or path.startswith("/tmp/")):
                out["skipped"].append(path)
                continue
            try:
                with open(f["src"], "rb") as fh:
                    data = fh.read(SEED_MAX_FILE + 1)
            except OSError:
                out["skipped"].append(path)
                continue
            if len(data) > SEED_MAX_FILE:
                out["skipped"].append(path)
                continue
            try:
                self._put(cont, path, data, user, "644")
            except DecoyError:
                out["skipped"].append(path)
                continue
            st["files"].add(path)
            out["files"] += 1
        return out

    def _exec_user(self, cont, user):
        if user is None or str(user).replace(":", "").isdigit():
            return user
        key = (cont.id, user)
        if key not in self._uids:
            try:
                rc, out = cont.exec_run(["getent", "passwd", user], user="0")
                f = (out or b"").decode(errors="replace").strip().split(":")
                self._uids[key] = f"{f[2]}:{f[3]}" if rc == 0 and len(f) >= 4 else user
            except DockerException:
                self._uids[key] = user
        return self._uids[key]

    def _put(self, cont, path, data, user, mode, append=False):
        xu = self._exec_user(cont, user)

        def run(*cmd):
            rc, o = cont.exec_run(list(cmd), user=xu)
            if rc != 0:
                raise DecoyError(f"write {path}: {o.decode(errors='replace').strip()}")
        run("sh", "-c", 'mkdir -p "$(dirname "$1")" && ' + ('touch "$1"' if append else ': > "$1"'), "_", path)
        b64 = base64.b64encode(data).decode()
        for i in range(0, len(b64), SEED_CHUNK):
            run("sh", "-c", 'printf %s "$1" | base64 -d >> "$2"', "_", b64[i:i + SEED_CHUNK], path)
        run("chmod", mode, path)

    WEB_SWAP = ("set -e; rm -rf /tmp/www.new /tmp/www.old; mkdir /tmp/www.new; "
                "tar -xf /tmp/acdf_content.tar -C /tmp/www.new; rm -f /tmp/acdf_content.tar; "
                "chmod -R a+rX /tmp/www.new; mv /tmp/www /tmp/www.old; mv /tmp/www.new /tmp/www; "
                "rm -rf /tmp/www.old")

    def apply_content(self, decoy_id, svc, data):
        cont = self._container(decoy_id)
        if cont is None:
            raise DecoyError(f"{decoy_id}: no such decoy")
        cont.reload()
        if cont.status != "running":
            raise DecoyError(f"{decoy_id}: not running")
        t0 = time.monotonic()
        if svc == "web":
            self._put(cont, "/tmp/acdf_content.tar", data, "nginx", "600")
            rc, out = cont.exec_run(["sh", "-c", self.WEB_SWAP], user="nginx")
        elif svc == "sql":
            self._put(cont, "/tmp/acdf_content.sql", data, "mysql", "644")
            rc, out = 1, b""
            for os_user, db_user in (("mysql", "mysql"), ("0", "root")):
                rc, out = cont.exec_run(["sh", "-c", 'mariadb -u "$1" < /tmp/acdf_content.sql', "_", db_user],
                                        user=os_user)
                if rc == 0:
                    break
            cont.exec_run(["rm", "-f", "/tmp/acdf_content.sql"], user="mysql")
        else:
            raise DecoyError(f"no content for {svc!r}")
        if rc != 0:
            raise DecoyError(f"{decoy_id}: content failed: {(out or b'').decode(errors='replace').strip()[:300]}")
        return round(time.monotonic() - t0, 3)

    def put_file(self, decoy_id, path, data, user):
        cont = self._container(decoy_id)
        if cont is None:
            raise DecoyError(f"{decoy_id}: no such decoy")
        tmp = path + ".new"
        self._put(cont, tmp, data, user, "644")
        rc, out = cont.exec_run(["mv", "-f", tmp, path], user=self._exec_user(cont, user))
        if rc != 0:
            raise DecoyError(f"{decoy_id}: {path}: {(out or b'').decode(errors='replace').strip()[:200]}")

    def shared_ids(self, shared=None):
        out = {}
        for svc in (shared or DEFAULT_SHARED):
            cont = self._shared_container(svc)
            if cont is None:
                continue
            cont.reload()
            if cont.status == "running":
                addr = cont.attrs["NetworkSettings"]["Networks"].get(self.network, {}).get("IPAddress")
                out[svc] = (cont.labels["acdf.decoy_id"], addr, cont.attrs["State"].get("StartedAt"))
        return out

    def deploy(self, svc, attacker_ip=None, profile=None, ready_timeout=None, logins=None):
        if svc not in CATALOG:
            raise DecoyError(f"unknown decoy type {svc!r}")
        problems = self.preflight()
        if problems:
            raise DecoyError("isolation not ready: " + "; ".join(problems))
        decoy_id = f"{svc}-{uuid.uuid4().hex[:8]}"
        port = CATALOG[svc]["port"]
        t_start = time.time()
        t0 = time.monotonic()
        try:
            cont = self.client.containers.run(**self._run_kwargs(svc, decoy_id, attacker_ip, profile))
        except DockerException as e:
            raise DecoyError(f"{svc}: docker run failed: {e}") from e
        cont.reload()
        addr = cont.attrs["NetworkSettings"]["Networks"][self.network]["IPAddress"]
        timeout = self.ready_timeout if ready_timeout is None else ready_timeout
        waited = self._wait_ready(addr, port, timeout)
        info = {"decoy_id": decoy_id, "svc": svc, "container_id": cont.id, "addr": addr,
                "port": port, "attacker_ip": attacker_ip, "started": t_start,
                "ready_s": None if waited is None else round(time.monotonic() - t0, 3),
                "profile": {"hostname": cont.attrs["Config"]["Hostname"], **(profile or {})}}
        if self.db is not None:
            _call(self.db.add_decoy, decoy_id, svc, profile=info["profile"], container_id=cont.id,
                  addr=addr, port=port, attacker_ip=attacker_ip, started=t_start, status="starting")
        if waited is None:
            self.retire(decoy_id, status="failed")
            raise DecoyError(f"{decoy_id}: not reachable on {addr}:{port} within {timeout} s")
        if logins:
            if svc != "ssh":
                self.retire(decoy_id, status="failed")
                raise DecoyError("logins are only for the SSH decoy")
            try:
                info["seeded"] = [self.prepare_account(decoy_id, x) for x in logins]
                info["logins"] = [x["user"] for x in info["seeded"]]
            except (DecoyError, DockerException) as e:
                self.retire(decoy_id, status="failed")
                if isinstance(e, DecoyError):
                    raise
                raise DecoyError(f"{decoy_id}: preparing the account failed: {e}") from e
            info["profile"]["logins"] = info["logins"]
            if self.db is not None:
                self._set_profile(decoy_id, info["profile"])
        if self.db is not None:
            self._set_status(decoy_id, "running")
        self.out(f"[decoy] {decoy_id} up at {addr}:{port} in {info['ready_s']} s"
                 + (f" for {attacker_ip}" if attacker_ip else ""))
        return info

    def _shared_container(self, slot):
        found = self.client.containers.list(all=True, filters={"label": f"acdf.shared={slot}"})
        return found[0] if found else None

    def ensure_shared(self, svc, addr, slot=None):
        slot = slot or svc
        if svc not in CATALOG or svc == "ssh":
            raise DecoyError(f"no shared decoy for {svc!r}")
        if not addr.startswith(SUBNET_PREFIX):
            raise DecoyError(f"shared address {addr} is not in decoynet")
        port = CATALOG[svc]["port"]
        cont = self._shared_container(slot)
        if cont is not None:
            cont.reload()
            got = cont.attrs["NetworkSettings"]["Networks"].get(self.network, {}).get("IPAddress")
            if cont.status == "running" and got == addr and self._wait_ready(addr, port, 3) is not None:
                return {"decoy_id": cont.labels["acdf.decoy_id"], "svc": svc, "addr": addr, "port": port,
                        "container_id": cont.id, "started_now": False}
            self.retire(cont.labels["acdf.decoy_id"], status="replaced")
        problems = self.preflight()
        if problems:
            raise DecoyError("isolation not ready: " + "; ".join(problems))
        decoy_id = f"{svc}-shared-{uuid.uuid4().hex[:6]}"
        kw = self._run_kwargs(svc, decoy_id, None, None)
        kw["labels"].update({"acdf.role": "shared", "acdf.shared": slot})
        api = self.client.api
        hc = api.create_host_config(
            network_mode=self.network, dns=kw["dns"], read_only=kw["read_only"], tmpfs=kw["tmpfs"],
            cap_drop=kw["cap_drop"], cap_add=kw["cap_add"], security_opt=kw["security_opt"],
            mem_limit=kw["mem_limit"], memswap_limit=kw["memswap_limit"], nano_cpus=kw["nano_cpus"],
            pids_limit=kw["pids_limit"], restart_policy={"Name": "unless-stopped"})
        nc = api.create_networking_config({self.network: api.create_endpoint_config(ipv4_address=addr)})
        t0, t_start = time.monotonic(), time.time()
        try:
            r = api.create_container(kw["image"], name=f"acdf-shared-{slot}", hostname=kw["hostname"],
                                     environment=kw["environment"], labels=kw["labels"],
                                     host_config=hc, networking_config=nc)
            api.start(r["Id"])
        except DockerException as e:
            raise DecoyError(f"shared {svc}: docker failed: {e}") from e
        if self.db is not None:
            _call(self.db.add_decoy, decoy_id, svc, profile={"role": "shared", "hostname": kw["hostname"]},
                  container_id=r["Id"], addr=addr, port=port, attacker_ip=None, started=t_start,
                  status="shared")
        waited = self._wait_ready(addr, port, SHARED_READY_S)
        if waited is None:
            self.retire(decoy_id, status="failed")
            raise DecoyError(f"shared {svc}: not reachable on {addr}:{port} within {SHARED_READY_S} s")
        self.out(f"[decoy] shared {svc} {decoy_id} up at {addr}:{port} in {round(time.monotonic() - t0, 3)} s")
        return {"decoy_id": decoy_id, "svc": svc, "addr": addr, "port": port, "container_id": r["Id"],
                "started_now": True}

    def shared_status(self, shared=None):
        out = {}
        for svc, c in (shared or DEFAULT_SHARED).items():
            cont = self._shared_container(svc)
            if cont is None:
                out[svc] = {"state": "missing", "addr": c["addr"]}
                continue
            got = cont.attrs["NetworkSettings"]["Networks"].get(self.network, {}).get("IPAddress")
            up = cont.status == "running" and self._wait_ready(got or c["addr"], CATALOG[svc]["port"], 2) is not None
            out[svc] = {"state": "up" if up and got == c["addr"] else cont.status, "addr": got,
                        "decoy_id": cont.labels.get("acdf.decoy_id"), "host_port": c["port"]}
        return out

    def retire_shared(self, slot):
        cont = self._shared_container(slot)
        return self.retire(cont.labels["acdf.decoy_id"]) if cont is not None else None

    def _set_status(self, decoy_id, status):
        fn = getattr(self.db, "set_decoy_status", None)
        if fn is not None:
            fn(decoy_id, status)

    def _set_profile(self, decoy_id, profile):
        fn = getattr(self.db, "set_decoy_profile", None)
        if fn is not None:
            fn(decoy_id, profile)

    def _container(self, decoy_id):
        found = self.client.containers.list(all=True, filters={"label": f"acdf.decoy_id={decoy_id}"})
        return found[0] if found else None

    @staticmethod
    def _write_sums(d):
        files = sorted(x for x in os.listdir(d) if x != "SHA256SUMS")
        with open(os.path.join(d, "SHA256SUMS"), "w") as f:
            for x in files:
                f.write(f"{_sha256(os.path.join(d, x))}  {x}\n")

    def _dump_sql(self, cont):
        err = b""
        for os_user, db_user in (("mysql", "mysql"), ("0", "root")):
            rc, out = cont.exec_run(["mariadb-dump", "-u", db_user, "--all-databases"], user=os_user,
                                    stdout=True, stderr=False)
            if rc == 0:
                return out or b""
            err = out or b""
        raise DecoyError(f"mariadb-dump failed: {err.decode(errors='replace').strip()[:200]}")

    def snapshot_sql(self, decoy_id, tag):
        cont = self._container(decoy_id)
        if cont is None:
            raise DecoyError(f"{decoy_id}: no such decoy")
        d = os.path.join(self.evidence_dir, decoy_id)
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, f"{tag}.sql")
        with open(path, "wb") as f:
            f.write(self._dump_sql(cont))
        self._write_sums(d)
        return path

    def collect_evidence(self, cont, decoy_id, svc):
        d = os.path.join(self.evidence_dir, decoy_id)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "docker.log"), "wb") as f:
            f.write(cont.logs(stdout=True, stderr=True, timestamps=True))
        with open(os.path.join(d, "inspect.json"), "w") as f:
            json.dump(cont.attrs, f, indent=1, default=str)
        if cont.status == "running":
            targets = list(CATALOG[svc]["evidence"])
            if svc == "ssh":
                rc, pw = cont.exec_run(["getent", "passwd"], user="0")
                for line in (pw or b"").decode(errors="replace").splitlines():
                    f = line.split(":")
                    if len(f) >= 7 and f[5].startswith("/home/") and (f[0], f[5]) not in targets:
                        targets.append((f[0], f[5]))
            for user, path in targets:
                name = "files_" + path.strip("/").replace("/", "_") + ".tgz"
                try:
                    rc, data = cont.exec_run(["tar", "-czf", "-", "-C", os.path.dirname(path),
                                              os.path.basename(path)], user=self._exec_user(cont, user),
                                             stdout=True, stderr=False)
                except DockerException as e:
                    rc, data = f"error {e}", b""
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data or b"")
                if rc != 0:
                    with open(os.path.join(d, "notes.txt"), "a") as f:
                        f.write(f"tar {path} as {user}: exit {rc}\n")
            if svc == "sql":
                try:
                    data = self._dump_sql(cont)
                    with open(os.path.join(d, "mysql_dump.sql"), "wb") as f:
                        f.write(data)
                except (DecoyError, DockerException) as e:
                    with open(os.path.join(d, "notes.txt"), "a") as f:
                        f.write(f"mysql dump: {e}\n")
        self._write_sums(d)
        return d

    def retire(self, decoy_id, status="retired"):
        for key in [k for k in self._seeded if k[0] == decoy_id]:
            del self._seeded[key]
        cont = self._container(decoy_id)
        ev = None
        if cont is not None:
            cont.reload()
            if cont.status == "paused":
                cont.unpause()
                cont.reload()
            svc = cont.labels.get("acdf.svc", decoy_id.split("-")[0])
            try:
                ev = self.collect_evidence(cont, decoy_id, svc)
            except Exception as e:
                try:
                    cont.pause()
                except DockerException:
                    pass
                if self.db is not None:
                    _call(self.db.close_decoy, decoy_id, status="evidence_failed", stopped=time.time())
                self.out(f"[decoy] {decoy_id} paused, NOT removed: evidence failed ({type(e).__name__}: {e}); "
                         f"it is retried at the next start-up")
                return None
            try:
                cont.stop(timeout=3)
            except DockerException:
                pass
            cont.remove(force=True)
        if self.db is not None:
            _call(self.db.close_decoy, decoy_id, status=status, stopped=time.time())
        self.out(f"[decoy] {decoy_id} {status}" + (f", evidence {ev}" if ev else ""))
        return ev

    def list(self):
        out = []
        for c in self.client.containers.list(all=True, filters={"label": "acdf.decoy_id"}):
            if c.labels.get("acdf.role") == "shared":
                continue
            nets = c.attrs["NetworkSettings"]["Networks"]
            out.append({"decoy_id": c.labels["acdf.decoy_id"], "svc": c.labels.get("acdf.svc"),
                        "status": c.status, "addr": nets.get(self.network, {}).get("IPAddress"),
                        "attacker_ip": c.labels.get("acdf.attacker_ip") or None,
                        "container_id": c.id})
        return out

    def status(self, decoy_id):
        cont = self._container(decoy_id)
        return cont.status if cont is not None else "gone"

    def retire_all(self, status="retired"):
        for d in self.list():
            self.retire(d["decoy_id"], status=status)

    def stats(self, decoy_id):
        cont = self._container(decoy_id)
        if cont is None:
            raise DecoyError(f"{decoy_id}: no such decoy")
        s = cont.stats(stream=False)
        mem = s["memory_stats"].get("usage", 0) - s["memory_stats"].get("stats", {}).get("inactive_file", 0)
        return {"mem_mib": round(mem / 2 ** 20, 1),
                "mem_limit_mib": round(s["memory_stats"].get("limit", 0) / 2 ** 20, 1),
                "pids": s.get("pids_stats", {}).get("current")}


def load_shared(path=os.path.join(HERE, "runtime.yaml")):
    try:
        import yaml
        with open(path) as f:
            got = (yaml.safe_load(f) or {}).get("shared")
    except (OSError, ImportError):
        got = None
    return {k: dict(v) for k, v in (got or DEFAULT_SHARED).items()}


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 2 and sys.argv[1] == "shared":
        sys.path.insert(0, HERE)
        from state_db import StateDB
        shared = load_shared()
        db = StateDB(os.path.join(HERE, "acdf.db"))
        dm = DecoyManager(db)
        if sys.argv[2] == "up":
            bad = 0
            for svc, c in shared.items():
                try:
                    i = dm.ensure_shared(svc, c["addr"])
                    print(f"[+] shared {svc}: {i['decoy_id']} at {i['addr']}:{i['port']} "
                          f"({'started' if i['started_now'] else 'already running'}), host port {c['port']}")
                except DecoyError as e:
                    bad += 1
                    print(f"[-] shared {svc}: {e}")
            sys.exit(bad)
        elif sys.argv[2] == "down":
            for svc in shared:
                dm.retire_shared(svc)
        else:
            print(json.dumps(dm.shared_status(shared), indent=1))
        db.close()
        sys.exit(0)
    dm = DecoyManager()
    if len(sys.argv) > 1 and sys.argv[1] == "list":
        print(json.dumps(dm.list(), indent=1))
    else:
        p = dm.preflight()
        print("[+] preflight OK" if not p else "[-] " + "; ".join(p))
