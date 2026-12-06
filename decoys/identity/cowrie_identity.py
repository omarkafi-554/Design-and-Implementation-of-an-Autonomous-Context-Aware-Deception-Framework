#!/usr/bin/env python3
import configparser
import io
import os
import pickle
import posixpath
import random
import re
import stat
import tarfile
import zlib

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = range(7)

EMBED_MAX = 64 * 1024
EMBED_DIRS = ("etc/", "root/", "home/", "usr/lib/os-release", "var/lib/provision/skel/", "usr/share/base-files/")
SKEL = "var/lib/provision/skel/"
DECOY_ADDR = "172.30.0.2"
SHARED_SQL_ADDR = "172.30.0.250"
NO_EMBED = re.compile(r"^etc/ssh/ssh_host_[a-z0-9]+_key$")
FROM_OLD = ("proc", "dev", "sys")


def load_config(cowrie_dir):
    cp = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
    cp.read([os.path.join(cowrie_dir, "etc", "cowrie.cfg.dist"), os.path.join(cowrie_dir, "etc", "cowrie.cfg")])
    return cp


def cfg_path(cp, cowrie_dir, section, key, fallback):
    v = cp.get(section, key, fallback=fallback)
    return v if os.path.isabs(v) else os.path.normpath(os.path.join(cowrie_dir, v))


def set_cfg_keys(text, updates):
    lines = text.splitlines()
    for section, kv in updates.items():
        hdr = next((i for i, l in enumerate(lines) if l.strip() == f"[{section}]"), None)
        if hdr is None:
            if lines and lines[-1].strip():
                lines.append("")
            lines.append(f"[{section}]")
            hdr = len(lines) - 1
        end = next((i for i in range(hdr + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
        for key, val in kv.items():
            pat = re.compile(rf"^\s*{re.escape(key)}\s*[=:]")
            idx = next((i for i in range(hdr + 1, end) if pat.match(lines[i])), None)
            new = f"{key} = {val}"
            if idx is not None:
                lines[idx] = new
            else:
                pos = end
                while pos - 1 > hdr and not lines[pos - 1].strip():
                    pos -= 1
                lines.insert(pos, new)
                end += 1
    return "\n".join(lines) + "\n"


def _clean(n):
    n = n[2:] if n.startswith("./") else n
    return n.lstrip("/").rstrip("/")


def _node(name, typ, uid, gid, size, mode, mtime, contents=None, target=None):
    return [name, typ, uid, gid, size, mode, int(mtime), [] if contents is None else contents, target, None]


def _find(root, path):
    n = root
    for part in [p for p in path.strip("/").split("/") if p]:
        if n[A_TYPE] != T_DIR:
            return None
        n = next((c for c in n[A_CONTENTS] if c[A_NAME] == part), None)
        if n is None:
            return None
    return n


def _mkdirs(root, path, mtime):
    n = root
    for part in [p for p in path.strip("/").split("/") if p]:
        c = next((x for x in n[A_CONTENTS] if x[A_NAME] == part), None)
        if c is None:
            c = _node(part, T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, mtime)
            n[A_CONTENTS].append(c)
        n = c
    return n


def _embed(name, data):
    return (len(data) <= EMBED_MAX and not NO_EMBED.match(name)
            and (name.startswith(EMBED_DIRS) or name in EMBED_DIRS) and b"\0" not in data[:4096])


def tar_to_tree(tar_path, skip_top=FROM_OLD):
    root = _node("/", T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, 0)
    with tarfile.open(tar_path) as tf:
        members = tf.getmembers()
        by_name = {_clean(m.name): m for m in members}
        for m in members:
            name = _clean(m.name)
            if not name or name.split("/")[0] in skip_top:
                continue
            parent = _mkdirs(root, posixpath.dirname(name), m.mtime)
            base = posixpath.basename(name)
            if not m.isdir():
                parent[A_CONTENTS][:] = [c for c in parent[A_CONTENTS] if c[A_NAME] != base]
            if m.isdir():
                d = _find(root, name)
                if d is None:
                    parent[A_CONTENTS].append(_node(base, T_DIR, m.uid, m.gid, 4096, stat.S_IFDIR | m.mode, m.mtime))
                else:
                    d[A_UID], d[A_GID], d[A_MODE], d[A_CTIME] = m.uid, m.gid, stat.S_IFDIR | m.mode, int(m.mtime)
                continue
            if m.issym():
                if m.linkname.startswith("/") or ".." not in m.linkname.split("/"):
                    tgt = m.linkname
                else:
                    tgt = posixpath.normpath(posixpath.join("/", posixpath.dirname(name), m.linkname))
                parent[A_CONTENTS].append(_node(base, T_LINK, m.uid, m.gid, len(m.linkname),
                                                stat.S_IFLNK | 0o777, m.mtime, target=tgt))
                continue
            src = m
            if m.islnk():
                src = by_name.get(_clean(m.linkname), m)
            if src.isfile():
                data = b""
                if _embed(name, b"x") and src.size <= EMBED_MAX:
                    data = tf.extractfile(src).read()
                    if not _embed(name, data):
                        data = b""
                parent[A_CONTENTS].append(_node(base, T_FILE, m.uid, m.gid, src.size, stat.S_IFREG | m.mode,
                                                m.mtime, contents=data if data else []))
            elif m.ischr() or m.isblk():
                typ = T_CHR if m.ischr() else T_BLK
                parent[A_CONTENTS].append(_node(base, typ, m.uid, m.gid, 0,
                                                (stat.S_IFCHR if m.ischr() else stat.S_IFBLK) | m.mode, m.mtime))
            elif m.isfifo():
                parent[A_CONTENTS].append(_node(base, T_FIFO, m.uid, m.gid, 0, stat.S_IFIFO | m.mode, m.mtime))
    return root


def tar_read(tar_path, name):
    with tarfile.open(tar_path) as tf:
        for m in tf.getmembers():
            if _clean(m.name) == name and m.isfile():
                return tf.extractfile(m).read()
    return None


def parse_passwd(text):
    users = {}
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7:
            users[f[0]] = {"uid": int(f[2]), "gid": int(f[3]), "home": f[5], "shell": f[6]}
    return users


def set_homes(root, tar_path, users, mtime):
    home = _mkdirs(root, "home", mtime)
    home[A_CONTENTS][:] = []
    skel = {}
    with tarfile.open(tar_path) as tf:
        for m in tf.getmembers():
            n = _clean(m.name)
            for u in users:
                for pre in ("etc/skel/", f"{SKEL}{u}/"):
                    if n.startswith(pre) and len(n) > len(pre):
                        rel = n[len(pre):]
                        data = tf.extractfile(m).read() if m.isfile() else None
                        skel.setdefault(u, {})[rel] = (m, data)
    for u, info in users.items():
        hd = _node(u, T_DIR, info["uid"], info["gid"], 4096, stat.S_IFDIR | 0o700, mtime)
        home[A_CONTENTS].append(hd)
        for rel in sorted(skel.get(u, {})):
            m, data = skel[u][rel]
            parent = hd
            for part in rel.split("/")[:-1]:
                nxt = next((c for c in parent[A_CONTENTS] if c[A_NAME] == part), None)
                if nxt is None:
                    nxt = _node(part, T_DIR, info["uid"], info["gid"], 4096, stat.S_IFDIR | 0o700, mtime)
                    parent[A_CONTENTS].append(nxt)
                parent = nxt
            base = rel.split("/")[-1]
            if m.isdir():
                if not any(c[A_NAME] == base for c in parent[A_CONTENTS]):
                    parent[A_CONTENTS].append(_node(base, T_DIR, info["uid"], info["gid"], 4096,
                                                    stat.S_IFDIR | (m.mode & 0o700), mtime))
                continue
            parent[A_CONTENTS] = [c for c in parent[A_CONTENTS] if c[A_NAME] != base]
            if m.isfile():
                parent[A_CONTENTS].append(_node(base, T_FILE, info["uid"], info["gid"], len(data),
                                                stat.S_IFREG | (m.mode & 0o700), m.mtime,
                                                contents=data if data and len(data) <= EMBED_MAX else []))
    return home


def _retime(node, mtime):
    stack = [node]
    while stack:
        x = stack.pop()
        x[A_CTIME] = int(mtime)
        if x[A_TYPE] == T_DIR:
            stack.extend(x[A_CONTENTS])


def graft_old(root, old_root, tops=FROM_OLD, mtime=None):
    for t in tops:
        old = _find(old_root, t)
        if old is None:
            continue
        if mtime:
            _retime(old, mtime)
        root[A_CONTENTS] = [c for c in root[A_CONTENTS] if c[A_NAME] != t] + [old]
    if not root[A_CTIME]:
        etc = _find(root, "etc")
        root[A_CTIME] = etc[A_CTIME] if etc else int(mtime or 0)


def ps_rows(text):
    rows = []
    for line in text.splitlines():
        f = line.split(None, 10)
        if len(f) < 11 or f[10].startswith("ps -eo"):
            continue
        t = f[9].split(":")
        tm = f"{int(t[-3]) * 60 + int(t[-2])}:{t[-1]}" if len(t) == 3 else f[9]
        rows.append({"USER": f[0], "PID": int(f[1]), "CPU": float(f[2]), "MEM": float(f[3]),
                     "VSZ": int(f[4]), "RSS": int(f[5]), "TTY": f[6], "STAT": f[7], "START": f[8],
                     "TIME": tm, "COMMAND": f[10]})
    return rows


def set_file(root, path, data, mtime=None, mode=0o644):
    parent = _mkdirs(root, posixpath.dirname(path), mtime or 0)
    base = posixpath.basename(path)
    old = next((c for c in parent[A_CONTENTS] if c[A_NAME] == base), None)
    if old is not None and old[A_TYPE] == T_FILE:
        old[A_CONTENTS], old[A_SIZE] = data, len(data)
        if mtime:
            old[A_CTIME] = int(mtime)
        return old
    parent[A_CONTENTS] = [c for c in parent[A_CONTENTS] if c[A_NAME] != base]
    n = _node(base, T_FILE, 0, 0, len(data), stat.S_IFREG | mode, mtime or 0, contents=data)
    parent[A_CONTENTS].append(n)
    return n


def count(root):
    n, stack = 0, [root]
    while stack:
        x = stack.pop()
        n += 1
        if x[A_TYPE] == T_DIR:
            stack.extend(x[A_CONTENTS])
    return n


def write_pickle(root, path):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        pickle.dump(root, f, protocol=4)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def load_pickle(path):
    with open(path, "rb") as f:
        return pickle.load(f)


def docker_hosts(hostname, addr, extra):
    lines = ["127.0.0.1\tlocalhost", "::1\tlocalhost ip6-localhost ip6-loopback", "fe00::\tip6-localnet",
             "ff00::\tip6-mcastprefix", "ff02::1\tip6-allnodes", "ff02::2\tip6-allrouters"]
    lines += [f"{ip}\t{name}" for name, ip in extra.items()] + [f"{addr}\t{hostname}"]
    return ("\n".join(lines) + "\n").encode()


def _resolve(root, rel):
    parts, out = [p for p in rel.strip("/").split("/") if p], []
    for i, part in enumerate(parts):
        n = _find(root, "/".join(out + [part]))
        if n is not None and n[A_TYPE] == T_LINK and i < len(parts) - 1:
            tgt = n[A_TARGET]
            out = [p for p in (tgt if tgt.startswith("/") else "/".join(out + [tgt])).strip("/").split("/") if p]
        else:
            out.append(part)
    return "/".join(out)


def set_proc_file(root, rel, data, mtime=None):
    real = _resolve(root, rel)
    m = re.match(r"^proc/(\d+)/", real)
    if m and rel.startswith("proc/self/"):
        data = re.sub(rb"^(Tgid|Pid):\t\d+", lambda x: x.group(1) + b":\t" + m.group(1).encode(), data, flags=re.M)
    return set_file(root, real, data, mtime, mode=0o444)


def empty_dir(root, rel):
    n = _find(root, rel)
    if n is not None and n[A_TYPE] == T_DIR:
        n[A_CONTENTS][:] = []
    return n


def standard_hosts(hostname):
    return (f"127.0.0.1\tlocalhost\n127.0.1.1\t{hostname}\n\n"
            "# The following lines are desirable for IPv6 capable hosts\n"
            "::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\n"
            "ff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n").encode()


LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


def cowrie_uid(name):
    return random.Random(zlib.crc32(name.encode("utf-8"))).randint(1500, 10000)


def parse_userdb(text):
    names = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split(":")
        if len(f) < 3:
            continue
        user, pw = f[0].strip(), f[2].strip()
        if user == "*" or user.startswith("/") or pw.startswith("!") or not pw:
            continue
        if LOGIN_RE.match(user) and user not in names:
            names.append(user)
    return names


def accounts_for(names, base_passwd_text):
    base = parse_passwd(base_passwd_text)
    used = {v["uid"]: u for u, v in base.items()}
    out = []
    for n in names:
        if n in base:
            continue
        uid = cowrie_uid(n)
        if uid in used:
            raise ValueError(f"uid {uid} of {n!r} is already used by {used[uid]!r}")
        used[uid] = n
        out.append({"user": n, "uid": uid, "gid": uid, "home": f"/home/{n}", "shell": "/bin/bash"})
    return out


def account_lines(acc, days):
    u, uid = acc["user"], acc["uid"]
    return {"passwd": f"{u}:x:{uid}:{uid}::/home/{u}:/bin/bash",
            "group": f"{u}:x:{uid}:",
            "shadow": f"{u}:*:{days}:0:99999:7:::",
            "gshadow": f"{u}:!::"}
