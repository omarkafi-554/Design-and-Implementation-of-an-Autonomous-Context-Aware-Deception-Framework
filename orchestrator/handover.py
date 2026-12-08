#!/usr/bin/env python3
import posixpath
import re
import shlex
from urllib.parse import urlparse

MAX_FILE = 1 << 20
MAX_TOTAL = 4 << 20
MAX_HISTORY = 1000
MAX_PENDING = 50
MAX_ACCOUNTS = 2000
KEY_RE = re.compile(r"((?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com)"
                    r"\s+[A-Za-z0-9+/]{40,}={0,3}(?:\s+[^\s'\";|&<>]+)?)")
SEPARATORS = {";", "&&", "||", "|", "&"}


def home_of(user):
    return "/root" if user == "root" else f"/home/{user}"


def split_with_separators(line):
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    cmds, cur, sep = [], [], None
    try:
        for tok in lex:
            if tok in SEPARATORS:
                if cur:
                    cmds.append((sep, cur))
                cur, sep = [], tok
            else:
                cur.append(tok)
    except ValueError:
        return []
    if cur:
        cmds.append((sep, cur))
    return cmds


def split_commands(line):
    return [argv for _, argv in split_with_separators(line)]


def resolve(cwd, path, home):
    for var in ("${HOME}", "$HOME"):
        if path == var or path.startswith(var + "/"):
            path = home + path[len(var):]
            break
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    return posixpath.normpath(path if path.startswith("/") else posixpath.join(cwd, path))


def _url_name(url):
    name = posixpath.basename(urlparse(url).path)
    return name or "index.html"


def download_target(argv, cwd, home):
    prog = posixpath.basename(argv[0])
    url, out, outdir, remote_name = None, None, None, False
    i = 1
    while i < len(argv):
        a = argv[i]
        nxt = argv[i + 1] if i + 1 < len(argv) else None
        if prog == "wget":
            if a == "-O" and nxt is not None:
                out, i = nxt, i + 1
            elif a.startswith("--output-document="):
                out = a.split("=", 1)[1]
            elif a.startswith("-O") and len(a) > 2:
                out = a[2:]
            elif a == "-P" and nxt is not None:
                outdir, i = nxt, i + 1
            elif a.startswith("--directory-prefix="):
                outdir = a.split("=", 1)[1]
        else:
            if a in ("-o", "--output") and nxt is not None:
                out, i = nxt, i + 1
            elif a in ("-O", "--remote-name"):
                remote_name = True
        if "://" in a and not a.startswith("-"):
            url = a
        i += 1
    if url is None:
        return None
    if prog == "curl" and out is None and not remote_name:
        return None
    if out == "-":
        return None
    if out is None:
        out = _url_name(url)
    base = resolve(cwd, outdir, home) if outdir else cwd
    return url, resolve(base, out, home)


REDIRECTS = {">", ">>"}
KEY_WRITERS = {"echo", "printf"}
COWRIE_DIRS = {"/root/.ssh"}


class _Session:
    __slots__ = ("ip", "user", "cwd", "pending", "dirs")

    def __init__(self, ip, user):
        self.ip, self.user, self.cwd, self.pending = ip, user, home_of(user), []
        self.dirs = set(COWRIE_DIRS)


class HandoverState:
    def __init__(self):
        self.sessions = {}
        self.acc = {}

    def _acc(self, ip, user):
        key = (ip, user)
        if key not in self.acc and len(self.acc) >= MAX_ACCOUNTS:
            del self.acc[next(iter(self.acc))]
        return self.acc.setdefault(key, {"history": [], "keys": [], "files": {}, "bytes": 0})

    def on_login(self, sid, ip, user):
        if sid not in self.sessions and ip and user:
            self.sessions[sid] = _Session(ip, user)
            self._acc(ip, user)

    def on_command(self, sid, line):
        s = self.sessions.get(sid)
        if s is None or line is None:
            return
        a = self._acc(s.ip, s.user)
        if line.strip():
            a["history"].append(line)
            del a["history"][:-MAX_HISTORY]
        home = home_of(s.user)
        prev = None
        for sep, argv in split_with_separators(line):
            if not argv:
                continue
            prog = posixpath.basename(argv[0])
            if prog == "tee" and sep == "|" and prev and posixpath.basename(prev[0]) in KEY_WRITERS:
                self._key_tee(a, s, prev, argv, home)
            prev = argv
            if prog == "mkdir":
                for x in argv[1:]:
                    if not x.startswith("-"):
                        d = resolve(s.cwd, x, home)
                        if posixpath.basename(d) == ".ssh":
                            s.dirs.add(d)
            elif prog == "rm":
                for x in argv[1:]:
                    if not x.startswith("-"):
                        d = resolve(s.cwd, x, home)
                        s.dirs = {y for y in s.dirs if y != d and not y.startswith(d + "/")}
            elif prog in KEY_WRITERS:
                self._key_write(a, s, argv, home)
            if prog == "cd":
                arg = argv[1] if len(argv) > 1 else "~"
                if arg != "-":
                    s.cwd = resolve(s.cwd, arg, home)
            elif prog in ("wget", "curl"):
                t = download_target(argv, s.cwd, home)
                if t:
                    s.pending.append(t)
                    del s.pending[:-MAX_PENDING]

    @staticmethod
    def _add_keys(a, s, target, text):
        if posixpath.basename(target) not in ("authorized_keys", "authorized_keys2"):
            return
        if posixpath.dirname(target) not in s.dirs:
            return
        for k in KEY_RE.findall(text):
            k = " ".join(k.split())
            if k not in a["keys"]:
                a["keys"].append(k)

    @classmethod
    def _key_write(cls, a, s, argv, home):
        for i, tok in enumerate(argv[:-1]):
            if tok in REDIRECTS:
                cls._add_keys(a, s, resolve(s.cwd, argv[i + 1], home), " ".join(argv[1:i]))
                return

    @classmethod
    def _key_tee(cls, a, s, writer, tee, home):
        text = " ".join(writer[1:])
        for x in tee[1:]:
            if x in REDIRECTS:
                break
            if not x.startswith("-"):
                cls._add_keys(a, s, resolve(s.cwd, x, home), text)

    def on_file(self, sid, ev):
        s = self.sessions.get(sid)
        if s is None or not ev.get("outfile"):
            return
        home = home_of(s.user)
        if ev.get("eventid") == "cowrie.session.file_download":
            url = ev.get("url")
            hit = next((t for t in s.pending if t[0] == url), None)
            if hit is None:
                return
            s.pending.remove(hit)
            dest = hit[1]
        else:
            name = ev.get("filename") or ""
            if not posixpath.basename(name):
                return
            dest = resolve(s.cwd, name, home)
        if not (dest.startswith(home + "/") or dest.startswith("/tmp/")):
            return
        self._acc(s.ip, s.user)["files"][dest] = ev["outfile"]

    def on_close(self, sid):
        self.sessions.pop(sid, None)

    def export(self, ip, user, size_of=None):
        a = self.acc.get((ip, user))
        if a is None:
            return {"history": [], "keys": [], "files": []}
        files, total = [], 0
        for dest, src in a["files"].items():
            n = size_of(src) if size_of else 0
            if n is None or n > MAX_FILE or total + n > MAX_TOTAL:
                continue
            total += n
            files.append({"path": dest, "src": src})
        return {"history": list(a["history"]), "keys": list(a["keys"]), "files": files}
