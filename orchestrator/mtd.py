#!/usr/bin/env python3
import datetime
import hashlib
import io
import json
import os
import random
import tarfile
import threading
import time

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILES = os.path.join(HERE, "profiles.yaml")
LLM_DIR = os.path.join(os.path.dirname(HERE), "content", "llm")
DATE_RE = __import__("re").compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")
CONTENT_SVCS = ("sql", "web")
DEFAULT_POOL = {"sql": [3307, 3308], "web": [8000, 8081, 8888]}

FIRST = ["Maya", "Omar", "Sami", "Hana", "Rana", "Michael", "Mary", "James", "Yusuf", "Robert",
         "Laura", "Sarah", "Lina", "Nour", "Karim", "Linda", "Adam", "Daniel", "Emma", "David",
         "Leila", "Tom", "Anna", "Ziad", "Grace", "Peter", "Dina", "Paul", "Julia", "Fadi"]
LAST = ["Walker", "Haddad", "Smith", "King", "Brown", "Wilson", "Khoury", "Saleh", "Nasser",
        "Lewis", "Taylor", "Clark", "Young", "Mansour", "Hall", "Allen", "Wright", "Hassan",
        "Scott", "Green", "Adams", "Baker", "Nelson", "Carter", "Haddad", "Turner"]
CITIES = ["Ashford", "Millbrook", "Springfield", "Riverton", "Greenville", "Lakeside", "Kingsport",
          "Fairview", "Oakridge", "Bridgeport"]
CO_A = ["North", "Blue", "Summit", "Clear", "Bright", "Iron", "Silver", "Prime", "Union", "Delta"]
CO_B = ["Logistics", "Foods", "Dental", "Partners", "Systems", "Retail", "Labs", "Holdings",
        "Builders", "Travel"]
CO_C = ["Ltd", "LLC", "Inc", "Group", "Co"]
P_ADJ = ["Compact", "Rugged", "Wireless", "Dual-band", "Managed", "Rack", "Portable", "Industrial"]
P_NOUN = ["Switch 24p", "Router", "SSD 1TB", "Access Point", "UPS 1500VA", "Patch Panel",
          "Docking Station", "Monitor 27in", "Keyboard", "NAS 4-bay", "Firewall", "Cable Cat6 5m"]

TYPES = {"name": "VARCHAR(80)", "email": "VARCHAR(120)", "phone": "VARCHAR(20)",
         "city": "VARCHAR(40)", "company": "VARCHAR(80)", "product": "VARCHAR(80)",
         "last4": "CHAR(4)", "code": "VARCHAR(24)", "date": "DATE", "money": "DECIMAL(12,2)",
         "int": "INT", "choice": "VARCHAR(40)", "fk": "INT NOT NULL"}


def load_profiles(path=PROFILES):
    with open(path) as f:
        cfg = yaml.safe_load(f)
    if not cfg or len(cfg.get("personas", {})) < 2:
        raise ValueError(f"{path}: at least two personas are needed")
    base = (cfg.get("base") or {}).get("db")
    if base and any(p["db"] == base for p in cfg["personas"].values()):
        raise ValueError(f"{path}: a persona may not use the base database {base}")
    return cfg


def _q(v):
    if v is None:
        return "NULL"
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("\\", "\\\\").replace("'", "''") + "'"


def _ident(x):
    if not x.replace("_", "").isalnum():
        raise ValueError(f"bad identifier {x!r}")
    return f"`{x}`"


class Personas:

    def __init__(self, cfg, org="ACME Corp", llm_dir=LLM_DIR):
        self.cfg, self.org = cfg, org
        self.llm = self._load_llm(llm_dir)
        self.lure = cfg["lure"]
        self.base_db = (cfg.get("base") or {}).get("db")
        self.names = sorted(cfg["personas"])
        self._cache = {}

    @staticmethod
    def _load_llm(d):
        out = {}
        try:
            with open(os.path.join(d, "manifest.json")) as f:
                man = json.load(f)
            out["_day"] = datetime.date.fromisoformat(man["generated_day"])
        except (OSError, ValueError, KeyError):
            return {}
        for name in os.listdir(d):
            for art, fn in (("readme", "readme.md"), ("applog", "applog.log"), ("audit", "audit.json")):
                f = os.path.join(d, name, fn)
                if os.path.isfile(f):
                    with open(f) as fh:
                        out.setdefault(name, {})[art] = fh.read()
        return out

    @staticmethod
    def _redate(text, days):
        if not days:
            return text

        def sh(m):
            try:
                return (datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                        + datetime.timedelta(days=days)).isoformat()
            except ValueError:
                return m.group(0)
        return DATE_RE.sub(sh, text)

    def llm_text(self, name, art, day):
        t = self.llm.get(name, {}).get(art)
        if t is None:
            return None
        return self._redate(t, (day - self.llm["_day"]).days)

    def audit_rows(self, name, day, until=None):
        lim = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(until)) if until else None
        keep = (lambda rows: [r for r in rows if r["ts"] <= lim]) if lim else (lambda rows: rows)
        t = self.llm_text(name, "audit", day)
        if t:
            try:
                return keep(json.loads(t)["entries"])
            except (ValueError, KeyError, TypeError):
                pass
        rng = random.Random(f"acdf-audit:{name}")
        users, tables = self.users(name), list(self.cfg["personas"][name]["tables"])
        start = datetime.datetime.combine(day - datetime.timedelta(days=2), datetime.time(0))
        rows = []
        for _ in range(16):
            a = rng.choice(["LOGIN", "LOGOUT", "EXPORT", "UPDATE", "CREATE"])
            tb = rng.choice(tables)
            rows.append({"ts": (start + datetime.timedelta(seconds=rng.randint(0, 3 * 86400 - 1))).strftime("%Y-%m-%d %H:%M:%S"),
                         "user": rng.choice(users), "action": a,
                         "detail": {"LOGIN": "Signed in to the administration area", "LOGOUT": "Signed out",
                                    "EXPORT": f"Exported {rng.randint(20, 300)} rows of {tb}",
                                    "UPDATE": f"Updated record {rng.randint(1, 60)} in {tb}",
                                    "CREATE": f"Created a new record in {tb}"}[a]})
        return keep(sorted(rows, key=lambda r: r["ts"]))

    def __contains__(self, name):
        return name in self.cfg["personas"]

    def rows(self, name, today=None):
        today = today or datetime.date.today()
        per = self.cfg["personas"][name]
        out = {}
        for table, spec in per["tables"].items():
            rng = random.Random(f"acdf-persona:{name}:{table}")
            rows = []
            for i in range(1, int(spec["rows"]) + 1):
                row, ctx = {}, {}
                for col, gen in spec["cols"].items():
                    row[col] = self._value(gen, rng, ctx, today, out, i)
                rows.append(row)
            out[table] = rows
        return out

    def _value(self, gen, rng, ctx, today, done, i):
        kind, _, arg = str(gen).partition(":")
        if kind == "name":
            ctx["name"] = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            return ctx["name"]
        if kind == "email":
            n = ctx.get("name") or f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            return n.lower().replace(" ", ".") + f"{i}@example.com"
        if kind == "phone":
            return f"555-01{rng.randint(0, 99):02d}"
        if kind == "city":
            return rng.choice(CITIES)
        if kind == "company":
            return f"{rng.choice(CO_A)} {rng.choice(CO_B)} {rng.choice(CO_C)}"
        if kind == "product":
            return f"{rng.choice(P_ADJ)} {rng.choice(P_NOUN)}"
        if kind == "last4":
            return f"{rng.randint(0, 9999):04d}"
        if kind == "code":
            return f"{arg}{rng.randint(100000, 999999)}"
        if kind == "date":
            a, b = (int(x) for x in arg.split(":"))
            return (today + datetime.timedelta(days=rng.randint(a, b))).isoformat()
        if kind == "money":
            a, b = (float(x) for x in arg.split(":"))
            return round(rng.uniform(a, b), 2)
        if kind == "int":
            a, b = (int(x) for x in arg.split(":"))
            return rng.randint(a, b)
        if kind == "choice":
            return rng.choice(arg.split("|"))
        if kind == "fk":
            return rng.randint(1, len(done[arg]))
        raise ValueError(f"unknown generator {gen!r}")

    def users(self, name):
        per = self.cfg["personas"][name]
        first = next(iter(per["tables"]))
        col = next((c for c, g in per["tables"][first]["cols"].items() if str(g) == "name"), None)
        out = []
        for r in self.rows(name)[first] if col else []:
            f, l = r[col].split(" ", 1)
            u = f"{f[0]}.{l}".lower()
            if u not in out:
                out.append(u)
            if len(out) == 8:
                break
        rng = random.Random(f"acdf-staff:{name}")
        while len(out) < 6:
            u = f"{rng.choice(FIRST)[0]}.{rng.choice(LAST)}".lower()
            if u not in out:
                out.append(u)
        return out

    def tick_rows(self, name, epoch, tick, when):
        per = self.cfg["personas"][name]
        live = per.get("live")
        if not live:
            return []
        spec = per["tables"][live["table"]]
        rng = random.Random(f"acdf-live:{name}:{epoch}:{tick}")
        day = datetime.date.fromtimestamp(when)
        base = self.rows(name, day)
        out = []
        for i in range(rng.randint(*live["rows"])):
            row, ctx = {}, {}
            for col, gen in spec["cols"].items():
                kind = str(gen).partition(":")[0]
                row[col] = day.isoformat() if kind == "date" else self._value(gen, rng, ctx, day, base, i + 1)
            out.append(row)
        return out

    def tick_sql(self, name, epoch, ticks):
        per = self.cfg["personas"][name]
        live = per.get("live")
        if not live or not ticks:
            return ""
        table, cols = live["table"], list(per["tables"][live["table"]]["cols"])
        L = []
        for n, when in ticks:
            rows = self.tick_rows(name, epoch, n, when)
            if rows:
                vals = ",\n".join("(" + ", ".join(_q(r[c]) for c in cols) + ")" for r in rows)
                L.append(f"INSERT INTO {_ident(per['db'])}.{_ident(table)} ({', '.join(_ident(c) for c in cols)}) "
                         f"VALUES\n{vals};")
            r = random.Random(f"acdf-live-audit:{name}:{epoch}:{n}")
            users = self.users(name)
            aud = [(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when - r.randint(0, 1500))),
                    r.choice(users), "CREATE", f"Created {len(rows)} new records in {table}")]
            if r.random() < 0.5:
                aud.append((time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when - r.randint(0, 1500))),
                            r.choice(users), r.choice(["LOGIN", "UPDATE", "EXPORT"]),
                            r.choice([f"Updated a record in {table}", "Signed in to the administration area",
                                      f"Exported the {table} list"])))
            L.append(f"INSERT INTO {_ident(per['db'])}.`audit_log` (ts, user, action, detail) VALUES\n" +
                     ",\n".join(f"({_q(a)}, {_q(b)}, {_q(c)}, {_q(d)})" for a, b, c, d in sorted(aud)) + ";")
        return "\n".join(L) + ("\n" if L else "")

    def _log_lines(self, name, rng, t_from, t_to, k):
        per, users = self.cfg["personas"][name], self.users(name)
        events = list(per.get("events") or []) + ["[auth] user {u} logged in"] * 3 + ["[auth] user {u} logged out"]
        out = []
        for _ in range(k):
            t = rng.uniform(t_from, t_to)
            msg = rng.choice(events).format(u=rng.choice(users), n=rng.randint(2, 180), id=rng.randint(10000, 99999))
            level = "WARN" if rng.random() < 0.08 else "INFO"
            out.append((t, f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))} {level:<5} {msg}"))
        return out

    def app_log(self, name, epoch, started, ticks):
        rng = random.Random(f"acdf-log:{name}:{epoch}")
        cached = self.llm_text(name, "applog", datetime.date.fromtimestamp(started))
        if cached:
            raw = []
            for x in cached.splitlines():
                try:
                    raw.append((time.mktime(time.strptime(x[:19], "%Y-%m-%d %H:%M:%S")), x))
                except ValueError:
                    continue
            lines = []
            if raw:
                shift = (started - rng.randint(300, 2400)) - max(t for t, _ in raw)
                for t, x in raw:
                    t2 = t + shift
                    lines.append((t2, time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t2)) + x[19:]))
        else:
            lines = self._log_lines(name, rng, started - 36 * 3600, started, 18)
        prev = started
        for n, when in ticks:
            r = random.Random(f"acdf-log:{name}:{epoch}:{n}")
            lines += self._log_lines(name, r, prev, when, r.randint(2, 5))
            prev = when
        return "\n".join(x for _, x in sorted(lines)) + "\n"

    def sql(self, name, today=None, until=None):
        today = today or datetime.date.today()
        per, lure = self.cfg["personas"][name], self.lure
        db = per["db"]
        L = ["-- persona content", "SET SESSION sql_log_off = 1;"]
        for other in self.names:
            if other != name:
                L.append(f"DROP DATABASE IF EXISTS {_ident(self.cfg['personas'][other]['db'])};")
                L.append(f"DROP USER IF EXISTS {_q(self.cfg['personas'][other]['account']['user'])}@'%';")
        L.append(f"DROP DATABASE IF EXISTS {_ident(db)};")
        L.append(f"CREATE DATABASE {_ident(db)} CHARACTER SET utf8mb4;")
        rows = self.rows(name, today)
        for table, spec in per["tables"].items():
            cols = ["id INT PRIMARY KEY AUTO_INCREMENT"]
            fks = []
            for col, gen in spec["cols"].items():
                kind, _, arg = str(gen).partition(":")
                cols.append(f"{_ident(col)} {TYPES[kind]}")
                if kind == "fk":
                    fks.append(f"FOREIGN KEY ({_ident(col)}) REFERENCES {_ident(db)}.{_ident(arg)}(id)")
            L.append(f"CREATE TABLE {_ident(db)}.{_ident(table)} ({', '.join(cols + fks)});")
            names = ", ".join(["id"] + [_ident(c) for c in spec["cols"]])
            data = rows[table]
            for s in range(0, len(data), 50):
                vals = ",\n".join("(" + ", ".join([str(s + j + 1)] + [_q(r[c]) for c in spec["cols"]]) + ")"
                                  for j, r in enumerate(data[s:s + 50]))
                L.append(f"INSERT INTO {_ident(db)}.{_ident(table)} ({names}) VALUES\n{vals};")
        L.append(f"CREATE TABLE {_ident(db)}.`audit_log` (id INT PRIMARY KEY AUTO_INCREMENT, ts DATETIME, "
                 f"user VARCHAR(40), action VARCHAR(20), detail VARCHAR(200));")
        aud = self.audit_rows(name, today, until)
        if aud:
            L.append(f"INSERT INTO {_ident(db)}.`audit_log` (ts, user, action, detail) VALUES\n" +
                     ",\n".join(f"({_q(r['ts'])}, {_q(r['user'])}, {_q(r['action'])}, {_q(r['detail'][:200])})"
                                 for r in aud) + ";")
        acc = per["account"]
        L.append(f"CREATE OR REPLACE USER {_q(lure['user'])}@'%' IDENTIFIED BY {_q(lure['password'])};")
        for d in ([self.base_db] if self.base_db else []) + [db]:
            L.append(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {_ident(d)}.* TO {_q(lure['user'])}@'%';")
        L += [
              f"CREATE OR REPLACE USER {_q(acc['user'])}@'%' IDENTIFIED BY {_q(acc['password'])};",
              f"GRANT SELECT ON {_ident(db)}.* TO {_q(acc['user'])}@'%';",
              "FLUSH PRIVILEGES;"]
        return "\n".join(L) + "\n"

    def web_files(self, name, today=None, ctx=None):
        per, lure, org = self.cfg["personas"][name], self.lure, self.org
        app, db, acc = per["app"], per["db"], per["account"]
        slug = db.replace("_", "-")
        files = {
            "index.html": f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{org} - {app}</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto">
<h1>{org} {app}</h1>
<p>{per['blurb']} <a href="/admin/">Administration area</a>.</p>
<p style="color:#888;font-size:12px">&copy; {org} IT</p>
</body></html>
""",
            "admin/index.html": f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{org} - {app} - Sign in</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:60px auto">
<h2>{app} administration</h2>
<form method="post" action="/admin/login">
  <p><label>Username<br><input name="username" autocomplete="username"></label></p>
  <p><label>Password<br><input name="password" type="password" autocomplete="current-password"></label></p>
  <p><button type="submit">Sign in</button></p>
</form>
<p style="color:#888;font-size:12px">Authorized personnel only.</p>
</body></html>
""",
            "robots.txt": f"User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /logs/\nDisallow: /api/{slug}/\n",
            ".env": (f"APP_NAME=\"{app}\"\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_URL={lure['app_url']}\n"
                     f"DB_CONNECTION=mysql\nDB_HOST={lure['db_host']}\nDB_PORT=3306\nDB_DATABASE={db}\n"
                     f"DB_USERNAME={lure['user']}\nDB_PASSWORD={lure['password']}\n"
                     f"MAIL_HOST={lure['mail_host']}\nMAIL_FROM=no-reply@{slug}.internal\n"),
            "backup/config.php.bak": (f"<?php\n// {app} config - backup before migration\n"
                                      f"$db_host = '{lure['db_host']}';\n$db_name = '{db}';\n"
                                      f"$db_user = '{acc['user']}';\n$db_pass = '{acc['password']}';\n"
                                      f"$admin_email = 'it-admin@{slug}.internal';\n"),
        }
        readme = self.llm_text(name, "readme", today or datetime.date.today())
        if readme:
            files["docs/README.md"] = readme
        ctx = ctx or {}
        files["logs/app.log"] = self.app_log(name, ctx.get("epoch", 0), ctx.get("started") or time.time(),
                                             ctx.get("ticks", []))
        for path, text in (per.get("files") or {}).items():
            files[path.lstrip("/")] = text
        return files

    def web_tar(self, name, today=None, ctx=None):
        buf = io.BytesIO()
        mtime = time.time() - 86400 * 3
        last = max([t for _, t in (ctx or {}).get("ticks", [])] or [(ctx or {}).get("started") or time.time()])
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for path, text in sorted(self.web_files(name, today, ctx).items()):
                data = text.encode()
                ti = tarfile.TarInfo(path)
                ti.size, ti.mode = len(data), 0o644
                ti.mtime = last if path == "logs/app.log" else mtime
                tar.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    def payload(self, svc, name, ctx=None, today=None):
        ctx = ctx or {}
        today = today or (datetime.date.fromtimestamp(ctx["started"]) if ctx.get("started") else datetime.date.today())
        key = (svc, name, today, ctx.get("epoch"), ctx.get("started"), tuple(map(tuple, ctx.get("ticks", []))))
        if key not in self._cache:
            if len(self._cache) > 64:
                self._cache.clear()
            self._cache[key] = ((self.sql(name, today, ctx.get("started")) + self.tick_sql(name, ctx.get("epoch", 0), ctx.get("ticks", []))).encode()
                                if svc == "sql" else self.web_tar(name, today, ctx))
        return self._cache[key]

    def digest(self, svc, name, ctx=None, today=None):
        return hashlib.sha256(self.payload(svc, name, ctx, today)).hexdigest()[:16]


class Mtd:

    def __init__(self, personas, pool=None, real_ports=(), persona_period_s=7 * 86400, persona_jitter_s=86400,
                 tick_s=1800, tick_jitter_s=600, idle_s=600, max_defer_s=3600, rng=None, clock=time.time,
                 state_path=None):
        self.p = personas
        self.pool = {s: [int(x) for x in ports if int(x) not in set(real_ports)]
                     for s, ports in (pool or DEFAULT_POOL).items() if s in CONTENT_SVCS}
        self.period, self.jitter = float(persona_period_s), float(persona_jitter_s)
        self.tick_s, self.tick_jitter = float(tick_s), float(tick_jitter_s)
        self.state_path = state_path
        self.idle, self.max_defer = float(idle_s), float(max_defer_s)
        self.rng = rng or random.SystemRandom()
        self.clock = clock
        self.lock = threading.Lock()
        self.epoch = None
        self.closed = {}
        self.pins = {}
        self.deferred_since = None
        self.recent = []
        self.last_id = 0

    def alias_ports(self):
        return {p: s for s, ports in self.pool.items() for p in ports}

    def open_ports(self, ip=None):
        with self.lock:
            src = self.pins.get(ip, self.epoch) if ip else self.epoch
            view = (src or {}).get("view", {})
            return {p: s for s, ports in view.items() for p in ports}

    def stale_since(self, port):
        with self.lock:
            return self.closed.get(port)

    def next_delay(self):
        return max(60.0, self.period + self.rng.uniform(-self.jitter, self.jitter))

    def next_tick_delay(self):
        return max(30.0, self.tick_s + self.rng.uniform(-self.tick_jitter, self.tick_jitter))

    def ctx(self, pin=None):
        with self.lock:
            src = pin if pin is not None else self.epoch
            if src is None:
                return None
            return {"persona": src["persona"], "epoch": src.get("epoch", src.get("id")),
                    "started": src["started"], "ticks": [list(t) for t in src.get("ticks", [])]}

    def add_tick(self):
        now = self.clock()
        with self.lock:
            ep = self.epoch
            n = len(ep["ticks"]) + 1
            ep["ticks"].append([n, now])
            one = {"persona": ep["persona"], "epoch": ep["id"], "started": ep["started"], "ticks": [[n, now]]}
        self.save()
        return ep["persona"], one, self.ctx()

    def save(self):
        if not self.state_path:
            return
        with self.lock:
            st = {"epoch": self.epoch, "recent": self.recent,
                  "closed": {str(p): t for p, t in self.closed.items()}}
        tmp = self.state_path + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(st, f)
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    def load(self):
        if not self.state_path:
            return False
        try:
            with open(self.state_path) as f:
                st = json.load(f)
        except (OSError, ValueError):
            return False
        ep = st.get("epoch")
        now = self.clock()
        with self.lock:
            self.recent = list(st.get("recent") or [])
            self.closed = {int(p): t for p, t in (st.get("closed") or {}).items()}
            self.last_id = int((ep or {}).get("id", 0))
            if ep and ep.get("persona") in self.p and now < ep.get("rotate_at", 0):
                ep["view"] = {s: [p for p in v if p in self.pool.get(s, [])] for s, v in ep["view"].items()}
                self.epoch = ep
                return True
            if ep:
                for ports in (ep.get("view") or {}).values():
                    for p in ports:
                        self.closed[int(p)] = ep.get("rotate_at", now)
        return False

    def plan(self):
        with self.lock:
            cur = self.epoch
        recent = set(self.recent[-2:]) | ({cur["persona"]} if cur else set())
        others = [n for n in self.p.names if n not in recent] or \
                 [n for n in self.p.names if cur is None or n != cur["persona"]]
        persona = self.rng.choice(others)
        old = {s: sorted(v) for s, v in (cur or {}).get("view", {}).items()}
        for _ in range(50):
            view = {s: sorted(p for p in ports if self.rng.random() < 0.5) for s, ports in self.pool.items()}
            if view != old or not any(self.pool.values()):
                break
        return {"id": (cur["id"] if cur else self.last_id) + 1, "persona": persona, "view": view,
                "started": None, "ticks": []}

    def commit(self, ep):
        now = self.clock()
        with self.lock:
            old = self.epoch
            before = {p for ports in (old or {}).get("view", {}).values() for p in ports}
            after = {p for ports in ep["view"].values() for p in ports}
            for p in before - after:
                self.closed[p] = now
            for p in after:
                self.closed.pop(p, None)
            start = ep.get("started") or now
            self.epoch = dict(ep, started=start, ticks=[], rotate_at=start + self.next_delay())
            self.recent = (self.recent + [ep["persona"]])[-5:]
            self.deferred_since = None
        self.save()
        return old

    def port_diff(self, ep):
        with self.lock:
            cur = self.epoch
        before = {p: s for s, ports in (cur or {}).get("view", {}).items() for p in ports}
        after = {p: s for s, ports in ep["view"].items() for p in ports}
        return ({p: s for p, s in after.items() if p not in before},
                {p: s for p, s in before.items() if p not in after})

    def pin(self, ip):
        now = self.clock()
        with self.lock:
            if self.epoch is None:
                return None
            pn = self.pins.get(ip)
            if pn is None:
                pn = self.pins[ip] = {"persona": self.epoch["persona"],
                                      "view": {s: list(v) for s, v in self.epoch["view"].items()},
                                      "epoch": self.epoch["id"], "started": self.epoch["started"],
                                      "ticks": [list(t) for t in self.epoch.get("ticks", [])],
                                      "created": now, "last_seen": now}
            pn["last_seen"] = now
            return {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
                    for k, v in pn.items()}

    def touch(self, ip):
        with self.lock:
            if ip in self.pins:
                self.pins[ip]["last_seen"] = self.clock()

    def expire_pins(self, ips_with_decoys):
        now, gone = self.clock(), []
        with self.lock:
            for ip, pn in list(self.pins.items()):
                if ip not in ips_with_decoys and now - pn["last_seen"] > self.idle:
                    gone.append(ip)
                    del self.pins[ip]
        return gone

    def engaged(self):
        with self.lock:
            return sorted(self.pins)

    def may_rotate(self, busy):
        now = self.clock()
        if not busy:
            return True, False
        with self.lock:
            if self.deferred_since is None:
                self.deferred_since = now
            waited = now - self.deferred_since
        return (True, True) if waited >= self.max_defer else (False, False)
