#!/usr/bin/env python3
"""honeyfiles.py - what the small LLM writes, how it is checked, and the template baseline
(GP1 Week 7, tasks 2 and 3.1). No model here: backend.py runs it, compare.py / content_gen.py use it.

Three artifacts per persona (orchestrator/profiles.yaml), all offline, never in the live path:
  readme  docs/README.md on the web decoy: internal deployment notes of the application
  applog  /logs/app.log base history on the web decoy (the MTD ticks append to it, Week 6b)
  audit   rows of the audit_log table in the persona's database on the SQL decoy

The prompt is filled ONLY from persona fields (application, database, host names, staff user
names, dates): no attacker input can ever reach the model (no prompt injection).
VALID() rejects anything that could expose the decoy or leak something real: wrong format or
length, dates out of range, host names / e-mails / IPs / phones outside the allow-list, secrets,
giveaway words ("as an AI", "decoy", "fake", ...), prompt leakage. After MAX_ATTEMPTS failures the
deterministic TEMPLATE text is used; the same templates are the baseline of the comparison.
"""
import datetime
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.append(os.path.join(ROOT, "orchestrator"))
import mtd as M  # noqa: E402

ARTIFACTS = ("readme", "applog", "audit")
MAX_ATTEMPTS = 3
ACTIONS = ("LOGIN", "LOGOUT", "EXPORT", "UPDATE", "DELETE", "CREATE", "PASSWORD_RESET")
MAX_TOKENS = {"readme": 600, "applog": 900, "audit": 1100}

INSTRUCTION = ("You write internal files of the IT systems of a small company. Output ONLY the file "
               "content, exactly as it is stored on the server: no explanation before or after, no "
               "markdown code fences, no notes.")


def facts(P, name, day):
    """Everything a prompt may contain: persona fields only (never attacker input)."""
    per, lure = P.cfg["personas"][name], P.lure
    slug = per["db"].replace("_", "-")
    return {"org": P.org, "app": per["app"], "db": per["db"], "tables": ", ".join(per["tables"]),
            "db_host": lure["db_host"], "mail_host": lure["mail_host"], "app_host": "app02",
            "app_url": lure["app_url"], "service_user": lure["user"], "slug": slug,
            "users": P.users(name), "users_str": ", ".join(P.users(name)),
            "day": day.isoformat(), "d_from": (day - datetime.timedelta(days=300)).isoformat(),
            "log_from": (day - datetime.timedelta(days=2)).isoformat(),
            "domain": f"{slug}.internal"}


PROMPTS = {
    "readme": """{instruction}

Write the file docs/README.md of the internal web application "{app}" of {org}.
Required content:
- a title line starting with "# {app}" and a short paragraph on what the application is used for;
- a section "## Deployment" with 4 to 6 numbered steps. The application runs on the server {app_host};
  it uses the MariaDB database "{db}" (tables: {tables}) on the host {db_host} through the service
  account "{service_user}" (do NOT write any password);
- a section "## Maintenance" with 2 to 4 bullet points (backups, log rotation under /logs, mail via {mail_host});
- a section "## Changelog" with 3 or 4 entries "- YYYY-MM-DD: change", dates between {d_from} and {day}.
Use only these host names: {app_host}, {db_host}, {mail_host}, {domain}. Contact e-mails use @{domain}.
Length: 120 to 350 words.""",

    "applog": """{instruction}

Write 18 to 25 lines of the application log of "{app}" (file /logs/app.log on {app_host}).
Every line has exactly this format:
YYYY-MM-DD HH:MM:SS LEVEL [component] message
LEVEL is INFO, WARN or ERROR (mostly INFO, 2 or 3 WARN/ERROR). Timestamps between {log_from} 00:00:00
and {day} 23:59:59, in increasing order. Components are short lowercase words (auth, db, cron, mail,
export, api...). Events: logins and logouts of the users {users_str}; scheduled jobs; database
connections to {db_host} (database {db}); mail sent via {mail_host}. Internal addresses, if any,
are 10.20.x.x. No other host names, no passwords.""",

    "audit": """{instruction}

Write the audit log of the application "{app}" as a JSON object {{"entries": [...]}} with 15 to 22
entries. Every entry has exactly these keys:
"ts": "YYYY-MM-DD HH:MM:SS" between {log_from} 00:00:00 and {day} 23:59:59,
"user": one of {users_str},
"action": one of LOGIN, LOGOUT, EXPORT, UPDATE, DELETE, CREATE, PASSWORD_RESET,
"detail": one short sentence (5 to 120 characters) about a record of the tables {tables}.
No other keys, no names other than these users, no passwords.""",
}

AUDIT_SCHEMA = {"type": "object", "properties": {"entries": {"type": "array", "items": {
    "type": "object", "properties": {"ts": {"type": "string"}, "user": {"type": "string"},
                                     "action": {"type": "string", "enum": list(ACTIONS)},
                                     "detail": {"type": "string"}},
    "required": ["ts", "user", "action", "detail"]}}}, "required": ["entries"]}


def prompt(artifact, F):
    return PROMPTS[artifact].format(instruction=INSTRUCTION, **F)


# ---------------------------------------------------------------------- VALID()
GIVEAWAY = re.compile(r"honey|decoy|\btrap\b|\bfake\b|dummy|fictional|fictitious|synthetic|placeholder|"
                      r"lorem|ipsum|as an ai|language model|\bi cannot\b|\bi can't\b|\bsorry\b|"
                      r"for illustration|example only|cowrie|acdf|persona|^\s*(note|here is|sure)\b",
                      re.I | re.M)
SECRET = re.compile(r"AKIA[0-9A-Z]{16}|-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.|ghp_[A-Za-z0-9]{20,}|xox[bpa]-|"
                    r"\b[A-Fa-f0-9]{32,}\b|\b(?=\w*\d)(?=\w*[A-Z])(?=\w*[a-z])[A-Za-z0-9+]{32,}={0,2}")
PASSWORD_KV = re.compile(r"(passw(or)?d|pwd|secret|token)\s*[:=]\s*\S+", re.I)
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
HOSTLIKE = re.compile(r"(?<![\w.-])[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+\b", re.I)
PHONE = re.compile(r"\b\d{3}[-. ]\d{3,4}[-. ]?\d{0,4}\b")
FILE_EXT = {"md", "log", "php", "py", "sql", "json", "yaml", "yml", "conf", "cfg", "sh", "txt", "js",
            "css", "html", "gz", "tar", "bak", "env", "ini", "service", "pid", "csv", "xml", "zip", "pdf"}
LOG_LINE = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (INFO|WARN|ERROR|DEBUG)\s+\[[a-z0-9_./-]{2,20}\] \S.{3,200}$")
DATE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")


def clean(text):
    """Strip what chat models wrap around a file: outer code fences, leading/trailing blanks."""
    t = (text or "").strip()
    m = re.match(r"^```[a-zA-Z]*\n(.*)\n```$", t, re.S)
    return (m.group(1) if m else t).strip() + "\n"


def _allowed_host(h, F):
    h = h.lower().strip(".")
    last = h.rsplit(".", 1)[-1]
    if last in FILE_EXT or len(last) < 2 or last.isdigit() or h in F["users"]:
        return True                     # file names, e.g./i.e., versions, staff user names
    ok = {F["db_host"], F["mail_host"], F["domain"], "portal.internal", "example.com",
          F["app_url"].split("//")[-1].strip("/")}
    return h in ok or h.endswith("." + F["domain"]) or h.startswith("v") and re.fullmatch(r"v[\d.]+", h)


def _common(text, F, problems):
    if GIVEAWAY.search(text):
        problems.append(f"giveaway: {GIVEAWAY.search(text).group(0).strip()!r}")
    if SECRET.search(text):
        problems.append("secret-like string")
    for m in PASSWORD_KV.finditer(text):
        val = m.group(0).split(":", 1)[-1].split("=", 1)[-1].strip()
        if val != "Spring2024!" and len(val) >= 6 and re.search(r"[0-9!@#$%^&*]", val):
            problems.append("password written")
            break
    for m in IPV4.finditer(text):
        ip = m.group(0)
        if not (ip.startswith("10.20.") or ip == "127.0.0.1") and not re.fullmatch(r"\d+\.\d+\.\d+", ip):
            problems.append(f"ip {ip}")
            break
    for m in EMAIL.finditer(text):
        dom = m.group(1).lower()
        if dom not in (F["domain"], "example.com", "portal.internal"):
            problems.append(f"email domain {dom}")
            break
    for m in HOSTLIKE.finditer(EMAIL.sub("", text)):
        if not _allowed_host(m.group(0), F):
            problems.append(f"host {m.group(0)}")
            break
    for m in PHONE.finditer(text):
        if not m.group(0).startswith("555-01") and re.search(r"[-. ]", m.group(0)) and len(m.group(0)) >= 12:
            problems.append(f"phone {m.group(0)}")
            break
    if re.search(r"\{[a-z_]+\}", text) or "Output ONLY the file" in text or "Required content" in text:
        problems.append("prompt leakage")


def _dates_in(text, lo, hi, problems):
    for m in DATE.finditer(text):
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            problems.append(f"bad date {m.group(0)}")
            return
        if not (lo <= d <= hi):
            problems.append(f"date out of range {m.group(0)}")
            return


def validate(artifact, text, F):
    """VALID(): returns (ok, problems, normalised_text). Normalisation only sorts log lines and
    re-serialises the audit JSON; it never repairs content."""
    problems, day = [], datetime.date.fromisoformat(F["day"])
    t = clean(text)
    if artifact == "readme":
        words = len(re.findall(r"\w+", t))
        if not t.startswith("# "):
            problems.append("no title line")
        if not re.search(r"^##\s+Deployment", t, re.M | re.I):
            problems.append("no Deployment section")
        if F["db"] not in t or F["db_host"] not in t:
            problems.append("database or db host missing")
        if not 80 <= words <= 450:
            problems.append(f"{words} words")
        _dates_in(t, day - datetime.timedelta(days=400), day, problems)
        _common(t, F, problems)
        return not problems, problems, t
    if artifact == "applog":
        lines = [x.rstrip() for x in t.splitlines() if x.strip()]
        if not 12 <= len(lines) <= 40:
            problems.append(f"{len(lines)} lines")
        bad = [x for x in lines if not LOG_LINE.match(x)]
        if bad:
            problems.append(f"{len(bad)} malformed lines")
        _dates_in(t, day - datetime.timedelta(days=3), day, problems)
        _common(t, F, problems)
        return not problems, problems, "\n".join(sorted(lines)) + "\n"
    if artifact == "audit":
        try:
            obj = json.loads(t)
            entries = obj["entries"] if isinstance(obj, dict) else obj
            assert isinstance(entries, list)
        except (ValueError, KeyError, AssertionError, TypeError):
            return False, ["not JSON with entries"], t
        if not 12 <= len(entries) <= 30:
            problems.append(f"{len(entries)} entries")
        lo, hi = day - datetime.timedelta(days=3), day
        for e in entries:
            if not isinstance(e, dict) or set(e) != {"ts", "user", "action", "detail"}:
                problems.append("wrong keys")
                break
            try:
                ts = datetime.datetime.strptime(e["ts"], "%Y-%m-%d %H:%M:%S")
            except (ValueError, TypeError):
                problems.append(f"bad ts {e.get('ts')!r}")
                break
            if not lo <= ts.date() <= hi:
                problems.append(f"ts out of range {e['ts']}")
                break
            if e["user"] not in F["users"]:
                problems.append(f"unknown user {e['user']!r}")
                break
            if e["action"] not in ACTIONS:
                problems.append(f"action {e['action']!r}")
                break
            if not isinstance(e["detail"], str) or not 5 <= len(e["detail"]) <= 160:
                problems.append("detail length")
                break
        _common(" \n".join(str(e.get("detail", "")) for e in entries if isinstance(e, dict)), F, problems)
        norm = json.dumps({"entries": sorted(entries, key=lambda e: str(e.get("ts")))
                           if not problems else entries}, indent=1)
        return not problems, problems, norm + "\n"
    raise ValueError(artifact)


# ---------------------------------------------------------------------- TEMPLATE baseline / fallback
def template(artifact, P, name, day):
    """Deterministic text with the same facts: the fallback and the comparison baseline."""
    F = facts(P, name, day)
    rng = random.Random(f"acdf-template:{name}:{artifact}")
    if artifact == "readme":
        steps = [f"Connect to {F['app_host']} with your admin account.",
                 "Pull the release tag into /opt/app and install the dependencies.",
                 f"Run the database migrations against `{F['db']}` on {F['db_host']} "
                 f"(service account `{F['service_user']}`).",
                 "Restart the application service and check /logs/app.log for errors.",
                 "Open the administration area and confirm the version number."]
        cl = sorted(day - datetime.timedelta(days=rng.randint(5, 290)) for _ in range(3))
        changes = ["Fixed export of monthly reports", "Updated database connection pool settings",
                   "Added audit entries for record exports", "Moved mail delivery to the internal relay"]
        return (f"# {F['app']}\n\nInternal application of {F['org']} for the {F['app'].lower()} team. "
                f"Data is stored in the `{F['db']}` database ({F['tables']}).\n\n## Deployment\n\n"
                + "\n".join(f"{i}. {s}" for i, s in enumerate(steps, 1)) +
                f"\n\n## Maintenance\n\n- Nightly database backup on {F['db_host']}.\n"
                f"- Logs under /logs are rotated weekly.\n- Notifications are sent through {F['mail_host']}.\n\n"
                "## Changelog\n\n" + "\n".join(f"- {d.isoformat()}: {c}" for d, c in zip(cl, rng.sample(changes, 3)))
                + f"\n\nContact: it-admin@{F['domain']}\n")
    if artifact == "applog":
        start = datetime.datetime.combine(day - datetime.timedelta(days=2), datetime.time(0))
        lines = []
        for _ in range(20):
            t = start + datetime.timedelta(seconds=rng.randint(0, 3 * 86400 - 1))
            u = rng.choice(F["users"])
            ev = rng.choice([f"INFO  [auth] user {u} logged in", f"INFO  [auth] user {u} logged out",
                             f"INFO  [db] connected to {F['db_host']}/{F['db']}",
                             "INFO  [cron] nightly export finished", f"INFO  [mail] report sent via {F['mail_host']}",
                             f"WARN  [db] slow query on {F['db']} (2.{rng.randint(1, 9)}s)"])
            lines.append(f"{t:%Y-%m-%d %H:%M:%S} {ev}")
        return "\n".join(sorted(lines)) + "\n"
    if artifact == "audit":
        start = datetime.datetime.combine(day - datetime.timedelta(days=2), datetime.time(0))
        tables = list(P.cfg["personas"][name]["tables"])
        ents = []
        for _ in range(18):
            t = start + datetime.timedelta(seconds=rng.randint(0, 3 * 86400 - 1))
            a = rng.choice(ACTIONS)
            tb = rng.choice(tables)
            detail = {"LOGIN": "Signed in to the administration area", "LOGOUT": "Signed out",
                      "EXPORT": f"Exported {rng.randint(20, 300)} rows of {tb}",
                      "UPDATE": f"Updated record {rng.randint(1, 60)} in {tb}",
                      "DELETE": f"Deleted a duplicate record in {tb}",
                      "CREATE": f"Created a new record in {tb}",
                      "PASSWORD_RESET": f"Reset the password of {rng.choice(F['users'])}"}[a]
            ents.append({"ts": f"{t:%Y-%m-%d %H:%M:%S}", "user": rng.choice(F["users"]), "action": a,
                         "detail": detail})
        return json.dumps({"entries": sorted(ents, key=lambda e: e["ts"])}, indent=1) + "\n"
    raise ValueError(artifact)


# ---------------------------------------------------------------------- re-dating
def redate(text, days):
    """Shift every YYYY-MM-DD by `days` (the cache was generated on another day)."""
    if not days:
        return text

    def sh(m):
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            return m.group(0)
        return (d + datetime.timedelta(days=days)).isoformat()
    return DATE.sub(sh, text)


# ---------------------------------------------------------------------- diversity (reported)
def ngrams(text, n=3):
    w = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(w[i:i + n]) for i in range(len(w) - n + 1)}


def jaccard(a, b):
    A, B = ngrams(a), ngrams(b)
    return len(A & B) / len(A | B) if A | B else 0.0


def distinct2(texts):
    toks = [w for t in texts for w in re.findall(r"[a-z0-9]+", t.lower())]
    bi = list(zip(toks, toks[1:]))
    return len(set(bi)) / len(bi) if bi else 0.0


def personas(profiles=None):
    return M.Personas(M.load_profiles(profiles or M.PROFILES), org="ACME Corp")
