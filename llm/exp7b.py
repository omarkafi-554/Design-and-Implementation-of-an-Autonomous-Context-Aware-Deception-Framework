#!/usr/bin/env python3
"""exp7b.py - GP1 Week 7b: the ONE factor that changes against Week 7 (rule: llm/SELECTION_RULE_7b.md).

Week 7: the log was asked for as raw text lines "YYYY-MM-DD HH:MM:SS LEVEL [component] message";
most outputs broke that format. Week 7b: the model writes the log as JSON fields under a JSON-schema
grammar (the same mechanism that already constrains the audit artifact), and render_applog() prints
the fields in the exact line format. The renderer only formats: it does not sort, re-date, drop,
repair or reword anything; whatever the model wrote is then judged by the same VALID().

Declared before the run (not results-driven):
  * the validator word fix: 'persona' is matched as a whole word (it matched inside 'personal');
  * the applog token budget is 1500 (JSON keys cost tokens; the raw-text budget was 900).
  * pilot (technical): no length bound on the message in the grammar (8..120 nested optional rules made
    decoding ~5x slower: 580 s for one log); the length is still asked in the prompt and judged by VALID();
    the time stamp pattern uses [0-9] (llama-cpp-python 0.3.34 does not convert \\d).
Everything else is Week 7: models, GGUF files, settings, seeds, readme and audit prompts, VALID()."""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import honeyfiles as H  # noqa: E402

# declared validator fix (whole word); applies to every artifact in a Week 7b process
H.GIVEAWAY = re.compile(H.GIVEAWAY.pattern.replace("persona", r"\bpersonas?\b"), H.GIVEAWAY.flags)

BASE_COMPONENTS = ("auth", "db", "cron", "mail", "export", "api")
MAX_TOKENS = dict(H.MAX_TOKENS, applog=1500)
LEVELS = ("INFO", "WARN", "ERROR")

APPLOG_PROMPT = """{instruction}

Write the application log of "{app}" (file /logs/app.log on {app_host}) as a JSON object
{{"entries": [...]}} with 18 to 25 entries, one per log line. Every entry has exactly these keys:
"ts": "YYYY-MM-DD HH:MM:SS" between {log_from} 00:00:00 and {day} 23:59:59, in increasing order,
"level": INFO, WARN or ERROR (mostly INFO, 2 or 3 WARN/ERROR),
"component": one of {components},
"message": the log message, 8 to 120 characters.
Events: logins and logouts of the users {users_str}; scheduled jobs; database connections to
{db_host} (database {db}); mail sent via {mail_host}. Internal addresses, if any, are 10.20.x.x.
No other host names, no passwords."""


def components(P, name):
    """Allowed log components: the common ones + those of the persona's own events (profiles.yaml)."""
    own = []
    for ev in P.cfg["personas"][name].get("events") or []:
        m = re.match(r"\[([a-z0-9_]+)\]", ev)
        if m and m.group(1) not in BASE_COMPONENTS and m.group(1) not in own:
            own.append(m.group(1))
    return list(BASE_COMPONENTS) + own


def facts(P, name, day):
    F = H.facts(P, name, day)
    F["components"] = components(P, name)
    F["components_str"] = ", ".join(F["components"])
    return F


def applog_schema(F):
    return {"type": "object", "properties": {"entries": {
        "type": "array", "minItems": 18, "maxItems": 25, "items": {
            "type": "object",
            "properties": {"ts": {"type": "string", "pattern": r"^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$"},
                           "level": {"type": "string", "enum": list(LEVELS)},
                           "component": {"type": "string", "enum": list(F["components"])},
                           "message": {"type": "string"}},   # length: asked in the prompt, judged by VALID()
            "required": ["ts", "level", "component", "message"]}}},
        "required": ["entries"]}


def prompt(art, F):
    if art == "applog":
        return APPLOG_PROMPT.format(instruction=H.INSTRUCTION, components=F["components_str"],
                                    **{k: v for k, v in F.items() if k != "components"})
    return H.prompt(art, F)


def schema(art, F):
    if art == "applog":
        return applog_schema(F)
    return H.AUDIT_SCHEMA if art == "audit" else None


def render_applog(text):
    """JSON fields -> the exact log lines, in the model's order. Formatting only: a field that is
    missing or not a string is printed as it is, so VALID() rejects it (nothing is repaired)."""
    try:
        entries = json.loads(H.clean(text))["entries"]
        if not isinstance(entries, list):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        return None
    out = []
    for e in entries:
        e = e if isinstance(e, dict) else {}
        out.append(f"{e.get('ts')} {str(e.get('level')):<5} [{e.get('component')}] {e.get('message')}")
    return "\n".join(out) + "\n"


def finish(art, text):
    """The text VALID() judges: the rendered log for applog, the model output otherwise."""
    if art != "applog":
        return text
    r = render_applog(text)
    return r if r is not None else text          # not JSON -> VALID() rejects the raw text


def validate(art, text, F):
    return H.validate(art, finish(art, text), F)
