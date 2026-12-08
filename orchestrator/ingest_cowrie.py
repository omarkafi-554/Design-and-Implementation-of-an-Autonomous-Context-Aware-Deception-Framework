#!/usr/bin/env python3
import argparse
import json
import os
import queue
import threading

from tail import Tail, ts

DEFAULT_PATH = os.path.expanduser("~/cowrie/var/log/cowrie/cowrie.json")
WANTED = {"cowrie.session.connect", "cowrie.login.success", "cowrie.login.failed",
          "cowrie.command.input", "cowrie.session.closed", "cowrie.log.closed",
          "cowrie.client.version", "cowrie.direct-tcpip.request",
          "cowrie.session.file_download", "cowrie.session.file_upload"}
FILE_EVENTS = {"cowrie.session.file_download", "cowrie.session.file_upload"}


def cowrie_home(path):
    return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(path)))))


class CowrieReader:
    def __init__(self, q, path=DEFAULT_PATH, from_start=False, home=None):
        self.q, self.path = q, path
        self.home = home or cowrie_home(path)
        self.tail = Tail(path, from_start=from_start)
        self.n_events, self.n_bad, self.n_skipped = 0, 0, 0

    def parse(self, line):
        if not line.strip():
            return None
        try:
            ev = json.loads(line)
            if ev.get("eventid") not in WANTED or not ev.get("session"):
                self.n_skipped += 1
                return None
            if ev["eventid"] in FILE_EVENTS and ev.get("outfile") and not os.path.isabs(ev["outfile"]):
                ev["outfile"] = os.path.join(self.home, ev["outfile"])
            return ("COWRIE_EVENT", ts(ev["timestamp"]), ev)
        except (ValueError, KeyError, TypeError):
            self.n_bad += 1
            return None

    def run(self, stop=None):
        for line in self.tail.lines(stop):
            item = self.parse(line)
            if item:
                self.q.put(item)
                self.n_events += 1

    def start(self, stop):
        t = threading.Thread(target=self.run, args=(stop,), name="cowrie-reader", daemon=True)
        t.start()
        return t


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default=DEFAULT_PATH)
    ap.add_argument("--from-start", action="store_true")
    a = ap.parse_args()
    q, stop = queue.Queue(), threading.Event()
    r = CowrieReader(q, a.path, a.from_start)
    r.start(stop)
    print(f"[+] following {a.path} (Ctrl+C to stop)")
    try:
        while True:
            kind, t, ev = q.get()
            extra = ev.get("input") or ev.get("username") or ev.get("src_ip") or ""
            print(f"{t:.3f}  {ev['session']}  {ev['eventid']:28s} {extra}")
    except KeyboardInterrupt:
        stop.set()
        print(f"\n[+] events {r.n_events}, malformed {r.n_bad}, other types {r.n_skipped}, "
              f"rotations {r.tail.rotations}")
