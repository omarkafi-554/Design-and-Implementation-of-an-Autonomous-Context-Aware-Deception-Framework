#!/usr/bin/env python3
import os
import time
from datetime import datetime


def ts(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()


class Tail:
    def __init__(self, path, from_start=False, poll=0.2):
        self.path, self.poll = path, poll
        self.f, self.ino, self.buf = None, None, ""
        self.rotations = 0
        self._open(seek_end=not from_start)

    def _open(self, seek_end):
        try:
            f = open(self.path, "r", encoding="utf-8", errors="replace")
        except FileNotFoundError:
            self.f, self.ino = None, None
            return
        if self.f:
            self.f.close()
        self.f, self.ino, self.buf = f, os.fstat(f.fileno()).st_ino, ""
        if seek_end:
            self.f.seek(0, os.SEEK_END)

    def _rotated_or_truncated(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return False
        if st.st_ino != self.ino:
            return "rotated"
        if st.st_size < self.f.tell():
            return "truncated"
        return False

    def lines(self, stop=None):
        while stop is None or not stop.is_set():
            if self.f is None:
                self._open(seek_end=False)
                if self.f is None:
                    time.sleep(self.poll)
                    continue
            chunk = self.f.readline()
            if chunk:
                self.buf += chunk
                if self.buf.endswith("\n"):
                    line, self.buf = self.buf[:-1], ""
                    yield line
                continue
            change = self._rotated_or_truncated()
            if change == "rotated":
                self.rotations += 1
                self._open(seek_end=False)
            elif change == "truncated":
                self.f.seek(0)
                self.buf = ""
            else:
                time.sleep(self.poll)
