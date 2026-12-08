import subprocess

HELPER = "/usr/local/sbin/acdf-peer"


class NoPeerGuard:
    active = False
    def init(self): return None
    def link(self, decoy_id, addr, own, shared): return 0
    def remove(self, decoy_id): return None


class PeerGuard:
    active = True

    def __init__(self, helper=HELPER, run=None):
        self.helper = helper
        self._run = run or (lambda args: subprocess.run(["sudo", "-n", self.helper] + args, capture_output=True,
                                                         text=True, timeout=10, start_new_session=True))

    def _call(self, *args):
        r = self._run(list(args))
        if r.returncode != 0:
            raise RuntimeError(f"acdf-peer {' '.join(args)}: {(r.stderr or r.stdout).strip()}")
        return r

    def init(self):
        self._call("init")

    def link(self, decoy_id, addr, own, shared):
        n = 0
        try:
            for d2, a2 in own:
                tag = f"{decoy_id}:{d2}"
                self._call("allow", addr, a2, tag)
                self._call("allow", a2, addr, tag)
                n += 2
            for a2 in shared:
                self._call("allow", addr, a2, f"{decoy_id}:shared")
                n += 1
        except Exception:
            try:
                self.remove(decoy_id)
            except Exception:
                pass
            raise
        return n

    def remove(self, decoy_id):
        self._call("remove", decoy_id)
