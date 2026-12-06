#!/usr/bin/env python3
KEEP, DEPLOY, REUSE, LOG_PROBE, IGNORE = "KEEP_IN_COWRIE", "DEPLOY", "REUSE", "LOG_PROBE", "IGNORE"
SHARED, SHARED_DOWN = "SHARED_ANSWER", "SHARED_DOWN"

HIGH_RISK = {"ssh", "telnet", "ftp", "rsh", "rlogin"}
MEDIUM_RISK = {"http", "https", "smtp", "pop3", "imap", "rdp", "vnc"}


def risk(service):
    s = (service or "").lower()
    return "HIGH" if s in HIGH_RISK else "MEDIUM" if s in MEDIUM_RISK else "LOW"


def _result(action, base, why, svc=None, profile=None):
    return {"action": action, "svc": svc, "profile": profile, "reason": dict(base, why=why)}


def decide(verdict, p_human, model, has_decoy, theta_high=1.0, svc="ssh", rho=None):
    rho = rho or risk(svc)
    base = {"verdict": verdict, "p_human": p_human, "model": model, "svc": svc, "rho": rho}
    if verdict != "Human":
        return _result(KEEP, base, "not Human: scripts gain nothing from realism")
    if has_decoy:
        return _result(REUSE, base, "address already has this decoy", svc)
    rich = rho == "HIGH" or (p_human is not None and p_human >= theta_high)
    profile = "rich" if rich else "default"
    return _result(DEPLOY, base, f"Human verdict, {profile} profile", svc, profile)


def decide_probe(ip, port, watched, real_ports, ip_decoys, has_decoy, active, per_ip_cap=2,
                 max_decoys=3, shared_ports=()):
    svc = watched.get(port)
    base = {"port": port, "svc": svc, "ip_decoys": ip_decoys, "active": active}
    if port in real_ports:
        return _result(IGNORE, base, "a real service listens on this port: never shadow it")
    if port not in watched:
        return _result(IGNORE, base, "port is not watched")
    if svc is None:
        return _result(LOG_PROBE, base, "watched port without a decoy type")
    if port in shared_ports:
        return _result(SHARED_DOWN, base, "REJ/S0 where the shared decoy should answer: it is down")
    return _contact(base, svc, ip_decoys, has_decoy, active, per_ip_cap, max_decoys)


def _contact(base, svc, ip_decoys, has_decoy, active, per_ip_cap, max_decoys):
    if has_decoy:
        return _result(REUSE, base, "address already has this decoy", svc)
    if ip_decoys >= per_ip_cap:
        return _result(IGNORE, base, f"per-address cap {per_ip_cap} reached")
    if active >= max_decoys:
        return _result(IGNORE, base, f"MAX_DECOYS {max_decoys} reached")
    why = "first real contact (handshake completed)" if base.get("stage") == "established" else "probe on a watched port"
    return _result(DEPLOY, base, why, svc, "default")


def decide_fast(stage, ip, port, watched, shared_ports, real_ports, ip_decoys, has_decoy, active,
                per_ip_cap=2, max_decoys=3):
    svc = watched.get(port)
    base = {"port": port, "svc": svc, "stage": stage, "ip_decoys": ip_decoys, "active": active}
    if port in real_ports:
        return _result(IGNORE, base, "a real service listens on this port: never shadow it")
    if port not in watched:
        return _result(IGNORE, base, "port is not watched")
    if stage == "syn":
        if port in shared_ports:
            return _result(SHARED, base, "first SYN, answered by the shared decoy (permanent DNAT)", svc)
        return _result(LOG_PROBE, base, "first SYN on a closed watched port")
    if svc is None or port not in shared_ports:
        return _result(LOG_PROBE, base, "handshake on a port without a shared decoy")
    return _contact(base, svc, ip_decoys, has_decoy, active, per_ip_cap, max_decoys)
