#!/usr/bin/env python3
"""PermsGuard RCON Firewall - transparent audit/filtering proxy for Source RCON.

Sits between RCON clients and the Minecraft server:
  - client IP allowlist
  - command blocklist (regex, case-insensitive) with synthetic "blocked" replies
  - per-client rate limiting
  - connection cap
  - JSONL audit log (timestamp, client, event, command, allowed) that
    PermsGuard can read at scan time (rule: rcon-audit)

Standard RCON clients keep working unchanged: the proxy is byte-transparent
for allowed traffic and answers blocked commands with a synthetic response.

Usage: python permsguard_rcon_fw.py [config.json]
Python 3.9+ standard library only.
"""
import ipaddress
import json
import re
import socket
import struct
import sys
import threading
import time
from datetime import datetime, timezone

DEFAULTS = {
    "listen": {"host": "0.0.0.0", "port": 25576},
    "upstream": {"host": "127.0.0.1", "port": 25575},
    "allowlist": ["127.0.0.1", "192.168.8.0/24"],
    "max_clients": 5,
    "rate_limit": {"per_second": 10, "per_minute": 60},
    "blocked_patterns": [
        r"stop",
        r"ban(-ip)? .*",
        r"whitelist off",
        r"whitelist remove .*",
        r"op .*",
        r"deop .*",
        r"pardon .*",
        r"save-off",
        r"difficulty .*",
        r"lp user .* permission set .*",
    ],
    "audit_log": "rcon-audit.jsonl",
}

MIN_PACKET = 10          # len field itself says >= 10 for id+type+2 nulls
MAX_PACKET = 4100        # sane upper bound for a client command packet


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AuditLog:
    def __init__(self, path):
        self._lock = threading.Lock()
        self._file = open(path, "a", encoding="utf-8")

    def write(self, **event):
        event["ts"] = now_iso()
        with self._lock:
            self._file.write(json.dumps(event, ensure_ascii=False) + "\n")
            self._file.flush()


class RateLimiter:
    def __init__(self, per_second, per_minute):
        self.per_second = per_second
        self.per_minute = per_minute
        self._lock = threading.Lock()
        self._events = {}

    def allow(self, key):
        now = time.time()
        with self._lock:
            dq = self._events.setdefault(key, deque_list())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            last_second = sum(1 for t in dq if now - t <= 1.0)
            if last_second >= self.per_second or len(dq) >= self.per_minute:
                return False
            dq.append(now)
            return True


def deque_list():
    from collections import deque
    return deque()


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))  # deep copy
    try:
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
    except FileNotFoundError:
        print(f"[permsguard-fw] config {path} not found, using defaults", file=sys.stderr)
        return cfg
    for k, v in user.items():
        cfg[k] = v
    cfg["blocked_patterns"] = [re.compile(p, re.IGNORECASE) for p in cfg["blocked_patterns"]]
    return cfg


def ip_allowed(ip, allowlist):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in allowlist:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def frame_packets(buf):
    """Split a raw byte stream into complete RCON packets.

    Returns (packets, leftover) where each packet is
    (request_id, packet_type, body_str, raw_bytes)."""
    packets = []
    pos = 0
    while len(buf) - pos >= 4:
        (length,) = struct.unpack_from("<i", buf, pos)
        if length < MIN_PACKET or length > MAX_PACKET:
            pos += 1  # malformed: resync by dropping one byte
            continue
        if len(buf) - pos < length + 4:
            break
        rid, rtype = struct.unpack_from("<ii", buf, pos + 4)
        body = buf[pos + 12: pos + length + 4 - 2].decode("utf-8", "replace")
        packets.append((rid, rtype, body, buf[pos: pos + length + 4]))
        pos += length + 4
    return packets, buf[pos:]


def synthetic_response(request_id, text):
    body = text.encode("utf-8")
    payload = struct.pack("<ii", request_id, 0) + body + b"\x00\x00"
    return struct.pack("<i", len(payload)) + payload


def mask_secret(text):
    if not text:
        return "(empty)"
    return text[0] + "***" if len(text) > 1 else "***"


class ClientHandler(threading.Thread):
    def __init__(self, conn, addr, cfg, audit, limiter, stats):
        super().__init__(daemon=True)
        self.conn = conn
        self.ip = addr[0]
        self.cfg = cfg
        self.audit = audit
        self.limiter = limiter
        self.stats = stats

    def run(self):
        if not ip_allowed(self.ip, self.cfg["allowlist"]):
            self.audit.write(kind="connect_denied", client=self.ip)
            print(f"[permsguard-fw] DENIED {self.ip} (not in allowlist)", file=sys.stderr)
            self.conn.close()
            return
        try:
            upstream = socket.create_connection(
                (self.cfg["upstream"]["host"], self.cfg["upstream"]["port"]), timeout=10)
        except OSError as e:
            self.audit.write(kind="upstream_down", client=self.ip, error=str(e))
            self.conn.close()
            return

        self.audit.write(kind="connect", client=self.ip)
        print(f"[permsguard-fw] connect {self.ip}", file=sys.stderr)
        pump = threading.Thread(target=self.pump_upstream_to_client, args=(upstream,), daemon=True)
        pump.start()
        try:
            self.pump_client_to_upstream(upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass
            self.conn.close()
            self.audit.write(kind="disconnect", client=self.ip)
            print(f"[permsguard-fw] disconnect {self.ip}", file=sys.stderr)

    def pump_upstream_to_client(self, upstream):
        try:
            while True:
                data = upstream.recv(65536)
                if not data:
                    break
                self.conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                self.conn.close()
            except OSError:
                pass

    def pump_client_to_upstream(self, upstream):
        buf = b""
        while True:
            try:
                data = self.conn.recv(65536)
            except OSError:
                break
            if not data:
                break
            buf += data
            packets, buf = frame_packets(buf)
            for rid, rtype, body, raw in packets:
                if rtype == 3:  # AUTH: forward, log without exposing the secret
                    self.audit.write(kind="auth", client=self.ip, password=mask_secret(body))
                    upstream.sendall(raw)
                elif rtype == 2:  # COMMAND: policy check before forwarding
                    cmd = body.strip()
                    if not self.limiter.allow(self.ip):
                        self.audit.write(kind="command", client=self.ip,
                                         command=cmd, allowed=False, reason="rate-limit")
                        self.conn.sendall(synthetic_response(
                            rid, "[PermsGuard FW] rate limit exceeded"))
                        continue
                    blocked_by = self.match_blocked(cmd)
                    if blocked_by is not None:
                        self.stats["blocked"] += 1
                        self.audit.write(kind="command", client=self.ip, command=cmd,
                                         allowed=False, reason=f"blocked:{blocked_by}")
                        self.conn.sendall(synthetic_response(
                            rid, f"[PermsGuard FW] BLOCKED by policy (rule: {blocked_by})"))
                        print(f"[permsguard-fw] BLOCKED {self.ip}: {cmd!r}", file=sys.stderr)
                        continue
                    self.audit.write(kind="command", client=self.ip, command=cmd, allowed=True)
                    upstream.sendall(raw)
                else:
                    upstream.sendall(raw)

    def match_blocked(self, cmd):
        for pattern in self.cfg["blocked_patterns"]:
            m = pattern.fullmatch(cmd)
            if m:
                return pattern.pattern
        return None


def main():
    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.json"
    cfg = load_config(config_path)
    audit = AuditLog(cfg["audit_log"])
    limiter = RateLimiter(cfg["rate_limit"]["per_second"], cfg["rate_limit"]["per_minute"])
    stats = {"blocked": 0}

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cfg["listen"]["host"], cfg["listen"]["port"]))
    srv.listen(8)
    print(f"[permsguard-fw] listening on {cfg['listen']['host']}:{cfg['listen']['port']} "
          f"-> upstream {cfg['upstream']['host']}:{cfg['upstream']['port']} "
          f"(audit: {cfg['audit_log']})", file=sys.stderr)
    audit.write(kind="firewall_start", listen=f"{cfg['listen']['host']}:{cfg['listen']['port']}")

    active = set()
    lock = threading.Lock()
    try:
        while True:
            conn, addr = srv.accept()
            with lock:
                if len(active) >= cfg["max_clients"]:
                    audit.write(kind="connect_denied", client=addr[0], reason="max-clients")
                    conn.close()
                    continue
                active.add(addr)
            handler = ClientHandler(conn, addr, cfg, audit, limiter, stats)
            threading.Thread(target=lambda h=handler, a=addr: (
                h.run(), active.discard(a)), daemon=True).start()
    except KeyboardInterrupt:
        print(f"[permsguard-fw] shutting down (blocked commands this session: {stats['blocked']})",
              file=sys.stderr)
    finally:
        srv.close()


if __name__ == "__main__":
    main()
