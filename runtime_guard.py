#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local runtime request guard with redacted audit chain and offline replay (v2.11.0).

Scope and honesty boundary
--------------------------
Turns the program's loopback HTTP defenses into one declarative, machine
verifiable policy. Every decision is pure, deterministic and redacted: no raw
headers, query strings, request bodies, PII, salts or QR originals are ever
recorded. The in-memory SHA-256 chain has no persistent log file, and offline
replay only recomputes decisions over synthetic or operator-supplied vectors.

This module strengthens local user safety only; it never relaxes a security
red line and never unlocks production collection or public launch.
"""

import argparse
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "runtime-guard/1"
REPORT_FILE = os.path.join(HERE, "runtime_guard.json")
ZERO_HASH = "0" * 64
ALLOWED_METHODS = ("GET", "POST")
PATH_LIMIT = 512
QUERY_LIMIT = 512
CONTENT_TYPES = ("application/json", "application/octet-stream")
FETCH_SITES = ("same-origin", "none")
PATH_TAIL = re.compile(r"%(?:2e|00|5c)", re.I)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _path_class(path):
    """Coarse, non-identifying path family for redacted chain events."""
    p = (path or "").split("?", 1)[0]
    if p in ("/", "/index.html"):
        return "dashboard"
    if p.startswith("/api/bangbang/"):
        return "api"
    if p.startswith("/vendor/"):
        return "vendor"
    return "other"


def policy(core=None):
    """Return the declarative runtime policy derived from core constants."""
    if core is None:
        import redpacket_bangbang as core
    return {
        "schema": "redpacket-bangbang/runtime-guard-policy/1",
        "policyVersion": POLICY_VERSION,
        "bind": "127.0.0.1",
        "allowedMethods": list(ALLOWED_METHODS),
        "allowedHosts": "127.0.0.1:<port> | localhost:<port> | [::1]:<port>",
        "allowedOrigins": "http://127.0.0.1:<port> | http://localhost:<port> | http://[::1]:<port>",
        "allowedFetchSites": list(FETCH_SITES),
        "allowedPostContentTypes": list(CONTENT_TYPES),
        "maxPathLen": core.MAX_PATH_LEN,
        "maxQueryLen": core.MAX_QUERY_LEN,
        "maxBodyBytes": core.MAX_BODY_BYTES,
        "jsonInputLimits": dict(core.JSON_INPUT_LIMITS),
        "maxRequestsPerWindow": core.MAX_REQUESTS_PER_WINDOW,
        "rateWindowSeconds": core.RATE_WINDOW_SECONDS,
        "socketReadTimeoutSeconds": core.SOCKET_READ_TIMEOUT,
        "securityHeaders": dict(core.SECURITY_HEADERS),
        "persistentLogs": False,
        "recordsHeaders": False,
        "recordsQueryStrings": False,
        "recordsRequestBodies": False,
        "recordsPii": False,
        "recordsSalt": False,
        "recordsQrOriginals": False,
        "unlocksNoGate": True,
    }


class AuditChain:
    """Append-only in-memory SHA-256 chain of redacted deny decisions."""

    def __init__(self, policy_version=POLICY_VERSION):
        self.policy_version = policy_version
        self.prev_sha256 = ZERO_HASH
        self.events = []

    def record(self, method, path, status, code):
        event = {
            "index": len(self.events),
            "method": method if method in ALLOWED_METHODS else "OTHER",
            "pathClass": _path_class(path),
            "status": status,
            "code": code,
            "prevSha256": self.prev_sha256,
            "policyVersion": self.policy_version,
        }
        event["eventSha256"] = sha_hex(jdump(event))
        self.prev_sha256 = sha_hex(self.prev_sha256 + event["eventSha256"])
        self.events.append(event)
        return event

    def verify(self):
        prev = ZERO_HASH
        for idx, item in enumerate(self.events):
            body = {k: v for k, v in item.items() if k != "eventSha256"}
            if item.get("index") != idx or body.get("prevSha256") != prev:
                return {"ok": False, "events": len(self.events), "failedIndex": idx}
            if item.get("eventSha256") != sha_hex(jdump(body)):
                return {"ok": False, "events": len(self.events), "failedIndex": idx}
            prev = sha_hex(prev + item["eventSha256"])
        return {"ok": self.prev_sha256 == prev,
                "events": len(self.events), "headSha256": prev, "failedIndex": None}


def evaluate(method, path, headers, expected_port, chain=None):
    """Evaluate a request against the local loopback policy without side effects.

    Returns a redacted decision dict. When ``chain`` is supplied, only deny
    decisions append a redacted event to the in-memory chain.
    """
    headers = headers or {}
    method = (method or "").upper()
    raw_path = path or ""
    parts = raw_path.split("?", 1)
    path_only, query = parts[0], (parts[1] if len(parts) > 1 else "")
    bad_path = (len(raw_path) > PATH_LIMIT or len(query) > QUERY_LIMIT
                or any(ord(ch) < 32 for ch in raw_path)
                or "\\" in raw_path or ".." in path_only
                or bool(PATH_TAIL.search(path_only)))
    host = (headers.get("Host") or "").strip().lower()
    allowed_hosts = {"127.0.0.1:%d" % expected_port,
                     "localhost:%d" % expected_port,
                     "[::1]:%d" % expected_port}
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    origin = (headers.get("Origin") or "").strip().lower()
    allowed_origins = {"http://127.0.0.1:%d" % expected_port,
                       "http://localhost:%d" % expected_port,
                       "http://[::1]:%d" % expected_port}
    ctype = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    decision = None
    if method not in ALLOWED_METHODS:
        decision = (405, "method_not_allowed")
    elif bad_path:
        decision = (400, "invalid_path")
    elif host not in allowed_hosts:
        decision = (403, "host_not_allowed")
    elif fetch_site and fetch_site not in FETCH_SITES:
        decision = (403, "cross_site_request_denied")
    elif method == "POST" and origin and origin not in allowed_origins:
        decision = (403, "origin_not_allowed")
    elif method == "POST" and ctype and ctype not in CONTENT_TYPES:
        decision = (415, "unsupported_content_type")
    if decision is None:
        return {"decision": "allow", "status": 200, "code": "allowed",
                "policyVersion": POLICY_VERSION}
    status, code = decision
    if chain is not None:
        chain.record(method, raw_path, status, code)
    return {"decision": "deny", "status": status, "code": code,
            "policyVersion": POLICY_VERSION}


def replay(vectors, expected_port=8770):
    """Independently recompute decisions for a list of redacted test vectors."""
    mismatches = []
    checked = 0
    for idx, item in enumerate(vectors or []):
        if not isinstance(item, dict):
            mismatches.append({"index": idx, "code": "invalid_vector"})
            continue
        expected = evaluate(item.get("method"), item.get("path", ""),
                            item.get("headers", {}), expected_port)
        checked += 1
        if (expected["status"] != item.get("status")
                or expected["code"] != item.get("code")):
            mismatches.append({"index": idx, "expected": expected["code"],
                               "reported": item.get("code")})
    return {"ok": not mismatches and checked > 0, "checked": checked,
            "mismatches": mismatches, "policyVersion": POLICY_VERSION}


def self_test(port=8770):
    """Deterministic synthetic vectors covering every guard branch."""
    good = {"Host": "127.0.0.1:%d" % port}
    vectors = [
        {"method": "GET", "path": "/api/bangbang/status", "headers": good,
         "status": 200, "code": "allowed"},
        {"method": "POST", "path": "/api/bangbang/status",
         "headers": dict(good, **{"Content-Type": "application/json"}),
         "status": 200, "code": "allowed"},
        {"method": "PUT", "path": "/api/bangbang/status", "headers": good,
         "status": 405, "code": "method_not_allowed"},
        {"method": "GET", "path": "/api/bangbang/../secret", "headers": good,
         "status": 400, "code": "invalid_path"},
        {"method": "GET", "path": "/api/bangbang/status",
         "headers": {"Host": "evil.example:%d" % port},
         "status": 403, "code": "host_not_allowed"},
        {"method": "GET", "path": "/api/bangbang/status",
         "headers": dict(good, **{"Sec-Fetch-Site": "cross-site"}),
         "status": 403, "code": "cross_site_request_denied"},
        {"method": "POST", "path": "/api/bangbang/status",
         "headers": dict(good, **{"Origin": "https://evil.example"}),
         "status": 403, "code": "origin_not_allowed"},
        {"method": "POST", "path": "/api/bangbang/status",
         "headers": dict(good, **{"Content-Type": "text/html"}),
         "status": 415, "code": "unsupported_content_type"},
    ]
    chain = AuditChain()
    for item in vectors:
        evaluate(item["method"], item["path"], item["headers"], port, chain=chain)
    return {"vectors": vectors, "replay": replay(vectors, port),
            "chain": chain.verify()}


def build_report(write=False):
    """Build the runtime guard posture and self-test report."""
    doc = {
        "artifact": "redpacket_bangbang_runtime_guard",
        "schema": "redpacket-bangbang/runtime-guard-report/1",
        "policy": policy(),
        "selfTest": self_test(),
        "honestBoundary": {
            "runtimeGuardEnforced": True,
            "runtimeGuardReplayUnlocksNoGate": True,
            "persistentLogs": False,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
        },
        "unlocksNoGate": True,
    }
    root = {k: v for k, v in doc.items() if k != "rootSha256"}
    doc["rootSha256"] = sha_hex(jdump(root))
    if write:
        _atomic_write(REPORT_FILE, jdump(doc) + "\n")
    return doc


def verify():
    doc = build_report(write=False)
    stored = _read("runtime_guard.json")
    pol = doc["policy"]
    ok = (pol["maxPathLen"] == PATH_LIMIT
          and pol["maxQueryLen"] == QUERY_LIMIT
          and doc["selfTest"]["replay"]["ok"] is True
          and doc["selfTest"]["chain"]["ok"] is True
          and doc["selfTest"]["chain"]["events"] == 6
          and pol["persistentLogs"] is False
          and pol["recordsHeaders"] is False
          and pol["recordsQueryStrings"] is False
          and pol["recordsRequestBodies"] is False
          and pol["recordsPii"] is False
          and pol["recordsSalt"] is False
          and pol["recordsQrOriginals"] is False
          and doc["honestBoundary"]["runtimeGuardReplayUnlocksNoGate"] is True
          and doc["unlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "replayChecked": doc["selfTest"]["replay"]["checked"],
            "chainEvents": doc["selfTest"]["chain"]["events"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Local runtime guard posture and replay")
    ap.add_argument("--write", action="store_true", help="write runtime_guard.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "replay": doc["selfTest"]["replay"], "chain": doc["selfTest"]["chain"]},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
