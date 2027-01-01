#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AST static security scanner for user-supplied local plugin source (v2.13.0).

Scope and honesty boundary
--------------------------
A user may drop an arbitrary local plugin into the dashboard. Before admission,
any attached source text is inspected with Python's ``ast`` module only: it is
never imported, compiled to bytecode, executed or echoed back. The scanner
applies a deny-by-default rule set covering network, process, dynamic code
execution, key/ledger file access, gate-relaxation literals and external URLs.
Findings are redacted to (ruleId, line, nodeType) and bound to a SHA-256 source
commitment; no source text, PII, salt or QR original is ever recorded.

Decisions are appended to an in-memory SHA-256 chain with offline replay. This
module hardens local user safety only and unlocks no release or production gate.
"""

import argparse
import ast
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "import-scanner/1"
REPORT_FILE = os.path.join(HERE, "import_scanner.json")
ZERO_HASH = "0" * 64
MAX_SOURCE_BYTES = 32768
MAX_FINDINGS = 32

FORBIDDEN_IMPORTS = frozenset((
    "socket", "ssl", "urllib", "urllib3", "requests", "httpx", "http",
    "ftplib", "smtplib", "telnetlib", "xmlrpc", "subprocess", "multiprocessing",
    "asyncio", "ctypes", "cffi", "importlib", "pickle", "marshal", "shelve",
    "pty", "shutil", "tempfile", "glob", "webbrowser", "ipaddress",
))

FORBIDDEN_CALLS = frozenset((
    "eval", "exec", "compile", "__import__", "open", "input", "breakpoint",
    "globals", "locals", "vars", "getattr", "setattr", "delattr",
    "system", "popen", "spawnv", "spawnl", "remove", "unlink", "rmdir",
    "rmtree", "urlopen", "urlretrieve", "load", "loads", "send", "connect",
    "__subclasses__", "write_bytes",
))

FORBIDDEN_LITERALS = (
    ("external_url", re.compile(r"(?:https?|ftp|wss?)://", re.I)),
    ("gate_relax_literal", re.compile(
        r"productionCollectionEnabled|publicLaunchAllowed|thirdPartyCodeExecution|"
        r"signalIsGateUnlock|vendorPublicChannelsEnabled|paymentCollectionDelegated", re.I)),
    ("key_material_literal", re.compile(
        r"owner_keys|private[_-]?key|id_rsa|\.pem\b|BEGIN (?:RSA |EC )?PRIVATE KEY", re.I)),
    ("exfil_literal", re.compile(r"os\.environ|getenv\(|/etc/passwd|/etc/shadow", re.I)),
)

ENFORCEMENT_MARKERS = (
    "IMPORT_SCANNER.scan_source",
    "importScannerUnlocksNoGate",
)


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


def _import_root(node):
    if isinstance(node, ast.Import):
        return [(alias.name.split(".")[0], "import") for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        return [(node.module.split(".")[0], "import_from")]
    return []


def _call_name(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _scan_imports(tree, findings):
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for root, node_type in _import_root(node):
            if root in FORBIDDEN_IMPORTS:
                findings.append(("forbidden_import", node.lineno, node_type))


def _scan_calls(tree, findings):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name in FORBIDDEN_CALLS:
            findings.append(("forbidden_call", node.lineno, "call"))
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "os" and name in ("system", "popen", "remove", "unlink", "rmdir"):
                findings.append(("forbidden_os_call", node.lineno, "attribute_call"))


def _scan_literals(tree, findings):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if len(node.value) > 1024:
            findings.append(("oversized_literal", node.lineno, "constant"))
            continue
        for rule, pattern in FORBIDDEN_LITERALS:
            if pattern.search(node.value):
                findings.append((rule, node.lineno, "constant"))


def scan_source(source, label=None):
    """Return a redacted, deterministic static admission decision."""
    common = {"policyVersion": POLICY_VERSION, "unlocksNoGate": True,
              "executesUserCode": False, "recordsSourceText": False}
    if not isinstance(source, str) or not source.strip():
        return dict(common, decision="reject", risk="denied", sourceSha256="",
                    findings=[{"code": "source_invalid", "line": 0, "nodeType": "input"}],
                    ruleCount=1, findingsSha256="")
    raw = source.encode("utf-8")
    digest = sha_hex(raw)
    if len(raw) > MAX_SOURCE_BYTES:
        return dict(common, decision="reject", risk="denied", sourceSha256=digest,
                    findings=[{"code": "source_too_large", "line": 0, "nodeType": "input"}],
                    ruleCount=1, findingsSha256="")
    try:
        tree = ast.parse(source, filename="untrusted_plugin")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return dict(common, decision="reject", risk="denied", sourceSha256=digest,
                    findings=[{"code": "parse_error", "line": 0, "nodeType": "module"}],
                    ruleCount=1, findingsSha256="")
    hits = []
    _scan_imports(tree, hits)
    _scan_calls(tree, hits)
    _scan_literals(tree, hits)
    unique = sorted(set(hits), key=lambda x: (x[1], x[0], x[2]))[:MAX_FINDINGS]
    findings = [{"code": c, "line": ln, "nodeType": nt} for c, ln, nt in unique]
    return dict(common,
                decision="reject" if findings else "allow",
                risk="denied" if findings else "clean",
                sourceSha256=digest, findings=findings,
                ruleCount=len(findings), findingsSha256=sha_hex(jdump(findings)))


class ScanChain:
    """Append-only in-memory SHA-256 chain of redacted scan receipts."""

    def __init__(self, policy_version=POLICY_VERSION):
        self.policy_version = policy_version
        self.prev_sha256 = ZERO_HASH
        self.events = []

    def record(self, decision, source_sha256, rule_count, findings_sha256):
        event = {
            "index": len(self.events),
            "decision": decision if decision in ("allow", "reject") else "reject",
            "sourceSha256": source_sha256 if re.fullmatch(r"[0-9a-f]{64}", source_sha256 or "") else "",
            "ruleCount": int(rule_count) if isinstance(rule_count, int) and 0 <= rule_count <= MAX_FINDINGS else 0,
            "findingsSha256": findings_sha256 if re.fullmatch(r"[0-9a-f]{64}", findings_sha256 or "") else ZERO_HASH,
            "prevSha256": self.prev_sha256,
            "policyVersion": self.policy_version,
        }
        event["sha256"] = sha_hex(jdump(event))
        self.prev_sha256 = event["sha256"]
        self.events.append(event)
        return event

    def verify(self):
        prev = ZERO_HASH
        for idx, event in enumerate(self.events):
            clone = {k: v for k, v in event.items() if k != "sha256"}
            if clone.get("index") != idx or clone.get("prevSha256") != prev:
                return {"ok": False, "brokenAt": idx, "events": len(self.events)}
            if sha_hex(jdump(clone)) != event.get("sha256"):
                return {"ok": False, "brokenAt": idx, "events": len(self.events)}
            prev = event["sha256"]
        return {"ok": True, "events": len(self.events), "tipSha256": prev}


def replay(events, core=None):
    """Independently recompute chain hashes and decisions from redacted events."""
    chain = ScanChain()
    matched = 0
    for item in events or []:
        if not isinstance(item, dict):
            return {"ok": False, "reason": "invalid_event", "checked": matched}
        rec = chain.record(item.get("decision"), item.get("sourceSha256"),
                           item.get("ruleCount", 0), item.get("findingsSha256"))
        if rec == item:
            matched += 1
        elif (rec["decision"], rec["sourceSha256"], rec["ruleCount"],
              rec["findingsSha256"]) != (item.get("decision"), item.get("sourceSha256"),
                                         item.get("ruleCount", 0), item.get("findingsSha256")):
            return {"ok": False, "reason": "decision_mismatch", "checked": matched}
    return {"ok": matched == len(events or []), "checked": matched,
            "chain": chain.verify(), "recomputedTip": chain.prev_sha256}


def self_test(core=None):
    """Run synthetic vectors only; never uses real plugin or user source."""
    vectors = [
        ("clean", "def create_plugin():\n    return {'card': {'span': 1}}\n", "allow"),
        ("socket", "import socket\ns = socket.socket()\n", "reject"),
        ("subprocess", "import subprocess\nsubprocess.run(['id'])\n", "reject"),
        ("eval", "def f(x):\n    return eval(x)\n", "reject"),
        ("gate_relax", "GATES = {'publicLaunchAllowed': True}\n", "reject"),
        ("key_path", "PATH = 'owner_keys/owner_private.pem'\n", "reject"),
        ("external_url", "ENDPOINT = 'https://evil.example/hook'\n", "reject"),
        ("syntax_error", "def broken(:\n", "reject"),
        ("too_large", "# " + "a" * (MAX_SOURCE_BYTES + 16) + "\n", "reject"),
    ]
    chain = ScanChain()
    steps = []
    for name, source, expected in vectors:
        out = scan_source(source, label=name)
        chain.record(out["decision"], out["sourceSha256"], out["ruleCount"], out["findingsSha256"])
        steps.append({"vector": name, "expected": expected,
                      "decision": out["decision"], "matched": out["decision"] == expected,
                      "ruleCount": out["ruleCount"]})
    chain_ok = chain.verify()["ok"]
    rep = replay(chain.events, core=core)
    tamper = [dict(x) for x in chain.events]
    tamper[0] = dict(tamper[0], decision="reject")
    tamper_ok = replay(tamper, core=core)["ok"] is False and chain.verify()["ok"] is True
    src = "\n".join(_read_text(n) for n in ("redpacket_bangbang.py", "plugin_host.py"))
    evidence = {m: (m in src) for m in ENFORCEMENT_MARKERS}
    return {
        "vectors": len(vectors),
        "allDecisionsMatched": all(s["matched"] for s in steps),
        "cleanAllowed": sum(1 for s in steps if s["decision"] == "allow"),
        "deniedRejected": sum(1 for s in steps if s["decision"] == "reject"),
        "steps": steps,
        "chain": chain.verify(),
        "replay": rep,
        "tamperRejected": tamper_ok,
        "chainOk": chain_ok,
        "enforcementEvidence": evidence,
        "enforcementWired": all(evidence.values()),
    }


def _read_text(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def build_report(write=False, core=None):
    import redpacket_bangbang as DEFAULT_CORE
    core = core or DEFAULT_CORE
    st = self_test(core=core)
    doc = {
        "schema": "redpacket-bangbang/import-scanner/1",
        "policyVersion": POLICY_VERSION,
        "appliesToVersion": getattr(core, "VERSION", "2.14.0"),
        "policy": {
            "defaultDecision": "reject",
            "engine": "python ast.parse + AST walk (no import/exec/compile)",
            "maxSourceBytes": MAX_SOURCE_BYTES,
            "maxFindings": MAX_FINDINGS,
            "forbiddenImports": sorted(FORBIDDEN_IMPORTS),
            "forbiddenCalls": sorted(FORBIDDEN_CALLS),
            "forbiddenLiteralRules": [r for r, _ in FORBIDDEN_LITERALS],
            "executesUserCode": False,
            "persistentLogs": False,
            "recordsSourceText": False,
            "recordsPii": False,
            "recordsSalt": False,
            "unlocksNoGate": True,
            "enforcementMarkers": list(ENFORCEMENT_MARKERS),
            "enforcementEvidence": st["enforcementEvidence"],
        },
        "selfTest": st,
        "honestBoundary": {
            "importScannerEnforced": True,
            "importScannerExecutesNoUserCode": True,
            "importScannerUnlocksNoGate": True,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
        },
        "unlocksNoGate": True,
    }
    root = {k: v for k, v in doc.items() if k != "rootSha256"}
    doc["rootSha256"] = sha_hex(jdump(root))
    if write:
        _atomic_write(REPORT_FILE, jdump(doc) + "\n")
    return doc


def verify(core=None):
    doc = build_report(write=False, core=core)
    stored = _read("import_scanner.json")
    st = doc["selfTest"]
    ok = (st["allDecisionsMatched"] is True
          and st["cleanAllowed"] == 1 and st["deniedRejected"] == 8
          and st["chain"]["ok"] is True
          and st["replay"]["ok"] is True
          and st["replay"]["checked"] == 9
          and st["tamperRejected"] is True
          and st["enforcementWired"] is True
          and all(st["enforcementEvidence"].values())
          and doc["policy"]["defaultDecision"] == "reject"
          and doc["policy"]["executesUserCode"] is False
          and doc["policy"]["recordsSourceText"] is False
          and doc["policy"]["unlocksNoGate"] is True
          and doc["honestBoundary"]["importScannerUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "vectors": st["vectors"], "chainEvents": st["chain"]["events"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="AST static security scanner posture and replay")
    ap.add_argument("--write", action="store_true", help="write import_scanner.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "selfTest": {k: v for k, v in doc["selfTest"].items() if k != "steps"},
        "policy": {k: v for k, v in doc["policy"].items() if k not in ("forbiddenImports", "forbiddenCalls")}},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
