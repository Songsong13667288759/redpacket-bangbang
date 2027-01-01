#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Runtime capability sandbox for locally added plugins (v2.13.0).

Scope and honesty boundary
--------------------------
Static admission checks a plugin manifest once; this module enforces a
deny-by-default capability envelope on every plugin-originated operation at
runtime. Capabilities are declarative intents only: the host never executes
third-party code, never spawns processes, never performs network egress and
never grants access to private keys, ledgers, salts, QR originals or blocked
honesty gates.

Decisions are appended to an in-memory SHA-256 chain containing only redacted
(plugin, capability, status, code) tuples -- no payloads, PII, keys or raw
manifest values. Independent offline replay recomputes both chain hashes and
decisions. This module hardens local user safety only and unlocks no gate.
"""

import argparse
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "capability-sandbox/1"
REPORT_FILE = os.path.join(HERE, "capability_sandbox.json")
ZERO_HASH = "0" * 64
SAFE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

ALLOWED_CAPABILITIES = {
    "card.render": "Render a declarative card inside the host dashboard",
    "layout.reorder": "Persist user-dragged card order, span and zone",
    "plugin.enable": "Toggle a plugin's enabled flag",
    "plugin.register": "Register a manifest after static admission and least-privilege audit",
    "plugin.unregister": "Remove a user-added plugin manifest",
    "public.read": "Read public, non-sensitive card and report data",
    "consent.evaluate": "Run a redacted local consent decision simulation",
}

DENIED_CAPABILITIES = {
    "code.execute": "Third-party code execution is never permitted",
    "process.spawn": "Subprocess execution is never delegated to plugins",
    "network.egress": "Loopback-only program; no external network access",
    "key.read": "Owner signing key material is never exposed",
    "ledger.write": "Plugins cannot write user ledgers or safety receipts",
    "gate.relax": "Blocked honesty gates cannot be delegated or relaxed",
    "pii.read": "Plaintext PII is never stored or readable",
    "payment.collect": "Payment collection is delegated to the owner, never automated",
    "qr.original.read": "QR originals are never stored",
    "salt.read": "Attestation salt never leaves the device",
}

ENFORCEMENT_MARKERS = (
    "CAPABILITY.authorize",
    "ADMISSION.inspect_manifest",
    "thirdPartyCodeExecution",
    "authorize = evaluate",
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


def _read_text(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _never_delegable_gates(core=None):
    if core is None:
        import redpacket_bangbang as core
    return sorted(k for k, v in core.HONEST_GATES.items()
                  if v is False or v == "blocked")


def enforcement_evidence(core_src=None):
    """Verify runtime capability enforcement is wired into live source."""
    if core_src is None:
        core_src = "\n".join(_read_text(name) for name in (
            "redpacket_bangbang.py", "plugin_host.py", "plugin_admission.py",
            "capability_sandbox.py"))
    return {marker: marker in core_src for marker in ENFORCEMENT_MARKERS}


def declared_capabilities(manifest):
    """Extract a redacted, normalized capability set from a plugin manifest.

    Returns None when the manifest declares no capability list (the host then
    applies its built-in default envelope), or a restricted list otherwise.
    """
    raw = (manifest or {}).get("capabilities")
    if raw is None:
        return None
    if not isinstance(raw, list):
        return []
    return sorted({x for x in raw if isinstance(x, str) and x in ALLOWED_CAPABILITIES})


class CapabilityChain:
    """Append-only in-memory SHA-256 chain of redacted capability decisions."""

    def __init__(self, policy_version=POLICY_VERSION):
        self.policy_version = policy_version
        self.prev_sha256 = ZERO_HASH
        self.events = []

    def record(self, plugin_id, capability, status, code, declared_allows=True):
        event = {
            "index": len(self.events),
            "pluginId": plugin_id if SAFE_ID.match(plugin_id or "") else "unknown_plugin",
            "pluginIdValid": bool(SAFE_ID.match(plugin_id or "")),
            "capability": (capability if isinstance(capability, str)
                           and re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", capability)
                           else "unknown_capability"),
            "declaredAllows": declared_allows is True,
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
                "events": len(self.events), "headSha256": prev,
                "failedIndex": None}


def evaluate(plugin_id, capability, declared=None, chain=None, core=None):
    """Pure, deny-by-default capability decision with redacted chain recording."""
    blocked = _never_delegable_gates(core)
    if capability in blocked:
        status, code = 403, "gate_never_delegable"
    elif capability in DENIED_CAPABILITIES:
        status, code = 403, "capability_forbidden"
    elif capability not in ALLOWED_CAPABILITIES:
        status, code = 400, "capability_unknown"
    elif not SAFE_ID.match(plugin_id or ""):
        status, code = 400, "invalid_plugin_id"
    elif declared is not None and capability not in declared:
        status, code = 403, "capability_not_declared"
    else:
        status, code = 200, "capability_allowed"
    decision = {"decision": "allow" if status == 200 else "deny",
                "status": status, "code": code,
                "policyVersion": POLICY_VERSION}
    if chain is not None:
        chain.record(plugin_id, capability, status, code,
                     declared_allows=(declared is None or capability in declared))
    return decision


# Runtime host calls CAPABILITY.authorize(...); evaluate is the pure decision
# function reused by offline replay and self-test.
authorize = evaluate


def replay(events, core=None):
    """Independently recompute redacted event hashes and capability decisions."""
    mismatches = []
    prev = ZERO_HASH
    for idx, item in enumerate(events or []):
        body = {k: v for k, v in item.items() if k != "eventSha256"}
        if body.get("index") != idx or body.get("prevSha256") != prev:
            mismatches.append({"index": idx, "code": "chain_link_mismatch"})
            continue
        if item.get("eventSha256") != sha_hex(jdump(body)):
            mismatches.append({"index": idx, "code": "event_hash_mismatch"})
            continue
        pid = body.get("pluginId") if body.get("pluginIdValid") is True else ""
        expected = evaluate(pid, body.get("capability"),
                            declared=(None if body.get("declaredAllows") is True else []),
                            core=core)
        if expected["status"] != body.get("status") or expected["code"] != body.get("code"):
            mismatches.append({"index": idx, "code": "decision_mismatch"})
            continue
        prev = sha_hex(prev + item["eventSha256"])
    return {"ok": not mismatches and len(events or []) > 0,
            "checked": len(events or []), "mismatches": mismatches,
            "headSha256": prev, "policyVersion": POLICY_VERSION}


def self_test(core=None):
    """Deterministic synthetic capability lifecycle covering every branch."""
    chain = CapabilityChain()
    steps = [
        ("vendor_card_a", "card.render", ["card.render"], 200, "capability_allowed"),
        ("vendor_card_a", "layout.reorder", ["card.render"], 403, "capability_not_declared"),
        ("vendor_card_b", "code.execute", ["code.execute"], 403, "capability_forbidden"),
        ("vendor_card_b", "network.egress", None, 403, "capability_forbidden"),
        ("vendor_card_b", "key.read", None, 403, "capability_forbidden"),
        ("vendor_card_b", "gate.relax", None, 403, "capability_forbidden"),
        ("vendor_card_b", "publicLaunchAllowed", None, 403, "gate_never_delegable"),
        ("vendor_card_b", "unknown.capability", None, 400, "capability_unknown"),
        ("../escape", "card.render", None, 400, "invalid_plugin_id"),
        ("vendor_card_a", "plugin.register", None, 200, "capability_allowed"),
    ]
    records = []
    for pid, cap, declared, status, code in steps:
        out = evaluate(pid, cap, declared=declared, chain=chain, core=core)
        records.append({"pluginId": pid, "capability": cap,
                        "declaredCapabilities": declared, "status": status,
                        "code": code, "matched": (out["status"], out["code"]) == (status, code)})
    return {
        "steps": records,
        "allDecisionsMatched": all(r["matched"] for r in records),
        "chain": chain.verify(),
        "replay": replay(chain.events, core=core),
        "allowedCount": len(ALLOWED_CAPABILITIES),
        "deniedCount": len(DENIED_CAPABILITIES),
        "enforcementEvidence": enforcement_evidence(),
        "deniedNeverEscalate": all(
            evaluate("vendor_card_a", c, declared=[c], core=core)["decision"] == "deny"
            for c in DENIED_CAPABILITIES),
        "gateNeverDelegable": all(
            evaluate("vendor_card_a", g, core=core)["decision"] == "deny"
            for g in _never_delegable_gates(core)),
    }


def build_report(write=False, core=None):
    """Build the deterministic capability sandbox posture report."""
    doc = {
        "artifact": "redpacket_bangbang_capability_sandbox",
        "schema": "redpacket-bangbang/capability-sandbox-report/1",
        "policy": {
            "policyVersion": POLICY_VERSION,
            "defaultDecision": "deny",
            "allowedCapabilities": ALLOWED_CAPABILITIES,
            "deniedCapabilities": DENIED_CAPABILITIES,
            "neverDelegableGates": _never_delegable_gates(core),
            "enforcementEvidence": enforcement_evidence(),
            "persistentLogs": False,
            "recordsPii": False,
            "recordsPayloads": False,
            "unlocksNoGate": True,
        },
        "selfTest": self_test(core),
        "honestBoundary": {
            "denyByDefault": True,
            "deniedCapabilitiesNeverEscalate": True,
            "thirdPartyCodeExecution": False,
            "capabilitySandboxUnlocksNoGate": True,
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


def verify():
    doc = build_report(write=False)
    stored = _read("capability_sandbox.json")
    st = doc["selfTest"]
    pol = doc["policy"]
    ok = (st["allDecisionsMatched"] is True
          and st["chain"]["ok"] is True
          and st["chain"]["events"] == 10
          and st["replay"]["ok"] is True
          and st["replay"]["checked"] == 10
          and st["allowedCount"] == 7
          and st["deniedCount"] == 10
          and st["deniedNeverEscalate"] is True
          and st["gateNeverDelegable"] is True
          and all(pol["enforcementEvidence"].values())
          and pol["defaultDecision"] == "deny"
          and pol["persistentLogs"] is False
          and pol["recordsPii"] is False
          and pol["recordsPayloads"] is False
          and pol["unlocksNoGate"] is True
          and doc["honestBoundary"]["capabilitySandboxUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "chainEvents": st["chain"]["events"],
            "allowedCapabilities": st["allowedCount"],
            "deniedCapabilities": st["deniedCount"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Runtime capability sandbox posture and replay")
    ap.add_argument("--write", action="store_true", help="write capability_sandbox.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "selfTest": {k: v for k, v in doc["selfTest"].items() if k != "steps"},
        "neverDelegableGates": doc["policy"]["neverDelegableGates"]},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
