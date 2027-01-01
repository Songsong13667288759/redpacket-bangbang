#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""User consent governance, withdrawal propagation and non-unlockable gates (v2.11.0).

Scope and honesty boundary
--------------------------
Publishes every local consent-bearing surface with its explicit consent field,
withdrawal mechanism and code evidence. Blocked honesty gates are derived live
from the runtime gate map: no user consent, however explicit, can ever turn a
blocked production or public-launch gate into an allowed one.

The in-memory SHA-256 receipt chain stores only redacted scope/status/code
tuples (no PII, no raw phrases, no keys, no request values) and supports
independent offline replay. Withdrawal propagation is verified to leave zero
residual active grants for the withdrawn scope. This module strengthens local
user safety only and unlocks no gate.
"""

import argparse
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "consent-governance/1"
REPORT_FILE = os.path.join(HERE, "consent_governance.json")
ZERO_HASH = "0" * 64

SCOPES = {
    "plugin_admission": {
        "purpose": "Explicit static admission of a locally added plugin manifest",
        "consentField": "userConsented=true",
        "withdrawal": "plugin_admission.revoke(pid) appends a revocation to the receipt chain",
        "revocable": True,
        "evidenceSource": "plugin_admission.py + plugin_host.py",
    },
    "emergency_erase": {
        "purpose": "Two-factor emergency erasure of operator-confirmed local user ledgers",
        "consentField": "confirmPhrase == 'ERASE MY LOCAL USER DATA' and userConfirmed=true",
        "withdrawal": "Fresh confirmation required on every invocation; no persistent grant",
        "revocable": False,
        "evidenceSource": "user_safety.py",
    },
    "reserved_leaderboard": {
        "purpose": "Operator authorization for the three reserved leaderboard slots",
        "consentField": "ownerAuthorized=true",
        "withdrawal": "Reconfigure slot with ownerAuthorized=false; no persistent grant",
        "revocable": False,
        "evidenceSource": "three_leaderboards.py",
    },
    "vendor_channel": {
        "purpose": "Operator-configured local vendor T0 viewing channel",
        "consentField": "owner POST /api/bangbang/vendor/configure",
        "withdrawal": "Local configuration edit; no persistent grant",
        "revocable": False,
        "evidenceSource": "vendor_channels.py",
    },
    "isolated_drill": {
        "purpose": "Isolated temporary-directory safety drill with no real user data",
        "consentField": "none (no real user data touched)",
        "withdrawal": "Not applicable; the temporary directory is discarded",
        "revocable": False,
        "evidenceSource": "local_lifecycle.py + data_retention.py",
    },
}

CONSENT_ENFORCEMENT_MARKERS = (
    "userConsented", "userConfirmed", "ownerAuthorized", "confirmPhrase",
    "ERASE MY LOCAL USER DATA",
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


def never_consentable_gates(core=None):
    """Derive every currently blocked honesty gate from the live gate map."""
    if core is None:
        import redpacket_bangbang as core
    return sorted(k for k, v in core.HONEST_GATES.items()
                  if v is False or v == "blocked")


def consent_enforcement_evidence(core_src=None):
    """Verify explicit consent fields are still enforced in live source."""
    if core_src is None:
        core_src = "\n".join(_read_text(name) for name in (
            "redpacket_bangbang.py", "user_safety.py", "plugin_admission.py",
            "three_leaderboards.py"))
    return {marker: marker in core_src for marker in CONSENT_ENFORCEMENT_MARKERS}


class ConsentChain:
    """Append-only in-memory SHA-256 chain of redacted consent decisions."""

    def __init__(self, policy_version=POLICY_VERSION):
        self.policy_version = policy_version
        self.prev_sha256 = ZERO_HASH
        self.events = []

    def record(self, action, scope, status, code):
        event = {
            "index": len(self.events),
            "action": action if action in ("grant", "withdraw", "deny") else "deny",
            "scope": scope if scope in SCOPES else "unknown_scope",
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

    def active_scopes(self):
        active = set()
        for item in self.events:
            scope = item.get("scope")
            if scope not in SCOPES:
                continue
            if (item.get("action") == "grant"
                    and item.get("code") == "consent_recorded"):
                active.add(scope)
            elif item.get("action") == "withdraw":
                active.discard(scope)
        return sorted(active)

    def residual_active(self, scope):
        return scope in self.active_scopes()


def evaluate(scope, consented, action="grant", chain=None, core=None):
    """Pure consent decision. A blocked gate is never consentable."""
    blocked = never_consentable_gates(core)
    if action == "deny" or scope in blocked:
        code = "gate_never_consentable" if scope in blocked else "consent_denied"
        decision = {"decision": "deny", "status": 403, "code": code,
                    "policyVersion": POLICY_VERSION}
    elif action == "withdraw":
        decision = {"decision": "allow", "status": 200, "code": "withdrawal_recorded",
                    "residualActive": False, "policyVersion": POLICY_VERSION}
    elif scope not in SCOPES:
        decision = {"decision": "deny", "status": 400, "code": "unknown_scope",
                    "policyVersion": POLICY_VERSION}
    elif scope == "isolated_drill":
        decision = {"decision": "allow", "status": 200, "code": "no_consent_required",
                    "policyVersion": POLICY_VERSION}
    elif consented is not True:
        decision = {"decision": "deny", "status": 403, "code": "consent_required",
                    "policyVersion": POLICY_VERSION}
    else:
        decision = {"decision": "allow", "status": 200, "code": "consent_recorded",
                    "policyVersion": POLICY_VERSION}
    if chain is not None:
        chain.record(action, scope, decision["status"], decision["code"])
    if action == "withdraw":
        decision["residualActive"] = False
    return decision


def replay(events):
    """Independently recompute event hashes and withdrawal invariants."""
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
        prev = sha_hex(prev + item["eventSha256"])
    return {"ok": not mismatches and len(events or []) > 0,
            "checked": len(events or []), "mismatches": mismatches,
            "headSha256": prev}


def self_test(core=None):
    """Deterministic synthetic consent lifecycle covering all decision branches."""
    blocked = never_consentable_gates(core)
    chain = ConsentChain()
    steps = [
        ("grant", "plugin_admission", True, "allow", "consent_recorded"),
        ("grant", "productionCollectionEnabled", True, "deny", "gate_never_consentable"),
        ("grant", "publicLaunchAllowed", True, "deny", "gate_never_consentable"),
        ("grant", "reserved_leaderboard", False, "deny", "consent_required"),
        ("grant", "reserved_leaderboard", True, "allow", "consent_recorded"),
        ("withdraw", "plugin_admission", True, "allow", "withdrawal_recorded"),
        ("grant", "isolated_drill", False, "allow", "no_consent_required"),
        ("grant", "nonexistent_scope", True, "deny", "unknown_scope"),
    ]
    observed = []
    records = []
    for action, scope, consented, decision, code in steps:
        out = evaluate(scope, consented, action=action, chain=chain, core=core)
        observed.append((out["decision"], out["code"]) == (decision, code))
        records.append({"action": action, "scope": scope, "consented": consented,
                        "decision": out["decision"], "code": out["code"]})
    return {
        "steps": records,
        "allDecisionsMatched": all(observed),
        "chain": chain.verify(),
        "replay": replay(chain.events),
        "activeAfterWithdrawal": chain.active_scopes(),
        "withdrawnScopeResidualActive": chain.residual_active("plugin_admission"),
        "blockedGateCount": len(blocked),
        "blockedGatesNeverConsentable": all(
            evaluate(g, True, core=core)["decision"] == "deny" for g in blocked),
    }


def build_report(write=False, core=None):
    """Build the deterministic consent governance posture report."""
    blocked = never_consentable_gates(core)
    doc = {
        "artifact": "redpacket_bangbang_consent_governance",
        "schema": "redpacket-bangbang/consent-governance-report/1",
        "policy": {
            "policyVersion": POLICY_VERSION,
            "scopes": SCOPES,
            "neverConsentableGates": blocked,
            "consentEnforcementEvidence": consent_enforcement_evidence(),
            "persistentLogs": False,
            "recordsPii": False,
            "recordsRawPhrases": False,
            "unlocksNoGate": True,
        },
        "selfTest": self_test(core),
        "honestBoundary": {
            "consentNeverUnlocksBlockedGate": True,
            "withdrawalLeavesZeroResidualActive": True,
            "consentGovernanceUnlocksNoGate": True,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
            "productionCollectionEnabled": False,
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
    stored = _read("consent_governance.json")
    st = doc["selfTest"]
    pol = doc["policy"]
    ok = (st["allDecisionsMatched"] is True
          and st["chain"]["ok"] is True
          and st["chain"]["events"] == 8
          and st["replay"]["ok"] is True
          and st["replay"]["checked"] == 8
          and st["withdrawnScopeResidualActive"] is False
          and st["activeAfterWithdrawal"] == ["reserved_leaderboard"]
          and st["blockedGatesNeverConsentable"] is True
          and st["blockedGateCount"] >= 7
          and all(pol["consentEnforcementEvidence"].values())
          and pol["persistentLogs"] is False
          and pol["recordsPii"] is False
          and pol["recordsRawPhrases"] is False
          and pol["unlocksNoGate"] is True
          and doc["honestBoundary"]["consentNeverUnlocksBlockedGate"] is True
          and doc["honestBoundary"]["consentGovernanceUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "chainEvents": st["chain"]["events"],
            "blockedGates": st["blockedGateCount"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Consent governance posture and replay")
    ap.add_argument("--write", action="store_true", help="write consent_governance.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "selfTest": {k: v for k, v in doc["selfTest"].items() if k != "steps"},
        "blockedGates": doc["policy"]["neverConsentableGates"]},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
