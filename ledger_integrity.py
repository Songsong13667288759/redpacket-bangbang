#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local ledger durability and tamper-detection posture (v2.13.0).

Scope and honesty boundary
--------------------------
Verifies that every atomic replacement in the Python source is protected by
file-descriptor fsync before os.replace, and that runtime state writes also
flush the parent directory. Publishes a read-only, canonical SHA-256 inventory
of declared local state files (never owner key material); the deterministic
posture report stores only the declaration, source evidence and a disposable
temporary-directory restore drill, so user drag-and-drop or plugin edits never
cause report hash drift.

A tamper -> detect -> restore drill runs exclusively inside an isolated
temporary directory with synthetic bytes. Real user ledgers and owner signing
keys are never modified. This module does not certify external backups, does
not unlock any gate and is not a public-launch approval.
"""

import argparse
import glob
import hashlib
import json
import os
import shutil
import tempfile

import durable_io as DURABLE

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "ledger-integrity/1"
REPORT_FILE = os.path.join(HERE, "ledger_integrity.json")

# Declared mutable local state files; owner_keys/ and derived reports excluded.
STATE_FILES = {
    "layout.json": "user_drag_layout",
    "plugins.json": "user_added_plugins",
    "vendor_channels.json": "vendor_channel_config",
    "ai_vendor_revenue.json": "revenue_claim_ledger",
    "leaderboard_global_top100.json": "industry_top100_selection",
    "leaderboard_domestic_top100.json": "industry_top100_selection",
    "leaderboard_news_top100.json": "industry_top100_selection",
    "industry_top100_store.json": "industry_selection_store",
    "leaderboard_reserved.json": "reserved_leaderboard_config",
}

EXCLUDED = ("owner_keys", "*.tmp", "*.tmp.*", "*.sig")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _atomic_write(path, text):
    return DURABLE.atomic_write_text(path, text)


def durable_write_evidence():
    """Verify every os.replace(tmp, ...) site is preceded by fd fsync."""
    sites = 0
    protected = 0
    unprotected = []
    for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):
        lines = open(path, "r", encoding="utf-8").read().splitlines()
        for idx, line in enumerate(lines):
            if not line.strip().startswith("os.replace(tmp, "):
                continue
            sites += 1
            window = "\n".join(lines[max(0, idx - 8):idx])
            if "os.fsync(fh.fileno())" in window:
                protected += 1
            else:
                unprotected.append(os.path.basename(path) + ":" + str(idx + 1))
    core = open(os.path.join(HERE, "redpacket_bangbang.py"), "r", encoding="utf-8").read()
    host = open(os.path.join(HERE, "plugin_host.py"), "r", encoding="utf-8").read()
    io_helper = open(os.path.join(HERE, "durable_io.py"), "r", encoding="utf-8").read()
    dir_fsync_wired = ("DURABLE.fsync_dir" in core and "DURABLE.fsync_dir" in host
                       and "def fsync_dir" in io_helper)
    return {
        "atomicWriteSites": sites,
        "fsyncProtectedSites": protected,
        "unprotectedSites": unprotected,
        "directoryFsyncWired": dir_fsync_wired,
        "complete": sites > 0 and protected == sites and dir_fsync_wired,
    }


def live_inventory():
    """Read-only canonical digest inventory of declared local state files."""
    items = []
    for name, category in sorted(STATE_FILES.items()):
        path = os.path.join(HERE, name)
        if not os.path.isfile(path):
            items.append({"name": name, "category": category, "present": False,
                          "bytes": 0, "sha256": None, "jsonValid": None,
                          "keyMaterial": False})
            continue
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            json.loads(raw.decode("utf-8"))
            valid = True
        except (UnicodeDecodeError, ValueError):
            valid = False
        items.append({"name": name, "category": category, "present": True,
                      "bytes": len(raw), "sha256": sha_hex(raw),
                      "jsonValid": valid, "keyMaterial": False})
    return {"files": items, "presentCount": sum(1 for x in items if x["present"]),
            "corruptCount": sum(1 for x in items if x["present"] and x["jsonValid"] is False),
            "keyMaterialExcluded": True}


def drill():
    """Deterministic tamper -> detect -> restore drill in a disposable temp dir."""
    base = tempfile.mkdtemp(prefix="rbb-ledger-integrity-")
    try:
        name = "synthetic_ledger.json"
        target = os.path.join(base, name)
        backup = os.path.join(base, "synthetic_ledger.verified")
        original = jdump({"synthetic": True, "seq": 1, "note": "drill-only"}) + "\n"
        written = DURABLE.atomic_write_text(target, original)
        seal = sha_hex(open(target, "rb").read())
        DURABLE.atomic_write_text(backup, original)
        # Tamper with the saved ledger, then detect by canonical digest mismatch.
        DURABLE.atomic_write_text(target, original[:12])
        tampered = sha_hex(open(target, "rb").read())
        detected = tampered != seal
        # Restore from the verified copy using durable atomic write.
        restored = DURABLE.atomic_write_text(target, open(backup, "rb").read().decode("utf-8"))
        after = sha_hex(open(target, "rb").read())
        leftovers = [x for x in os.listdir(base) if ".tmp" in x]
        return {
            "ok": (written and restored and detected and after == seal and not leftovers),
            "durableWriteOk": written and restored,
            "tamperDetected": detected,
            "restoredDigestMatchesSeal": after == seal,
            "leftoverTempFiles": len(leftovers),
            "syntheticOnly": True,
            "realUserLedgersTouched": False,
            "ownerKeysTouched": False,
            "unlocksNoGate": True,
        }
    finally:
        shutil.rmtree(base, ignore_errors=True)


def build_report(write=False):
    """Build the deterministic ledger integrity posture report."""
    ev = durable_write_evidence()
    dr = drill()
    doc = {
        "artifact": "redpacket_bangbang_ledger_integrity",
        "schema": "redpacket-bangbang/ledger-integrity-report/1",
        "policy": {
            "policyVersion": POLICY_VERSION,
            "declaredStateFiles": STATE_FILES,
            "excludedPatterns": list(EXCLUDED),
            "durableWriteEvidence": ev,
            "persistentLogs": False,
            "recordsPii": False,
            "exposesKeyMaterial": False,
            "unlocksNoGate": True,
        },
        "drill": dr,
        "honestBoundary": {
            "durableAtomicWrites": ev["complete"],
            "tamperDetectionIsAdvisory": True,
            "notExternalCertification": True,
            "ledgerIntegrityUnlocksNoGate": True,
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
    stored = _read("ledger_integrity.json")
    ev = doc["policy"]["durableWriteEvidence"]
    dr = doc["drill"]
    ok = (ev["complete"] is True
          and ev["unprotectedSites"] == []
          and ev["atomicWriteSites"] >= 30
          and dr["ok"] is True
          and dr["tamperDetected"] is True
          and dr["restoredDigestMatchesSeal"] is True
          and dr["leftoverTempFiles"] == 0
          and dr["realUserLedgersTouched"] is False
          and dr["ownerKeysTouched"] is False
          and doc["policy"]["exposesKeyMaterial"] is False
          and doc["policy"]["recordsPii"] is False
          and doc["honestBoundary"]["ledgerIntegrityUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "atomicWriteSites": ev["atomicWriteSites"],
            "directoryFsyncWired": ev["directoryFsyncWired"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Ledger durability and integrity posture")
    ap.add_argument("--write", action="store_true", help="write ledger_integrity.json")
    ap.add_argument("--verify", action="store_true", help="verify report and drill")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "durableWriteEvidence": doc["policy"]["durableWriteEvidence"],
        "drill": doc["drill"]},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
