#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Machine-verifiable local data retention & minimization policy (v2.11.0).

Scope and honesty boundary
--------------------------
Publishes a read-only, field-level purpose/retention/disposal map derived from
data_dictionary.json, the emergency-erase allowlist and the local lifecycle
inventory. It never reads ledger contents, never deletes a file and never
exports user data. The erase preview lists exact affected paths for operator
review before the separate two-factor erase endpoint is invoked.

This strengthens local user safety only and unlocks no production or public
launch gate.
"""

import argparse
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "data_retention.json")
LEADERBOARD_NAME = re.compile(r"^leaderboard_[a-z0-9_-]+\.json$")
SKIP_DIRS = frozenset(("__pycache__", "dist", "owner_keys", ".git", ".github"))

CATEGORIES = {
    "user_ledger": {
        "purpose": "Operator-confirmed local rankings, selections, plugin layout and revenue claims",
        "retention": "Local-only until the operator edits or deletes the ledger; no automatic expiry or sync",
        "eraseEligible": True,
        "exportEligible": True,
        "keyMaterialExcluded": True,
    },
    "safety_receipt": {
        "purpose": "Redacted user-safety, admission and erase receipts with pre-erase integrity hashes",
        "retention": "Local-only integrity evidence retained for operator verification",
        "eraseEligible": False,
        "exportEligible": True,
        "keyMaterialExcluded": True,
    },
    "program_report": {
        "purpose": "Deterministic offline audit, standards and release reports derived from code",
        "retention": "Regenerated from local sources on each verified build",
        "eraseEligible": False,
        "exportEligible": True,
        "keyMaterialExcluded": True,
    },
    "code_asset": {
        "purpose": "Program source, documentation, release manifest and checksums",
        "retention": "Versioned with the release artifact",
        "eraseEligible": False,
        "exportEligible": True,
        "keyMaterialExcluded": True,
    },
    "key_material": {
        "purpose": "Owner signing keys used for detached ECDSA release signatures",
        "retention": "Owner-managed only; never part of user data export or erase",
        "eraseEligible": False,
        "exportEligible": False,
        "keyMaterialExcluded": False,
    },
}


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


def _core_refs():
    import release_grade as REL
    import user_safety as SAFE
    return REL, SAFE, REL.USER_LEDGER_FILES, REL.DYNAMIC_REPORTS


def classify(name, ledgers, reports):
    """Classify a top-level filename without inspecting its contents."""
    if name.startswith("owner_") and name.endswith("_key.pem"):
        return "key_material"
    if name in ledgers or bool(LEADERBOARD_NAME.match(name)):
        return "user_ledger"
    if name.endswith("_receipt.json") or name in ("plugin_admission.json", "user_safety_posture.json"):
        return "safety_receipt"
    if name in reports or name.endswith(".json"):
        return "program_report"
    return "code_asset"


def _walk_files():
    names = []
    self_report = os.path.basename(REPORT_FILE)
    for entry in os.scandir(HERE):
        if entry.name == self_report or entry.name.startswith(".") or entry.name in SKIP_DIRS:
            continue
        if entry.is_file():
            names.append(entry.name)
        elif entry.is_dir():
            for sub in os.scandir(entry.path):
                if sub.is_file() and not sub.name.startswith("."):
                    names.append("%s/%s" % (entry.name, sub.name))
    return sorted(names)


def inventory():
    """Read-only inventory of local file exposures, categories and erase eligibility."""
    REL, SAFE, ledgers, reports = _core_refs()
    files = []
    by_category = {k: 0 for k in CATEGORIES}
    for name in _walk_files():
        base = name.rsplit("/", 1)[-1]
        category = classify(base, ledgers, reports)
        by_category[category] += 1
        files.append({"name": name, "category": category,
                      "eraseEligible": CATEGORIES[category]["eraseEligible"],
                      "exportEligible": CATEGORIES[category]["exportEligible"]})
    undeclared = [f["name"] for f in files
                  if f["category"] == "user_ledger"
                  and not (f["name"] in SAFE.USER_LEDGER_FILES
                           or bool(LEADERBOARD_NAME.match(f["name"])))]
    return {
        "fileCount": len(files),
        "byCategory": by_category,
        "files": files,
        "keyMaterialExcluded": by_category["key_material"] == 0,
        "undeclaredUserData": undeclared,
        "eraseAllowlist": sorted(SAFE.USER_LEDGER_FILES) + ["leaderboard_<slug>.json"],
        "allowlistParity": tuple(SAFE.USER_LEDGER_FILES) == tuple(ledgers),
        "readsFileContents": False,
    }


def preview_erase():
    """Show exactly which paths a two-factor erase would touch; never delete."""
    REL, SAFE, ledgers, reports = _core_refs()
    present = set(_walk_files())
    affected = sorted(n for n in present
                      if n in SAFE.USER_LEDGER_FILES or bool(LEADERBOARD_NAME.match(n)))
    protected = sorted(n for n in present
                       if n not in affected and (n.startswith("owner_keys/")
                                                 or n.endswith("_receipt.json")
                                                 or n in reports))
    return {
        "schema": "redpacket-bangbang/data-retention-erase-preview/1",
        "executesErasure": False,
        "requireConfirmPhrase": SAFE.ERASE_CONFIRM_PHRASE,
        "requireUserConfirmed": True,
        "wouldErase": affected,
        "wouldEraseCount": len(affected),
        "protectedPaths": protected,
        "protectedCount": len(protected),
        "keyMaterialProtected": not any(n.startswith("owner_keys/") for n in affected),
        "receiptProtected": not any(n.endswith("_receipt.json") for n in affected),
        "unlocksNoGate": True,
    }


def build_report(write=False):
    """Build the read-only data retention posture report."""
    dd = _read("data_dictionary.json") or {}
    priv = _read("privacy_controls_report.json") or {}
    life = _read("local_lifecycle.json") or {}
    inv = inventory()
    doc = {
        "artifact": "redpacket_bangbang_data_retention",
        "schema": "redpacket-bangbang/data-retention-report/1",
        "policyVersion": "data-retention/1",
        "categories": CATEGORIES,
        "dictionaryFields": len(dd.get("fields", [])),
        "dictionaryForbiddenFields": list(dd.get("forbiddenFields", [])),
        "retentionPolicy": dd.get("retentionPolicy", ""),
        "inventory": inv,
        "erasePreview": preview_erase(),
        "privacyControlsPassed": sum(1 for c in priv.get("controls", []) if c.get("ok") is True),
        "privacyControlsTotal": len(priv.get("controls", [])),
        "lifecycleKeyMaterialExcluded": life.get("inventory", {}).get("keyMaterialExcluded") is True,
        "honestBoundary": {
            "dataRetentionPolicyUnlocksNoGate": True,
            "executesErasure": False,
            "readsFileContents": False,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
        },
        "unlocksNoGate": True,
    }
    doc["rootSha256"] = sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))
    if write:
        _atomic_write(REPORT_FILE, jdump(doc) + "\n")
    return doc


def verify():
    doc = build_report(write=False)
    stored = _read("data_retention.json")
    ep = doc["erasePreview"]
    inv = doc["inventory"]
    ok = (doc["dictionaryFields"] >= 10
          and bool(doc["dictionaryForbiddenFields"])
          and doc["privacyControlsPassed"] == 7 and doc["privacyControlsTotal"] == 7
          and doc["lifecycleKeyMaterialExcluded"] is True
          and inv["allowlistParity"] is True
          and inv["keyMaterialExcluded"] is True
          and not inv["undeclaredUserData"]
          and inv["readsFileContents"] is False
          and ep["executesErasure"] is False
          and ep["keyMaterialProtected"] is True
          and ep["receiptProtected"] is True
          and ep["unlocksNoGate"] is True
          and doc["honestBoundary"]["dataRetentionPolicyUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "dictionaryFields": doc["dictionaryFields"],
            "filesInventoried": inv["fileCount"],
            "undeclaredUserData": inv["undeclaredUserData"],
            "wouldEraseCount": ep["wouldEraseCount"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Local data retention posture and erase preview")
    ap.add_argument("--write", action="store_true", help="write data_retention.json")
    ap.add_argument("--verify", action="store_true", help="verify report and policy parity")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "inventory": {"fileCount": doc["inventory"]["fileCount"],
                      "byCategory": doc["inventory"]["byCategory"],
                      "keyMaterialExcluded": doc["inventory"]["keyMaterialExcluded"]},
        "erasePreview": {"wouldEraseCount": doc["erasePreview"]["wouldEraseCount"],
                         "executesErasure": doc["erasePreview"]["executesErasure"]}},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
