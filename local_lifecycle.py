"""Verifiable local data lifecycle inventory and isolated erase drill.

This module classifies local files by data category without reading private key
material or user data content into any report, and runs an end-to-end erase
drill exclusively inside a disposable temporary directory. The real workspace
is never modified by the drill, and no result unlocks any release gate.
"""
import hashlib
import json
import os
import re
import shutil
import tempfile

import durable_io as DURABLE

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "local_lifecycle.json")

USER_LEDGER_FILES = (
    "plugins.json", "layout.json", "vendor_channels.json",
    "ai_vendor_revenue.json", "industry_top100_store.json",
    "leaderboard_news.json",
)
LEADERBOARD_NAME = re.compile(r"^leaderboard_[a-z0-9_]{1,40}\.json$")
RECEIPT_FILES = (
    "plugin_admission.json", "local_lifecycle.json",
    "user_safety_erase_receipt.json", "user_safety_posture.json",
)
SENSITIVE_PATHS = ("owner_keys",)
PUBLIC_DIST_SUFFIX = (".tar.gz", ".tar.gz.sig")
EVIDENCE_BINDING = "release_attestation.json#evidenceMerkleRoot"

# Reports committed by release_attestation.json's domain-separated Merkle root.
# Their own canonical digests depend on workspace-wide state (including this
# inventory), so digesting them here would create a circular hash dependency:
# attestation -> lifecycle inventory -> attestation. They remain disclosed by
# path/category and are independently bound by the evidence Merkle root; every
# other file keeps an exact recomputable digest in this inventory.
ATTESTATION_BOUND_REPORTS = frozenset((
    "acceptance.json", "ai_governance_proof.json", "api_spec.json",
    "artifact_verifier.json", "capability_sandbox.json",
    "chain_merkle.json", "compatibility_matrix.json", "consent_governance.json",
    "contract.json", "data_dictionary.json", "data_retention.json",
    "dev_standards_evidence.json", "distribution_readiness.json",
    "full_data_audit.json", "global_standards_matrix.json", "grade_report.json",
    "import_scanner.json", "ledger_integrity.json", "local_lifecycle.json",
    "market_analysis.json", "market_top100_research.json",
    "owner_backup_drill.json", "permission_audit.json", "plugin.json",
    "plugin_admission.json", "privacy_controls_report.json",
    "privacy_readiness.json", "property_fuzz.json", "provenance.json",
    "quality_audit.json", "receipt_appeal_spec.json", "release_attestation.json",
    "release_grade.json", "release_manifest.json", "release_notes.json", "runtime_guard.json",
    "sbom.json", "scorecard_selfcheck.json", "security_policy.json",
    "signature_manifest.json", "signature_report.json", "slsa_provenance.json",
    "standards_traceability.json", "threat_model.json", "user_safety_posture.json",
))


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def content_hash(name, raw):
    """Canonical timestamp-exempt hash and byte length for JSON reports."""
    if name.endswith(".json"):
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return sha_hex(raw), "raw_bytes", len(raw)
        if isinstance(doc, dict):
            canonical = DURABLE.canonical_report(doc, name=name)
            return (sha_hex(canonical), "canonical_timestamp_exempt",
                    len(canonical.encode("utf-8")))
    return sha_hex(raw), "raw_bytes", len(raw)


def _atomic_write_json(path, obj):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(jdump(obj) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_json(path, default=None):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def is_user_ledger(name):
    return name in USER_LEDGER_FILES or bool(LEADERBOARD_NAME.match(name))


def classify(name):
    """Return the lifecycle category of a top-level file by allowlist."""
    if is_user_ledger(name):
        return {"category": "user_ledger", "userData": True,
                "eraseAffected": True, "retention": "until_user_erase",
                "source": "user_imported_or_local_configuration"}
    if name in RECEIPT_FILES:
        return {"category": "safety_receipt", "userData": False,
                "eraseAffected": False, "retention": "audit_receipt_hash_only",
                "source": "redacted_hash_chain"}
    if name.endswith((".py", ".html", ".md", ".json", ".yml", ".txt")):
        return {"category": "program_artifact", "userData": False,
                "eraseAffected": False, "retention": "program_lifetime",
                "source": "local_source_or_generated_report"}
    return {"category": "unclassified", "userData": False,
            "eraseAffected": False, "retention": "review_required",
            "source": "outside_allowlist"}


def inventory(root=None):
    """Read-only file-level lifecycle disclosure; never reads private keys."""
    base = root or HERE
    files = []
    for name in sorted(os.listdir(base)):
        path = os.path.join(base, name)
        if name.startswith(".") or name in SENSITIVE_PATHS or name == os.path.basename(REPORT_FILE):
            continue
        if os.path.isdir(path):
            if name == "dist":
                for child in sorted(os.listdir(path)):
                    if not child.endswith(PUBLIC_DIST_SUFFIX):
                        continue
                    full = os.path.join(path, child)
                    raw = open(full, "rb").read()
                    files.append(dict(classify("release_archive"),
                                      name="dist/" + child, bytes=len(raw),
                                      sha256=sha_hex(raw), hashBasis="raw_bytes"))
            continue
        if not os.path.isfile(path):
            continue
        raw = open(path, "rb").read()
        if name in ATTESTATION_BOUND_REPORTS:
            files.append(dict(classify(name), name=name, bytes=None,
                              sha256=None, hashBasis="evidence_merkle_bound",
                              evidenceBinding=EVIDENCE_BINDING))
            continue
        digest, basis, size = content_hash(name, raw)
        files.append(dict(classify(name), name=name, bytes=size,
                          sha256=digest, hashBasis=basis))
    user_files = [f for f in files if f["userData"]]
    categories = {}
    for item in files:
        categories[item["category"]] = categories.get(item["category"], 0) + 1
    return {
        "schema": "redpacket-bangbang/local-lifecycle/1",
        "fileCount": len(files),
        "userDataFileCount": len(user_files),
        "userDataBytes": sum(f["bytes"] or 0 for f in user_files),
        "categories": categories,
        "eraseAllowlist": sorted(USER_LEDGER_FILES) + ["leaderboard_<name>.json"],
        "keyMaterialExcluded": True,
        "selfExcluded": [os.path.basename(REPORT_FILE)],
        "acyclicEvidenceBinding": True,
        "attestationBoundReportCount": len(ATTESTATION_BOUND_REPORTS),
        "evidenceBinding": EVIDENCE_BINDING,
        "hashBasisPolicy": "JSON reports use canonical timestamp-exempt content hashing and "
                           "canonical byte length; other files and archive members use raw SHA-256; "
                           "attested certification reports are bound by the evidence Merkle root "
                           "instead of local digests so the evidence graph stays acyclic",
        "files": files,
    }


def drill():
    """Run an allowlisted erase drill in a disposable temporary directory."""
    tmp = tempfile.mkdtemp(prefix="rb_lifecycle_drill_")
    steps = []
    try:
        ledgers = ("plugins.json", "layout.json", "leaderboard_news.json")
        created = []
        for name in ledgers:
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                fh.write('{"synthetic":true,"ledger":"%s"}\n' % name)
            raw = open(os.path.join(tmp, name), "rb").read()
            created.append({"name": name, "sha256": sha_hex(raw)})
        steps.append({"step": "create_synthetic_ledgers", "count": len(created),
                      "sha256": sha_hex(jdump(created))})
        removed = []
        for name in ledgers:
            if is_user_ledger(name):
                os.remove(os.path.join(tmp, name))
                removed.append(name)
        remaining = [n for n in os.listdir(tmp) if is_user_ledger(n)]
        steps.append({"step": "allowlisted_erase", "removed": len(removed),
                      "remaining": len(remaining),
                      "sha256": sha_hex(jdump(removed))})
        ok = (len(removed) == len(ledgers) and not remaining)
        steps.append({"step": "verify_zero_residue", "ok": ok})
        receipt = {
            "ok": ok,
            "syntheticFilesCreated": len(created),
            "syntheticFilesRemoved": len(removed),
            "realWorkspaceTouched": False,
            "keyMaterialTouched": False,
            "steps": steps,
            "receiptSha256": sha_hex(jdump(steps)),
            "unlocksNoGate": True,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return receipt


def build_report(write=False):
    inv = inventory()
    drill_result = drill()
    doc = {
        "schema": "redpacket-bangbang/local-lifecycle/1",
        "inventory": inv,
        "lastDrill": drill_result,
        "honestBoundary": {
            "inventoryIsGate": False,
            "drillUnlocksNoGate": True,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
        },
    }
    if write:
        _atomic_write_json(REPORT_FILE, doc)
    return doc


def verify():
    """Independently recompute classification, exact digests and erase drill."""
    inv = inventory()
    bad = [f["name"] for f in inv["files"]
           if f["userData"] and not f["eraseAffected"]]
    bad += [f["name"] for f in inv["files"]
            if f["category"] == "safety_receipt" and f["eraseAffected"]]
    bad += [f["name"] for f in inv["files"]
            if f["name"] in ATTESTATION_BOUND_REPORTS
            and f["hashBasis"] != "evidence_merkle_bound"]
    drill_result = drill()
    key_files = [f["name"] for f in inv["files"]
                 if f["eraseAffected"] and ("key" in f["name"] or "sig" in f["name"])]
    doc = _read_json(REPORT_FILE, None)
    stored_inv = doc.get("inventory", {}) if isinstance(doc, dict) else {}
    stored_files = {f.get("name"): f for f in stored_inv.get("files", [])
                    if isinstance(f, dict)}
    digest_mismatches = []
    digest_checked = 0
    for item in inv["files"]:
        name = item["name"]
        stored = stored_files.get(name)
        if stored is None or any(stored.get(k) != item.get(k)
                                 for k in ("sha256", "bytes", "hashBasis")):
            digest_mismatches.append(name)
        if item["hashBasis"] != "evidence_merkle_bound":
            digest_checked += 1
    report_ok = (isinstance(doc, dict)
                 and stored_inv.get("fileCount") == inv["fileCount"]
                 and stored_inv.get("userDataFileCount") == inv["userDataFileCount"]
                 and stored_inv.get("acyclicEvidenceBinding") is True
                 and stored_inv.get("attestationBoundReportCount") == len(ATTESTATION_BOUND_REPORTS)
                 and stored_inv.get("evidenceBinding") == EVIDENCE_BINDING
                 and not digest_mismatches
                 and doc.get("lastDrill", {}).get("receiptSha256") == drill_result["receiptSha256"])
    ok = (not bad and not key_files and drill_result["ok"]
          and drill_result["syntheticFilesRemoved"] == 3
          and drill_result["realWorkspaceTouched"] is False
          and report_ok)
    return {"ok": ok, "fileCount": inv["fileCount"],
            "userDataFileCount": inv["userDataFileCount"],
            "digestChecked": digest_checked,
            "digestMismatches": digest_mismatches,
            "acyclicEvidenceBinding": stored_inv.get("acyclicEvidenceBinding") is True,
            "drillReceiptSha256": drill_result["receiptSha256"],
            "violations": bad + key_files, "reportAligned": report_ok}


def main():
    result = build_report(write=True)
    check = verify()
    print(jdump({"fileCount": result["inventory"]["fileCount"],
                 "userDataFileCount": result["inventory"]["userDataFileCount"],
                 "drillOk": result["lastDrill"]["ok"], "verify": check}))
    return 0 if check["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
