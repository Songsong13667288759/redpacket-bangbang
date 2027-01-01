#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Owner real-evidence registry for resolving B04/B05 human attestation (honest gate).

The program NEVER fabricates legal review, code-signing certificates,
notarization receipts or real-device QA. It only accepts owner-supplied real
files, binds their SHA-256 digests, and checks structural completeness.

Resolution model:
  * B04 technical layer: privacy_controls_report.json (7/7 machine-verified).
    B04 owner attestation: imported real DPIA / counsel privacy review record.
  * B05 technical layer: signature_report.json + compatibility_matrix.json.
    B05 owner attestation: imported real platform certificate fingerprints,
    notarization receipts and device-matrix records for macOS/Windows/Linux.
  * A blocker is moved out of ``activePublicReleaseBlockers`` ONLY when both its
    technical layer and its owner attestation are complete and verifiable.
  * Even if B04+B05 resolve, B01/B02/B03/B06/B07 remain; publicLaunchAllowed
    and productionReadinessGate are NEVER unlocked by this registry.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = "redpacket-bangbang/owner-evidence/1"
VERSION = "2.14.0"
EVIDENCE_FILE = os.path.join(HERE, "owner_evidence.json")
BLOCKERS = ("B04", "B05")
PLATFORMS = ("macos", "windows", "linux")
SELF_REFERENTIAL = {
    "owner_evidence.json", "privacy_controls_report.json", "compatibility_matrix.json",
    "signature_manifest.json", "signature_report.json", "release_grade.json",
    "release_manifest.json", "provenance.json", "distribution_readiness.json",
    "privacy_readiness.json", "threat_model.json", "data_dictionary.json",
}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def root_hash(doc):
    return sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))


def file_sha256(path):
    with open(path, "rb") as fh:
        return sha_hex(fh.read())


def _read_json(name):
    path = os.path.join(HERE, name)
    return json.load(open(path, "r", encoding="utf-8")) if os.path.isfile(path) else {}


def validate_real_file(path, expected_sha=None):
    """Validate an owner-supplied real evidence file; reject loops and symlinks."""
    path = os.path.abspath(path)
    if not os.path.isfile(path) or os.path.islink(path):
        raise ValueError("evidence must be a real regular file: %s" % path)
    if os.path.basename(path) in SELF_REFERENTIAL:
        raise ValueError("self-referential program report cannot be used as owner evidence")
    raw = open(path, "rb").read()
    if not raw.strip():
        raise ValueError("evidence file is empty: %s" % path)
    digest = sha_hex(raw)
    if expected_sha and digest != expected_sha.lower():
        raise ValueError("SHA-256 mismatch for %s" % path)
    rel = os.path.relpath(path, HERE)
    stored_path = rel if not rel.startswith("..") else path
    return {"file": os.path.basename(path), "path": stored_path,
            "bytes": len(raw), "sha256": digest}


def _evidence_path(ev):
    p = ev.get("path", "")
    return p if os.path.isabs(p) else os.path.join(HERE, p)


def empty_doc():
    return {"schema": SCHEMA, "artifact": "owner_evidence", "version": VERSION,
            "b04": [], "b05": {}, "notice": ("仅登记所有者提供的真实审查/签名/公证/真机证据文件哈希；"
                                             "程序不生成、不伪造、不替代合格法律意见与平台证书。")}


def load():
    return json.load(open(EVIDENCE_FILE, "r", encoding="utf-8")) if os.path.isfile(EVIDENCE_FILE) else empty_doc()


def save(doc):
    clean = {k: v for k, v in doc.items() if k != "rootSha256"}
    clean["rootSha256"] = root_hash(clean)
    tmp = EVIDENCE_FILE + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(clean) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, EVIDENCE_FILE)
    return clean


def import_b04(document, reviewer, jurisdiction, scope, date, expected_sha=None):
    if not all(isinstance(v, str) and v.strip() for v in (reviewer, jurisdiction, scope)):
        raise ValueError("reviewer, jurisdiction and scope are required")
    if not DATE_RE.match(date or ""):
        raise ValueError("date must be YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(date)
    except ValueError as exc:
        raise ValueError("invalid date: %s" % exc)
    evidence = validate_real_file(document, expected_sha)
    doc = load()
    doc.setdefault("b04", []).append({
        "reviewer": reviewer.strip(), "jurisdiction": jurisdiction.strip(),
        "scope": scope.strip(), "date": date, "evidence": evidence,
        "importedAt": None,
        "counselQualificationVerifiedByProgram": False,
        "legalAdviceByProgram": False,
    })
    return save(doc)


def import_b05(platform, certificate_fingerprint, notarization_receipt, device_matrix,
               expected_sha=None):
    if platform not in PLATFORMS:
        raise ValueError("platform must be one of %s" % ", ".join(PLATFORMS))
    if not HEX_RE.match(certificate_fingerprint or ""):
        raise ValueError("certificateFingerprint must be 32-128 hex characters")
    receipt = validate_real_file(notarization_receipt, expected_sha)
    matrix = validate_real_file(device_matrix)
    doc = load()
    doc.setdefault("b05", {})[platform] = {
        "certificateFingerprint": certificate_fingerprint.lower(),
        "notarizationReceipt": receipt,
        "deviceMatrix": matrix,
        "platformCertificateChainVerifiedByProgram": False,
        "deviceQaExecutedByProgram": False,
    }
    return save(doc)


def resolution():
    """Compute the honest, evidence-backed status of B04 and B05."""
    doc = load()
    pc = _read_json("privacy_controls_report.json")
    sig = _read_json("signature_report.json")
    cm = _read_json("compatibility_matrix.json")
    b04_tech = pc.get("technicalControlsResolved") is True
    b05_tech = (sig.get("signatureVerified") is True and sig.get("tamperRejected") is True
                and sig.get("pass") is True
                and cm.get("technicalLayerResolved") is True)

    b04_owner = bool(doc.get("b04")) and doc["rootSha256"] == root_hash(doc)
    for row in doc.get("b04", []):
        ev = row.get("evidence", {})
        p = _evidence_path(ev)
        if not os.path.isfile(p) or file_sha256(p) != ev.get("sha256"):
            b04_owner = False
    b05_owner = (all(p in doc.get("b05", {}) for p in PLATFORMS)
                 and doc["rootSha256"] == root_hash(doc))
    for platform, row in doc.get("b05", {}).items():
        for key in ("notarizationReceipt", "deviceMatrix"):
            ev = row.get(key, {})
            p = _evidence_path(ev)
            if not os.path.isfile(p) or file_sha256(p) != ev.get("sha256"):
                b05_owner = False

    statuses = {
        "B04": {"technicalLayerResolved": b04_tech,
                "ownerAttestationComplete": b04_owner,
                "resolved": b04_tech and b04_owner,
                "technicalEvidence": "privacy_controls_report.json",
                "ownerEvidenceCount": len(doc.get("b04", []))},
        "B05": {"technicalLayerResolved": b05_tech,
                "ownerAttestationComplete": b05_owner,
                "resolved": b05_tech and b05_owner,
                "technicalEvidence": ["signature_report.json", "compatibility_matrix.json"],
                "ownerEvidencePlatforms": sorted(doc.get("b05", {}).keys())},
    }
    resolved_ids = [k for k, v in statuses.items() if v["resolved"]]
    return {
        "schema": SCHEMA + "/resolution",
        "artifact": "owner_evidence_resolution",
        "version": VERSION,
        "blockerStatus": statuses,
        "resolvedBlockers": resolved_ids,
        "activePublicReleaseBlockers": 7 - len(resolved_ids),
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "productionCollectionEnabled": False,
        "unlocksNoGate": True,
        "counselQualificationVerifiedByProgram": False,
        "platformCertificateChainVerifiedByProgram": False,
        "notice": ("技术层与所有者真实证据同时齐备时，相应 B04/B05 人工认证阻塞解除；"
                   "其余生产采集、门禁、外部通道、回执闭环与研究快照边界不受影响。"),
    }


def verify():
    doc = load()
    res = resolution()
    checks = [{"id": "owner_evidence_root", "ok": not doc.get("rootSha256")
               or doc["rootSha256"] == root_hash(doc)}]
    for row in doc.get("b04", []):
        ev = row.get("evidence", {})
        p = _evidence_path(ev)
        checks.append({"id": "b04:%s" % ev.get("file"),
                       "ok": os.path.isfile(p) and file_sha256(p) == ev.get("sha256")})
    for platform, row in doc.get("b05", {}).items():
        for key in ("notarizationReceipt", "deviceMatrix"):
            ev = row.get(key, {})
            p = _evidence_path(ev)
            checks.append({"id": "b05:%s:%s" % (platform, key),
                           "ok": os.path.isfile(p) and file_sha256(p) == ev.get("sha256")})
    return {"ok": all(c["ok"] for c in checks), "checks": checks,
            "resolution": res, "unlocksNoGate": True}


def main():
    ap = argparse.ArgumentParser(description="Owner real-evidence registry for B04/B05")
    ap.add_argument("--import-b04", action="store_true", help="import real owner DPIA/legal review record")
    ap.add_argument("--import-b05", action="store_true", help="import real platform signing/device record")
    ap.add_argument("--document", help="B04 real review document path")
    ap.add_argument("--reviewer", help="named qualified reviewer")
    ap.add_argument("--jurisdiction", help="target jurisdiction")
    ap.add_argument("--scope", help="review scope")
    ap.add_argument("--date", help="review date YYYY-MM-DD")
    ap.add_argument("--platform", choices=PLATFORMS, help="B05 target platform")
    ap.add_argument("--certificate-fingerprint", help="platform certificate SHA-256 fingerprint")
    ap.add_argument("--notarization-receipt", help="real notarization receipt file")
    ap.add_argument("--device-matrix", help="real device QA matrix file")
    ap.add_argument("--sha256", help="optional expected SHA-256 of primary document")
    ap.add_argument("--status", action="store_true", help="print B04/B05 resolution")
    ap.add_argument("--verify", action="store_true", help="verify registry and imported file hashes")
    args = ap.parse_args()
    try:
        if args.import_b04:
            doc = import_b04(args.document, args.reviewer, args.jurisdiction,
                             args.scope, args.date, args.sha256)
            print(jdump({"ok": True, "b04Records": len(doc.get("b04", [])),
                         "rootSha256": doc["rootSha256"]}))
            return 0
        if args.import_b05:
            doc = import_b05(args.platform, args.certificate_fingerprint,
                             args.notarization_receipt, args.device_matrix, args.sha256)
            print(jdump({"ok": True, "b05Platforms": sorted(doc.get("b05", {}).keys()),
                         "rootSha256": doc["rootSha256"]}))
            return 0
        if args.verify:
            rep = verify()
            print(jdump(rep))
            return 0 if rep["ok"] else 1
        print(jdump(resolution()))
        return 0
    except (ValueError, OSError) as exc:
        print(jdump({"ok": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
