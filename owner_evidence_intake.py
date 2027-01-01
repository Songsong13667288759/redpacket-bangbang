#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Owner real-evidence intake, preflight and honest gap navigation (B01-B07).

This module NEVER fabricates legal review, code-signing certificates,
notarization receipts, real-device QA, vendor payout receipts or external
certification. It only:
  * declares the exact owner-supplied real evidence required by each blocker,
  * preflights owner-supplied files read-only (regular file, non-symlink,
    non-self-referential, SHA-256, date, hex fingerprint, CSV header),
  * prints the exact owner_evidence.py import command after a clean preflight,
  * delegates actual import to owner_evidence.py,
  * reports the live, evidence-backed gap status of B01-B07.

All local reports and checks are unlocksNoGate=true; no red line is relaxed.
"""
import argparse
import csv
import datetime
import io
import json
import os
import re
import sys
import tempfile

import durable_io as DURABLE
import owner_evidence as OWNER

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "owner_evidence_intake.json")
SCHEMA = "redpacket-bangbang/owner-evidence-intake/1"
VERSION = "2.14.0"
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
DEVICE_MATRIX_COLUMNS = (
    "os", "version", "arch", "deviceIdHash", "result", "executedAt", "reviewer",
)
RED_LINES = {
    "publicLaunchAllowed": False,
    "productionReadinessGate": "blocked",
    "productionCollectionEnabled": False,
    "externallyCertified": False,
    "ownerEvidenceCompleted": 0,
    "standardsMatrixIsGate": False,
    "qualityScoreIsGate": False,
    "realVendorPayoutReceiptsNow": 0,
    "assistantRevenueGenerated": 0,
}


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _read_json(name, root=HERE):
    path = os.path.join(root, name)
    return json.load(open(path, "r", encoding="utf-8")) if os.path.isfile(path) else {}


def _real_file(path, expected_sha=None, root=HERE):
    """Read-only validation of an owner-supplied real evidence file."""
    path = os.path.abspath(path)
    if not os.path.isfile(path) or os.path.islink(path):
        return False, "evidence must be an existing regular non-symlink file"
    if os.path.basename(path) in OWNER.SELF_REFERENTIAL:
        return False, "program self-referential report cannot be used as owner evidence"
    raw = open(path, "rb").read()
    if not raw.strip():
        return False, "evidence file is empty"
    digest = OWNER.sha_hex(raw)
    if expected_sha and digest != expected_sha.lower():
        return False, "SHA-256 mismatch"
    rel = os.path.relpath(path, root)
    return True, {"file": os.path.basename(path),
                  "path": rel if not rel.startswith("..") else path,
                  "bytes": len(raw), "sha256": digest}


def _valid_date(date):
    if not DATE_RE.match(date or ""):
        return False
    try:
        datetime.date.fromisoformat(date)
        return True
    except ValueError:
        return False


def _csv_columns(path):
    """Return the header column names of a real device-matrix CSV."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        head = fh.readline().strip()
    return tuple(c.strip() for c in next(csv.reader(io.StringIO(head)), []))


def preflight_b04(document, reviewer, jurisdiction, scope, date, expected_sha=None, root=HERE):
    """Read-only preflight for a real B04 DPIA / qualified legal review record."""
    problems = []
    if not all(isinstance(v, str) and v.strip() for v in (reviewer, jurisdiction, scope)):
        problems.append("reviewer, jurisdiction and scope are required")
    if not _valid_date(date):
        problems.append("date must be a valid YYYY-MM-DD")
    ok, detail = _real_file(document, expected_sha, root=root)
    if not ok:
        problems.append(detail)
    cmd = ("python3 owner_evidence.py --import-b04 --document %s --reviewer %s "
           "--jurisdiction %s --scope %s --date %s" %
           (document, reviewer, jurisdiction, scope, date))
    if expected_sha:
        cmd += " --sha256 " + expected_sha
    return {"ok": not problems, "problems": problems, "evidence": detail if ok else None,
            "ownerCommand": cmd, "writesToWorkspace": False}


def preflight_b05(platform, certificate_fingerprint, notarization_receipt, device_matrix,
                  expected_sha=None, root=HERE):
    """Read-only preflight for real B05 platform signing/notarization/device QA."""
    problems = []
    if platform not in OWNER.PLATFORMS:
        problems.append("platform must be one of %s" % ", ".join(OWNER.PLATFORMS))
    if not HEX_RE.match(certificate_fingerprint or ""):
        problems.append("certificateFingerprint must be 32-128 hex characters")
    ok_receipt, receipt = _real_file(notarization_receipt, expected_sha, root=root)
    if not ok_receipt:
        problems.append("notarizationReceipt: " + receipt)
    ok_matrix, matrix = _real_file(device_matrix, root=root)
    if not ok_matrix:
        problems.append("deviceMatrix: " + matrix)
    if ok_matrix:
        cols = _csv_columns(device_matrix)
        if not all(c in cols for c in DEVICE_MATRIX_COLUMNS):
            problems.append("deviceMatrix CSV missing columns: " +
                            ",".join(c for c in DEVICE_MATRIX_COLUMNS if c not in cols))
    cmd = ("python3 owner_evidence.py --import-b05 --platform %s --certificate-fingerprint %s "
           "--notarization-receipt %s --device-matrix %s" %
           (platform, certificate_fingerprint, notarization_receipt, device_matrix))
    if expected_sha:
        cmd += " --sha256 " + expected_sha
    return {"ok": not problems, "problems": problems,
            "evidence": {"notarizationReceipt": receipt if ok_receipt else None,
                         "deviceMatrix": matrix if ok_matrix else None},
            "ownerCommand": cmd, "writesToWorkspace": False}


def _resolve_abs(path):
    """Resolve an owner-supplied path against HERE when relative."""
    if not path or os.path.isabs(path):
        return path
    return os.path.abspath(os.path.join(HERE, path))


def _receipt_fields():
    """Read the anonymous real-receipt field specification without fabricating rows."""
    path = os.path.join(HERE, "receipt_appeal_spec.json")
    doc = _read_json(path) if os.path.isfile(path) else {}
    return doc.get("receiptSchema", [])


def _requirements():
    """Declare the exact owner real-evidence requirement for each public-release blocker."""
    return [
        {"blocker": "B04", "title": "合格法律/隐私审查（DPIA）",
         "technicalLayer": "privacy_controls_report.json（7/7 机验）",
         "ownerRealEvidence": ["经合格审查人签署的真实 DPIA 或隐私法律意见书（PDF/文本）",
                               "审查人姓名、司法辖区、审查范围与审查日期"],
         "templateSpec": {"fields": ["reviewer", "jurisdiction", "scope", "date", "document"],
                          "fabricatedRows": 0},
         "importCommand": "python3 owner_evidence.py --import-b04 --document <signed-dpia.pdf> --reviewer <counsel> --jurisdiction <EU/US/CN> --scope <scope> --date YYYY-MM-DD",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B05", "title": "三平台签名证书、公证回执与真机 QA",
         "technicalLayer": "signature_report.json + compatibility_matrix.json",
         "ownerRealEvidence": ["macos/windows/linux 三平台真实证书 SHA-256 指纹",
                               "各平台真实公证或签名回执文件",
                               "各平台真实真机矩阵 CSV（含 %s 列）" % ",".join(DEVICE_MATRIX_COLUMNS)],
         "templateSpec": {"platforms": list(OWNER.PLATFORMS),
                          "deviceMatrixColumns": list(DEVICE_MATRIX_COLUMNS),
                          "fabricatedRows": 0},
         "importCommand": "python3 owner_evidence.py --import-b05 --platform <macos|windows|linux> --certificate-fingerprint <hex> --notarization-receipt <file> --device-matrix <csv>",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B01", "title": "唯一合法排序键（独立核验的真实到账回执）",
         "technicalLayer": "三主榜与备用榜分离、无排序键伪造",
         "ownerRealEvidence": ["法律、支付与厂商授权齐备后的真实到账回执匿名汇总",
                               "独立核验记录与用户明示导入确认"],
         "templateSpec": {"fields": _receipt_fields(), "fabricatedRows": 0},
         "importCommand": "由所有者在法律、支付与厂商授权齐备后自行开启生产采集与真实回执导入",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B06", "title": "真实到账回执闭环与争议申诉",
         "technicalLayer": "receipt_appeal_spec.json 字段与状态机",
         "ownerRealEvidence": ["可审计的真实回执闭环运行记录", "争议申诉受理与人工裁决记录"],
         "templateSpec": {"spec": "receipt_appeal_spec.json", "fabricatedRows": 0},
         "importCommand": "按 receipt_appeal_spec.json 运行可审计回执闭环与争议申诉流程",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B03", "title": "外部厂商只读通道合规评审",
         "technicalLayer": "仅 127.0.0.1:8770 回环占位通道",
         "ownerRealEvidence": ["托管/TLS/认证授权/隔离评审的真实记录",
                               "外部只读通道上线批准"],
         "templateSpec": {"fields": ["hostingReview", "tlsReview", "authzReview", "isolationReview"],
                          "fabricatedRows": 0},
         "importCommand": "为外部厂商只读通道单独设计托管、TLS、认证授权与隔离评审",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B02", "title": "所有者签字放行与独立安全/合规复核",
         "technicalLayer": "发行体检、标准矩阵、离线验签链",
         "ownerRealEvidence": ["合格独立复核机构的真实报告与指纹", "所有者签字放行决议"],
         "templateSpec": {"fields": ["independentReviewReport", "ownerSignoffResolution"],
                          "fabricatedRows": 0},
         "importCommand": "在其余阻塞闭合后由人工裁决 publicLaunchAllowed",
         "verifiedByProgram": False, "unlocksNoGate": True},
        {"blocker": "B07", "title": "市场研究快照与用户榜事实隔离",
         "technicalLayer": "market_top100_research.json 不并入榜单",
         "ownerRealEvidence": ["对外材料的事实/推断/待验证分级复核记录"],
         "templateSpec": {"fields": ["factInferenceUnverifiedReview"], "fabricatedRows": 0},
         "importCommand": "确保市场研究快照永不并入用户榜或公开宣称",
         "verifiedByProgram": False, "unlocksNoGate": True},
    ]


def _status(root=HERE):
    res = OWNER.resolution()
    reg = OWNER.load()
    reqs = _requirements()
    for item in reqs:
        bid = item["blocker"]
        if bid == "B04":
            item["technicalLayerReady"] = res["blockerStatus"]["B04"]["technicalLayerResolved"]
            item["ownerEvidenceReady"] = res["blockerStatus"]["B04"]["ownerAttestationComplete"]
            item["ownerEvidenceCount"] = len(reg.get("b04", []))
        elif bid == "B05":
            item["technicalLayerReady"] = res["blockerStatus"]["B05"]["technicalLayerResolved"]
            item["ownerEvidenceReady"] = res["blockerStatus"]["B05"]["ownerAttestationComplete"]
            item["ownerEvidencePlatforms"] = sorted(reg.get("b05", {}).keys())
        else:
            item["technicalLayerReady"] = True
            item["ownerEvidenceReady"] = False
        item["resolved"] = item["technicalLayerReady"] and item["ownerEvidenceReady"]
    return {"requirements": reqs, "ownerEvidenceResolution": res,
            "unresolvedBlockers": [r["blocker"] for r in reqs if not r["resolved"]]}


def _red_line_checks(contract, res, root=HERE):
    gates = contract.get("honestBoundary", {}).get("gates", {})
    out = []
    for key, expected in RED_LINES.items():
        if key in gates:
            out.append({"id": "redline:%s" % key, "ok": gates.get(key) == expected})
    for key in ("publicLaunchAllowed", "productionReadinessGate",
                "productionCollectionEnabled", "unlocksNoGate"):
        expected = True if key == "unlocksNoGate" else RED_LINES.get(key)
        out.append({"id": "resolution:%s" % key, "ok": res.get(key) == expected})
    return out


def _static_checks(root=HERE):
    """Verify intake integrity, red lines and fail-closed preflight behavior."""
    contract = _read_json("contract.json", root)
    res = OWNER.load()
    resolution = OWNER.resolution()
    status = _status(root)
    checks = _red_line_checks(contract, resolution, root)
    checks.append({"id": "requirements_seven_blockers",
                   "ok": [r["blocker"] for r in status["requirements"]] ==
                   ["B04", "B05", "B01", "B06", "B03", "B02", "B07"]})
    checks.append({"id": "no_fabricated_evidence_rows",
                   "ok": all(r["templateSpec"].get("fabricatedRows", 0) == 0
                             for r in status["requirements"])
                   and status["ownerEvidenceResolution"]["resolvedBlockers"] == []})
    checks.append({"id": "zero_external_egress",
                   "ok": contract.get("honestBoundary", {}).get("gates", {}).get("externalNetworkRequests") == 0})
    checks.append({"id": "preflight_rejects_self_referential",
                   "ok": not preflight_b04("privacy_controls_report.json", "counsel", "EU",
                                           "scope", "2026-12-31", root=root)["ok"]})
    checks.append({"id": "preflight_rejects_bad_date",
                   "ok": not preflight_b04("README.md", "counsel", "EU", "scope",
                                           "2026-02-30", root=root)["ok"]})
    checks.append({"id": "preflight_rejects_bad_fingerprint",
                   "ok": not preflight_b05("macos", "short", "README.md", "README.md",
                                           root=root)["ok"]})
    checks.append({"id": "preflight_rejects_missing_matrix_columns",
                   "ok": _csv_columns_missing(root)})
    checks.append({"id": "preflight_rejects_sha_mismatch",
                   "ok": not preflight_b04("README.md", "counsel", "EU", "scope", "2026-12-31",
                                           expected_sha="0" * 64, root=root)["ok"]})
    checks.append({"id": "preflight_control_clean",
                   "ok": preflight_b04("README.md", "counsel", "EU", "scope", "2026-12-31",
                                       root=root)["ok"]})
    checks.append({"id": "registry_hash_intact",
                   "ok": not res.get("rootSha256") or res["rootSha256"] == OWNER.root_hash(res)})
    return checks


def _csv_columns_missing(root):
    """Check that a matrix CSV lacking required columns is rejected in a disposable dir."""
    tmp = tempfile.mkdtemp(prefix="rb_intake_probe_")
    try:
        path = os.path.join(tmp, "matrix.csv")
        DURABLE.atomic_write_text(path, "os,version,arch\n")
        receipt = os.path.join(root, "README.md")
        return not preflight_b05("macos", "a" * 64, receipt, path, root=root)["ok"]
    finally:
        if os.path.isfile(os.path.join(tmp, "matrix.csv")):
            os.unlink(os.path.join(tmp, "matrix.csv"))
        os.rmdir(tmp)


def evaluate(root=HERE):
    """Recompute the deterministic owner-evidence intake report from live disk."""
    status = _status(root)
    checks = _static_checks(root)
    failed = [c["id"] for c in checks if not c["ok"]]
    doc = {
        "schema": SCHEMA,
        "artifact": "owner_evidence_intake",
        "version": VERSION,
        "status": status,
        "checks": checks,
        "summary": {"checksTotal": len(checks), "checksPassed": len(checks) - len(failed),
                    "checksFailed": len(failed), "failedIds": failed,
                    "ok": not failed, "blockerCount": len(status["requirements"]),
                    "unresolvedBlockerCount": len(status["unresolvedBlockers"]),
                    "fabricatedEvidenceCount": 0, "realWorkspaceTouched": False},
        "honestBoundary": dict(RED_LINES, publicationAllowed=False,
                               assistantSignsOrNotarizes=False,
                               registryDelegatesTo="owner_evidence.py",
                               unlocksNoGate=True),
        "notice": ("仅声明所有者真实证据需求、预检字段与缺口导航；程序不生成、不伪造、不替代"
                   "合格法律意见、平台证书、公证回执、真机 QA 或真实到账回执，不解锁任何门禁。"),
    }
    doc["rootSha256"] = OWNER.sha_hex(DURABLE.strict_canonical_report(doc))
    return doc


def _write_report(doc, root=HERE):
    """Force an atomic write; canonical content addressing skips rootSha256-only changes."""
    path = os.path.join(root, "owner_evidence_intake.json")
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(jdump(doc) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return DURABLE.fsync_dir(os.path.dirname(path))


def verify(root=HERE):
    """Read-only comparison of the stored report against a live recomputation."""
    path = os.path.join(root, "owner_evidence_intake.json")
    stored = json.load(open(path, "r", encoding="utf-8")) if os.path.isfile(path) else {}
    fresh = evaluate(root)
    ok = (stored.get("rootSha256") == fresh["rootSha256"]
          and fresh["summary"]["ok"] is True
          and stored.get("honestBoundary", {}).get("unlocksNoGate") is True)
    print(jdump({"ok": ok, "rootSha256": fresh["rootSha256"],
                 "checksPassed": fresh["summary"]["checksPassed"],
                 "checksTotal": fresh["summary"]["checksTotal"]}))
    return ok


def main():
    ap = argparse.ArgumentParser(description="Owner real-evidence intake and preflight")
    ap.add_argument("--write", action="store_true", help="write deterministic intake report")
    ap.add_argument("--verify", action="store_true", help="read-only report verification")
    ap.add_argument("--status", action="store_true", help="print B01-B07 evidence gap status")
    ap.add_argument("--preflight-b04", action="store_true", help="read-only B04 preflight")
    ap.add_argument("--preflight-b05", action="store_true", help="read-only B05 preflight")
    ap.add_argument("--import-b04", action="store_true", help="delegate real B04 import")
    ap.add_argument("--import-b05", action="store_true", help="delegate real B05 import")
    ap.add_argument("--document")
    ap.add_argument("--reviewer")
    ap.add_argument("--jurisdiction")
    ap.add_argument("--scope")
    ap.add_argument("--date")
    ap.add_argument("--platform", choices=OWNER.PLATFORMS)
    ap.add_argument("--certificate-fingerprint")
    ap.add_argument("--notarization-receipt")
    ap.add_argument("--device-matrix")
    ap.add_argument("--sha256")
    args = ap.parse_args()
    if args.write:
        doc = evaluate()
        _write_report(doc)
        print(jdump({"ok": doc["summary"]["ok"], "rootSha256": doc["rootSha256"],
                     "checksPassed": doc["summary"]["checksPassed"]}))
        return 0 if doc["summary"]["ok"] else 1
    if args.verify:
        return 0 if verify() else 1
    if args.preflight_b04 or args.import_b04:
        document = _resolve_abs(args.document)
        rep = preflight_b04(document, args.reviewer, args.jurisdiction,
                            args.scope, args.date, args.sha256)
        if args.import_b04 and rep["ok"]:
            doc = OWNER.import_b04(document, args.reviewer, args.jurisdiction,
                                   args.scope, args.date, args.sha256)
            rep["imported"] = True
            rep["rootSha256"] = doc["rootSha256"]
        print(jdump(rep))
        return 0 if rep["ok"] else 1
    if args.preflight_b05 or args.import_b05:
        receipt = _resolve_abs(args.notarization_receipt)
        matrix = _resolve_abs(args.device_matrix)
        rep = preflight_b05(args.platform, args.certificate_fingerprint,
                            receipt, matrix, args.sha256)
        if args.import_b05 and rep["ok"]:
            doc = OWNER.import_b05(args.platform, args.certificate_fingerprint,
                                   receipt, matrix, args.sha256)
            rep["imported"] = True
            rep["rootSha256"] = doc["rootSha256"]
        print(jdump(rep))
        return 0 if rep["ok"] else 1
    print(jdump(_status()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
