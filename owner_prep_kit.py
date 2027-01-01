#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic preparation kit for distribution signing (B05) and real
payout-receipt / dispute appeal closure (B06).

Honest boundary:
  * Preparation artifacts ONLY. No signing, notarization, device-matrix test,
    real receipt import, payout or dispute handling is performed here.
  * distribution_readiness.json: signingExecutionCompleted=false,
    notarizationCompleted=false, deviceMatrixCompleted=false.
  * receipt_appeal_spec.json: realReceiptRowsNow=0, receiptLoopLive=false,
    disputeChannelLive=false, rankingKeyEligible=false.
  * unlocksNoGate=true on both documents; 7 public-release blockers remain.
  * Zero external dependencies, zero timestamps, zero user data reads.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = "redpacket-bangbang/owner-prep-kit/1"
VERSION = "2.14.0"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stamp(doc):
    clone = dict(doc)
    clone.pop("rootSha256", None)
    clone["rootSha256"] = sha_hex(jdump(clone))
    return clone


def build_distribution_readiness():
    platforms = [
        {"id": "macos", "architectures": ["arm64", "x86_64"],
         "signingTool": "codesign --force --options runtime --sign <DeveloperID>",
         "notarizationTool": "xcrun notarytool submit <signed-archive> --keychain-profile <profile> --wait",
         "verificationTool": "codesign --verify --deep --strict <app> && spctl --assess --type execute <app>",
         "status": "not_executed", "requiresHumanOwner": True},
        {"id": "windows", "architectures": ["x86_64", "arm64"],
         "signingTool": "signtool sign /fd SHA256 /tr <timestamp-url> /f <cert.pfx> <installer.exe>",
         "notarizationTool": "Submit signed installer to Microsoft SmartScreen reputation program",
         "verificationTool": "signtool verify /pa /v <installer.exe>",
         "status": "not_executed", "requiresHumanOwner": True},
        {"id": "linux", "architectures": ["x86_64", "arm64"],
         "signingTool": "gpg --detach-sign --armor --local-user <owner-key> <archive.tar.gz>",
         "notarizationTool": "Publish detached signature and checksums.sha256 on owner-controlled channel",
         "verificationTool": "gpg --verify <archive.tar.gz.asc> <archive.tar.gz>",
         "status": "not_executed", "requiresHumanOwner": True},
    ]
    matrix = [
        {"os": "macOS", "versions": ["14", "15"], "architectures": ["arm64", "x86_64"]},
        {"os": "Windows", "versions": ["11", "Server 2022"], "architectures": ["x86_64", "arm64"]},
        {"os": "Linux", "versions": ["Ubuntu 24.04 LTS", "Debian 12"], "architectures": ["x86_64", "arm64"]},
        {"os": "Browser", "versions": ["Chromium current", "WebKit current", "Firefox current"],
         "architectures": ["desktop"], "scope": "offline dashboard.html and vendor T0 view"},
    ]
    doc = {
        "schema": SCHEMA + "/distribution-readiness",
        "artifact": "distribution_readiness",
        "version": VERSION,
        "blocker": "B05",
        "archive": "dist/redpacket-bangbang-%s.tar.gz" % VERSION,
        "checksums": "checksums.sha256",
        "reproduceReport": "reproduce_report.json",
        "platforms": platforms,
        "deviceCompatibilityMatrixTemplate": matrix,
        "signingExecutionCompleted": False,
        "notarizationCompleted": False,
        "deviceMatrixCompleted": False,
        "ownerActionsRequired": True,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "publicReleaseBlockers": 7,
        "notice": ("仅提供签名、公证与真机矩阵的命令模板和检查表；本程序未执行任何签名或公证，"
                   "不持有开发者证书与私钥，不替代平台审核，不解锁任何门禁。"),
    }
    return stamp(doc)


def build_receipt_appeal_spec():
    receipt_fields = [
        {"name": "receiptIdHash", "type": "sha256_hex", "pii": False,
         "purpose": "deduplicate anonymized vendor payout receipts"},
        {"name": "vendorAnonymousIdHash", "type": "sha256_hex", "pii": False,
         "purpose": "group by vendor without publishing identity"},
        {"name": "amountBucket", "type": "enum", "pii": False,
         "purpose": "coarsened amount band; never raw transfer amount"},
        {"name": "paidAtHourBucket", "type": "integer_0_8759", "pii": False,
         "purpose": "365x24 hour slot, no exact timestamp"},
        {"name": "channelCodeHash", "type": "sha256_hex", "pii": False,
         "purpose": "same-identity channel commitment only, not settlement proof"},
        {"name": "attestationHash", "type": "sha256_hex", "pii": False,
         "purpose": "hash-chain link to prior receipt"},
        {"name": "source", "type": "string", "pii": False,
         "purpose": "owner-declared source"},
        {"name": "asOf", "type": "iso_date", "pii": False,
         "purpose": "owner-declared snapshot date"},
        {"name": "userConfirmed", "type": "boolean", "pii": False,
         "purpose": "explicit owner confirmation required for any import"},
    ]
    forbidden = ["plaintextPii", "signingSalt", "qrOriginalImage", "rawTransferAmount",
                 "exactTimestamp", "paymentCredential", "rankingSignalBytes"]
    states = ["submitted", "under_review", "accepted", "rejected", "withdrawn", "closed"]
    transitions = [
        {"from": "submitted", "to": "under_review", "requires": ["ownerReviewed"]},
        {"from": "submitted", "to": "withdrawn", "requires": ["userConfirmed"]},
        {"from": "under_review", "to": "accepted", "requires": ["ownerReviewed", "userConfirmed", "auditChainHash"]},
        {"from": "under_review", "to": "rejected", "requires": ["ownerReviewed", "auditChainHash"]},
        {"from": "under_review", "to": "withdrawn", "requires": ["userConfirmed"]},
        {"from": "accepted", "to": "closed", "requires": ["ownerReviewed", "auditChainHash"]},
        {"from": "rejected", "to": "closed", "requires": ["ownerReviewed", "auditChainHash"]},
    ]
    doc = {
        "schema": SCHEMA + "/receipt-appeal-spec",
        "artifact": "receipt_appeal_spec",
        "version": VERSION,
        "blocker": "B06",
        "realReceiptRowsNow": 0,
        "receiptLoopLive": False,
        "disputeChannelLive": False,
        "rankingKeyEligible": False,
        "rankingKeyCondition": ("Only anonymized, independently verified real vendor payout receipts "
                                "imported with owner confirmation may become the sole legitimate ranking key."),
        "receiptSchema": receipt_fields,
        "forbiddenFields": forbidden,
        "disputeStateMachine": {"states": states, "transitions": transitions,
                                "immutableAuditLog": True, "noAutoAdjudication": True},
        "ownerActionsRequired": True,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionCollectionEnabled": False,
        "publicReleaseBlockers": 7,
        "notice": ("仅定义真实到账回执匿名汇总与争议申诉的规范与状态机；当前无任何真实回执行，"
                   "本程序不代收资金、不自动判责、不伪造到账证明、不解锁生产采集门禁。"),
    }
    return stamp(doc)


BUILDERS = {
    "distribution_readiness.json": build_distribution_readiness,
    "receipt_appeal_spec.json": build_receipt_appeal_spec,
}


def write_all():
    for name, fn in BUILDERS.items():
        path = os.path.join(HERE, name)
        tmp = path + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(jdump(fn()) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    return verify()


def verify():
    checks = []
    for name, fn in BUILDERS.items():
        path = os.path.join(HERE, name)
        stored = json.load(open(path, "r", encoding="utf-8")) if os.path.isfile(path) else None
        checks.append({"id": name, "ok": stored == fn()})
    return {"ok": all(c["ok"] for c in checks), "checks": checks,
            "unlocksNoGate": True, "version": VERSION}


def main():
    ap = argparse.ArgumentParser(description="B05/B06 deterministic owner preparation kit")
    ap.add_argument("--write", action="store_true", help="write preparation documents")
    ap.add_argument("--verify", action="store_true", help="verify preparation documents")
    args = ap.parse_args()
    if args.write:
        rep = write_all()
    else:
        rep = verify()
    print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
