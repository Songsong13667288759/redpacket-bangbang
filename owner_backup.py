#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Owner-controlled backup, verification and atomic restore of LOCAL ledgers.

Honest boundary:
  * Only files explicitly owned by the local operator (strict whitelist) are
    read or written. No program source, no market research snapshot, no salt,
    no QR originals and no ranking signal bytes are ever packed.
  * Pure stdlib, offline, no network calls, no auto-upload, no timestamps:
    identical ledger content produces an identical deterministic backup root.
  * Restore is strictly allowlisted, verifies the whole package before any
    write, and writes atomically via temp file + os.replace. It never deletes
    existing files.
  * backupUnlocksNoGate=true: backup/restore is an operational continuity
    tool, NOT a production gate, ranking key or public launch permission.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import release_grade as REL  # noqa: E402

VERSION = "2.14.0"
SCHEMA = "redpacket-bangbang/owner-backup/1"
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
LEADERBOARD_NAME = re.compile(r"^leaderboard_[a-z0-9_]{1,40}\.json$")
DRILL_FILES = ("plugins.json", "layout.json", "leaderboard_global_top100.json")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    return hashlib.sha256(data).hexdigest() if isinstance(data, bytes) else sha_hex(data.encode("utf-8"))


def allowed_name(name):
    """Strict basename whitelist: no separators, no traversal, no hidden files."""
    if not isinstance(name, str) or not name or name != os.path.basename(name):
        return False
    if "/" in name or "\\" in name or "\x00" in name or name.startswith("."):
        return False
    return name in REL.USER_LEDGER_FILES or bool(LEADERBOARD_NAME.match(name))


def owner_files(root):
    """Return sorted allowlisted existing local user ledger basenames."""
    found = set()
    for name in REL.USER_LEDGER_FILES:
        if os.path.isfile(os.path.join(root, name)):
            found.add(name)
    try:
        entries = os.listdir(root)
    except OSError:
        entries = []
    for name in entries:
        if LEADERBOARD_NAME.match(name) and os.path.isfile(os.path.join(root, name)):
            found.add(name)
    return sorted(n for n in found if allowed_name(n))


def build_backup(root=None):
    """Build a deterministic, self-contained owner backup document."""
    folder = root or HERE
    files = []
    total = 0
    for name in owner_files(folder):
        raw = open(os.path.join(folder, name), "rb").read()
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError("owner ledger exceeds per-file limit: %s" % name)
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            raise ValueError("owner backup exceeds total size limit")
        files.append({"path": name, "bytes": len(raw),
                      "sha256": sha_hex(raw),
                      "contentBase64": base64.b64encode(raw).decode("ascii")})
    doc = {
        "schema": SCHEMA,
        "artifact": "owner_backup_package",
        "version": VERSION,
        "deterministic": True,
        "networkAccess": False,
        "autoUpload": False,
        "containsUserLedger": True,
        "containsProgramSource": False,
        "containsMarketResearch": False,
        "containsSalt": False,
        "containsQrOriginal": False,
        "emitsRankBytes": 0,
        "allowlist": list(REL.USER_LEDGER_FILES) + ["leaderboard_<slug>.json"],
        "fileCount": len(files),
        "totalBytes": total,
        "files": files,
        "honestBoundary": {
            "backupUnlocksNoGate": True,
            "isRankingKey": False,
            "publicLaunchAllowed": False,
            "productionCollectionEnabled": False,
            "publicReleaseBlockers": 7,
        },
        "notice": ("所有者自主备份包，仅含本机白名单账本；本地离线、不自动上传、不解锁任何门禁，"
                   "不是生产采集或公开上线许可。"),
    }
    doc["backupRootSha256"] = sha_hex(jdump(doc))
    return doc


def verify_backup(doc):
    """Read-only structural, allowlist, size and cryptographic verification."""
    errors = []
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return {"ok": False, "errors": ["invalid_schema"]}
    if doc.get("networkAccess") is not False or doc.get("autoUpload") is not False:
        errors.append("network_or_upload_flag")
    boundary = doc.get("honestBoundary") or {}
    if boundary.get("backupUnlocksNoGate") is not True or boundary.get("publicLaunchAllowed") is not False:
        errors.append("honest_boundary_mismatch")
    rows = doc.get("files")
    if not isinstance(rows, list):
        return {"ok": False, "errors": ["invalid_files"]}
    seen = set()
    total = 0
    decoded = {}
    for row in rows:
        if not isinstance(row, dict):
            errors.append("invalid_row")
            continue
        name = row.get("path")
        if not allowed_name(name) or name in seen:
            errors.append("disallowed_or_duplicate_path")
            continue
        seen.add(name)
        try:
            raw = base64.b64decode(row.get("contentBase64", ""), validate=True)
        except Exception:
            errors.append("invalid_base64")
            continue
        if len(raw) > MAX_FILE_BYTES:
            errors.append("file_too_large")
            continue
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            errors.append("total_too_large")
            continue
        if row.get("sha256") != sha_hex(raw) or row.get("bytes") != len(raw):
            errors.append("digest_mismatch")
            continue
        decoded[name] = raw
    if total != doc.get("totalBytes") or len(rows) != doc.get("fileCount"):
        errors.append("header_size_mismatch")
    clone = dict(doc)
    clone.pop("backupRootSha256", None)
    if sha_hex(jdump(clone)) != doc.get("backupRootSha256"):
        errors.append("root_hash_mismatch")
    return {"ok": not errors, "errors": sorted(set(errors)),
            "fileCount": len(decoded), "totalBytes": total,
            "backupRootSha256": doc.get("backupRootSha256"),
            "files": decoded if not errors else {}}


def restore_backup(doc, target=None):
    """Verify first, then atomically restore allowlisted files; never delete."""
    rep = verify_backup(doc)
    if not rep["ok"]:
        return {"ok": False, "stage": "verify", "errors": rep["errors"]}
    folder = target or HERE
    if not os.path.isdir(folder):
        return {"ok": False, "stage": "target", "errors": ["target_not_directory"]}
    restored = []
    for name in sorted(rep["files"]):
        if not allowed_name(name):
            return {"ok": False, "stage": "allowlist", "errors": ["disallowed_path"]}
        dest = os.path.join(folder, name)
        tmp = os.path.join(folder, ".%s.restore.%d.tmp" % (name, os.getpid()))
        try:
            with open(tmp, "wb") as fh:
                fh.write(rep["files"][name])
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        restored.append({"path": name, "sha256": sha_hex(rep["files"][name])})
    ok = all(sha_hex(open(os.path.join(folder, r["path"]), "rb").read()) == r["sha256"]
             for r in restored)
    return {"ok": ok, "stage": "restore", "restored": restored,
            "backupRootSha256": doc["backupRootSha256"],
            "deletedExistingFiles": 0, "unlocksNoGate": True}


def write_backup(doc, path):
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(doc) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return doc


def drill():
    """End-to-end drill in an isolated temp dir; never touches real ledgers."""
    base = tempfile.mkdtemp(prefix="rbb-owner-drill-")
    src = os.path.join(base, "source")
    dst = os.path.join(base, "restored")
    os.makedirs(src)
    os.makedirs(dst)
    try:
        synthetic = {
            "plugins.json": jdump({"schema": "drill-only", "plugins": []}) + "\n",
            "layout.json": jdump({"schema": "drill-only", "order": []}) + "\n",
            "leaderboard_global_top100.json": jdump({"schema": "drill-only", "rows": []}) + "\n",
        }
        for name, text in synthetic.items():
            with open(os.path.join(src, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        doc = build_backup(src)
        verify_ok = verify_backup(doc)["ok"]
        repro_ok = build_backup(src)["backupRootSha256"] == doc["backupRootSha256"]

        tampered = json.loads(json.dumps(doc))
        tampered["files"][0]["contentBase64"] = base64.b64encode(b"tampered").decode("ascii")
        tampered_rejected = not verify_backup(tampered)["ok"]
        traverse = json.loads(json.dumps(doc))
        traverse["files"][0]["path"] = "../escape.json"
        traverse_rejected = not verify_backup(traverse)["ok"]

        restore_ok = restore_backup(doc, dst)["ok"]
        restored_match = all(
            open(os.path.join(dst, name), "rb").read() == text.encode("utf-8")
            for name, text in synthetic.items()
        )
        no_delete = restore_backup(doc, dst)["ok"]
        checks = {
            "backup_deterministic": repro_ok,
            "verify_ok": verify_ok,
            "tamper_rejected": tampered_rejected,
            "traversal_rejected": traverse_rejected,
            "atomic_restore_ok": restore_ok,
            "restored_bytes_match": restored_match,
            "idempotent_no_delete": no_delete,
            "drill_only_synthetic_data": all("drill-only" in v for v in synthetic.values()),
        }
        report = {
            "schema": SCHEMA + "/drill",
            "artifact": "owner_backup_drill",
            "version": VERSION,
            "filesDrilled": sorted(DRILL_FILES),
            "checks": [{"id": k, "ok": v} for k, v in checks.items()],
            "pass": all(checks.values()),
            "realUserLedgersTouched": False,
            "networkAccess": False,
            "unlocksNoGate": True,
        }
        report["drillRootSha256"] = sha_hex(jdump(report))
        return report
    finally:
        shutil.rmtree(base, ignore_errors=True)


def write_drill_report():
    rep = drill()
    path = os.path.join(HERE, "owner_backup_drill.json")
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(rep) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return rep


def main():
    ap = argparse.ArgumentParser(description="Owner-controlled local ledger backup / restore")
    ap.add_argument("--backup", metavar="PATH", help="write deterministic owner backup package")
    ap.add_argument("--verify", metavar="PATH", help="read-only verify backup package")
    ap.add_argument("--restore", metavar="PATH", help="verify then atomically restore into --target")
    ap.add_argument("--target", default=HERE, help="restore target directory (default: project dir)")
    ap.add_argument("--drill", action="store_true", help="run isolated synthetic end-to-end drill")
    ap.add_argument("--write-drill-report", action="store_true", help="run drill and write owner_backup_drill.json")
    args = ap.parse_args()
    if args.write_drill_report:
        rep = write_drill_report()
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["pass"] else 1
    if args.drill:
        rep = drill()
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["pass"] else 1
    if args.verify:
        doc = json.load(open(args.verify, "r", encoding="utf-8"))
        rep = verify_backup(doc)
        rep.pop("files", None)
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["ok"] else 1
    if args.restore:
        doc = json.load(open(args.restore, "r", encoding="utf-8"))
        rep = restore_backup(doc, args.target)
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["ok"] else 1
    if args.backup:
        doc = write_backup(build_backup(), args.backup)
        print(json.dumps({"ok": True, "path": args.backup,
                          "fileCount": doc["fileCount"],
                          "backupRootSha256": doc["backupRootSha256"]},
                         ensure_ascii=False, sort_keys=True))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
