#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic release archive builder & verifier (stdlib only, offline).

The archive is byte-reproducible: fixed member order, fixed mtime=0, fixed
uid/gid/uname/gname, gzip mtime=0. checksums.sha256 records every archived
member plus the archive digest, and never lives inside the archive (no
self-reference). User-owned ledgers and dynamic reports are excluded from the
deterministic build manifest but dynamic reports are included as read-only
snapshots in the archive for auditability.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import release_grade as REL  # noqa: E402

VERSION = "2.14.0"
ARCHIVE_NAME = "redpacket-bangbang-%s.tar.gz" % VERSION
DIST_DIR = os.path.join(HERE, "dist")
ARCHIVE = os.path.join(DIST_DIR, ARCHIVE_NAME)
CHECKSUMS = os.path.join(HERE, "checksums.sha256")
PROVENANCE = os.path.join(HERE, "provenance.json")
ROOT_PREFIX = "redpacket-bangbang-%s/" % VERSION


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    with open(path, "rb") as fh:
        return sha256_bytes(fh.read())


def archive_members():
    """Ordered, deduplicated, deterministic member list (relative names)."""
    names = list(REL.ARTIFACT_FILES) + list(REL.DYNAMIC_REPORTS) + [
        "README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
        "CHANGELOG.md", "CONTRIBUTING.md", "sbom.json", "api_spec.json",
        "checksums.sha256", "release_pack.py", "test_suite.py",
        "provenance.json", ".github/workflows/verify.yml",
    ]
    # Timestamped dynamic reports and self-referential certification reports are
    # intentionally NOT packed into the deterministic signed archive: they bind
    # the final archive + detached signature hashes and carry generation-time
    # metadata, so packing them would create a circular digest dependency
    # (archive -> verdict -> signature -> archive) and break byte reproducibility.
    # They are delivered alongside the archive and bound by the evidence Merkle
    # root in release_attestation.json instead.
    excluded = ({"checksums.sha256", "user_safety_posture.json",
                 "user_safety_erase_receipt.json"}
                | (set(REL.DYNAMIC_REPORTS) - {"provenance.json"}))
    return sorted(set(names) - excluded)


def build_provenance():
    """Deterministic SLSA-style local build provenance (no timestamps, no secrets)."""
    manifest = REL.load_manifest()
    return {
        "schema": "redpacket-bangbang/build-provenance/1",
        "artifact": "redpacket_bangbang_build_provenance",
        "version": VERSION,
        "deterministic": True,
        "signed": False,
        "signatureStatus": "unsigned_local_build",
        "builder": {
            "runtime": "python3 standard library only (3.8+)",
            "externalDependencies": [],
            "networkAccess": False,
            "offline": True,
        },
        "buildInputs": ["release_grade.py", "release_pack.py", "dashboard_template.html",
                        "contract.json", "api_spec.json", "test_suite.py",
                        "compliance_kit.py", "property_fuzz.py", "grade_rubric.py",
                        "threat_model.json", "data_dictionary.json", "privacy_readiness.json",
                        "owner_backup.py", "owner_prep_kit.py",
                        "release_signing.py", "privacy_controls.py",
                        "compatibility_matrix.py", "owner_evidence.py",
                        "user_safety.py", "plugin_admission.py", "local_lifecycle.py",
                        "runtime_guard.py", "data_retention.py", "consent_governance.py",
                        "capability_sandbox.py", "ledger_integrity.py", "durable_io.py",
                        "import_scanner.py", "chain_merkle.py",
                        "release_attestation.py",
                        "global_standards.py", "dev_standards.py", "standards_traceability.py"],
        "buildSteps": [
            "python3 compliance_kit.py --verify",
            "python3 property_fuzz.py",
            "python3 redpacket_bangbang.py --verify",
            "python3 redpacket_bangbang.py --write-api-spec",
            "python3 release_grade.py --write-manifest",
            "python3 release_pack.py --build",
            "python3 release_signing.py --generate-key",
            "python3 release_signing.py --sign",
            "python3 release_signing.py --verify",
            "python3 privacy_controls.py --write",
            "python3 compatibility_matrix.py --write",
            "python3 plugin_admission.py",
            "python3 local_lifecycle.py",
            "python3 runtime_guard.py --write",
            "python3 data_retention.py --write",
            "python3 consent_governance.py --write",
            "python3 capability_sandbox.py --write",
            "python3 ledger_integrity.py --write",
            "python3 import_scanner.py --write",
            "python3 chain_merkle.py --write",
            "python3 release_attestation.py --write",
            "python3 global_standards.py --write",
            "python3 dev_standards.py --write",
            "python3 standards_traceability.py --write",
            "python3 dev_standards.py --verify",
            "python3 standards_traceability.py --verify",
            "python3 owner_evidence.py --status",
            "python3 release_pack.py --verify",
            "python3 grade_rubric.py --grade --verify",
        ],
        "reproducibility": {
            "sortedMembers": True, "tarFormat": "PAX", "mtime": 0,
            "uid": 0, "gid": 0, "uname": "root", "gname": "root",
            "gzipMtime": 0, "gzipCompressLevel": 9,
        },
        "manifest": {
            "file": "release_manifest.json",
            "fileCount": len(manifest.get("files", [])),
            "rootSha256": manifest.get("rootSha256"),
        },
        "archive": {"name": ARCHIVE_NAME, "rootPrefix": ROOT_PREFIX,
                    "checksums": "checksums.sha256"},
        "ci": ".github/workflows/verify.yml",
        "honestBoundary": {
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            "releaseEvidenceIsGate": False,
            "provenanceUnlocksNoGate": True,
            "isRankingKey": False,
            "notCodeSigningOrNotarization": True,
        },
        "notice": ("本机离线可复现构建溯源，仅说明构建输入、工具链与确定性输出；"
                   "不是代码签名、平台公证、公开发布许可或任何门禁解锁。"),
    }


def write_provenance():
    doc = build_provenance()
    tmp = PROVENANCE + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(REL.jdump(doc) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, PROVENANCE)
    return doc


def build_archive():
    """Return (archive_path, archive_sha256, member_digests)."""
    os.makedirs(DIST_DIR, exist_ok=True)
    write_provenance()
    members = archive_members()
    digests = {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name in members:
            path = os.path.join(HERE, name)
            if not os.path.isfile(path):
                raise FileNotFoundError("missing release member: %s" % name)
            data = open(path, "rb").read()
            digests[name] = sha256_bytes(data)
            info = tarfile.TarInfo(ROOT_PREFIX + name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = 0o644 if not name.endswith(".py") else 0o755
            tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    with open(ARCHIVE, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0, compresslevel=9) as gz:
            gz.write(raw)
    archive_sha = file_sha256(ARCHIVE)
    lines = ["# Redpacket Bangbang %s release checksums (SHA-256)" % VERSION,
             "# Verify: python3 release_pack.py --verify"]
    for name in members:
        lines.append("%s  %s%s" % (digests[name], ROOT_PREFIX, name))
    lines.append("%s  %s" % (archive_sha, ARCHIVE_NAME))
    tmp = CHECKSUMS + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, CHECKSUMS)
    return ARCHIVE, archive_sha, digests


def load_checksums():
    entries = {}
    if not os.path.isfile(CHECKSUMS):
        return entries
    with open(CHECKSUMS, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, name = line.split(None, 1)
            entries[name.strip()] = digest.lower()
    return entries


def verify_archive():
    """Verify checksums, archive integrity, member hashes and build manifest."""
    checks = []
    entries = load_checksums()
    expected_archive = entries.get(ARCHIVE_NAME)
    actual_archive = file_sha256(ARCHIVE) if os.path.isfile(ARCHIVE) else None
    checks.append(("archive_checksum", actual_archive is not None and actual_archive == expected_archive))

    members_ok = True
    member_count = 0
    try:
        if not os.path.isfile(ARCHIVE):
            raise FileNotFoundError(ARCHIVE_NAME)
        with gzip.open(ARCHIVE, "rb") as gz:
            with tarfile.open(fileobj=io.BytesIO(gz.read()), mode="r:") as tf:
                for info in tf.getmembers():
                    if not info.isfile():
                        members_ok = False
                        continue
                    digest = sha256_bytes(tf.extractfile(info).read())
                    if info.name not in entries or entries[info.name] != digest:
                        members_ok = False
                    member_count += 1
        expected_members = len(archive_members())
        checks.append(("member_hashes", members_ok and member_count == expected_members))
    except Exception:
        checks.append(("member_hashes", False))

    manifest_path = os.path.join(HERE, "release_manifest.json")
    manifest = json.load(open(manifest_path, "r", encoding="utf-8"))
    mismatches = []
    for row in manifest["files"]:
        p = os.path.join(HERE, row["path"])
        if not os.path.isfile(p) or file_sha256(p) != row["sha256"]:
            mismatches.append(row["path"])
    checks.append(("build_manifest", not mismatches))
    checks.append(("no_user_ledgers_in_archive",
                   all(not name.startswith("leaderboard_")
                       and name not in REL.USER_LEDGER_FILES
                       for name in archive_members())))
    stored_prov = json.load(open(PROVENANCE, encoding="utf-8")) if os.path.isfile(PROVENANCE) else {}
    checks.append(("provenance_match", stored_prov == build_provenance()))
    return {"ok": all(ok for _, ok in checks), "version": VERSION,
            "archive": ARCHIVE_NAME, "archiveSha256": actual_archive,
            "memberCount": member_count, "manifestMismatches": mismatches,
            "checks": [{"id": k, "ok": ok} for k, ok in checks]}


def rebuild_archive_bytes(members):
    """Rebuild byte-identical tar.gz purely from extracted (name, data) pairs."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in sorted(members, key=lambda x: x[0]):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = 0o755 if name.endswith(".py") else 0o644
            tf.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as gz:
        gz.write(buf.getvalue())
    return out.getvalue()


def reproduce_archive():
    """End-to-end proof: rebuild the exact archive from its own extracted bytes."""
    checks = []
    entries = load_checksums()
    actual = open(ARCHIVE, "rb").read() if os.path.isfile(ARCHIVE) else b""
    actual_sha = sha256_bytes(actual)
    checks.append(("archive_checksum", actual_sha == entries.get(ARCHIVE_NAME)))
    extracted = []
    checksum_member_ok = True
    try:
        with gzip.open(ARCHIVE, "rb") as gz:
            raw_tar = gz.read()
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            for info in tf.getmembers():
                if not info.isfile():
                    checksum_member_ok = False
                    continue
                data = tf.extractfile(info).read()
                extracted.append((info.name, data))
                if entries.get(info.name) != sha256_bytes(data):
                    checksum_member_ok = False
    except Exception:
        checksum_member_ok = False
    checks.append(("extracted_member_checksums", checksum_member_ok
                   and len(extracted) == len(archive_members())))
    rebuilt = rebuild_archive_bytes(extracted) if extracted else b""
    rebuilt_sha = sha256_bytes(rebuilt)
    checks.append(("byte_identical_rebuild", bool(rebuilt) and rebuilt == actual))
    manifest = REL.load_manifest()
    checks.append(("manifest_root", manifest.get("rootSha256")
                   == REL.build_manifest(version=manifest.get("version", VERSION))["rootSha256"]))
    stored_prov = json.load(open(PROVENANCE, encoding="utf-8")) if os.path.isfile(PROVENANCE) else {}
    checks.append(("provenance_match", stored_prov == build_provenance()))
    report = {
        "schema": "redpacket-bangbang/reproduce-report/1",
        "artifact": "reproduce_report",
        "version": VERSION,
        "archive": ARCHIVE_NAME,
        "archiveSha256": actual_sha,
        "rebuiltArchiveSha256": rebuilt_sha,
        "memberCount": len(extracted),
        "byteIdentical": rebuilt == actual and bool(rebuilt),
        "signed": False,
        "checks": [{"id": k, "ok": ok} for k, ok in checks],
        "pass": all(ok for _, ok in checks),
        "honestBoundary": {
            "reproducibilityUnlocksNoGate": True,
            "notCodeSigningOrNotarization": True,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
        },
        "notice": ("从发行归档自身提取成员并按确定性规则逐字节重建归档；"
                   "证明本机离线可复现性，不是代码签名、公证或公开上线许可。"),
    }
    report["reproduceRootSha256"] = sha256_bytes(REL.jdump(report).encode("utf-8"))
    return report


def write_reproduce_report():
    rep = reproduce_archive()
    path = os.path.join(HERE, "reproduce_report.json")
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(REL.jdump(rep) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return rep


def main():
    ap = argparse.ArgumentParser(description="Deterministic release pack builder / verifier")
    ap.add_argument("--build", action="store_true", help="build archive and checksums.sha256")
    ap.add_argument("--verify", action="store_true", help="verify archive, checksums and manifest")
    ap.add_argument("--reproduce", action="store_true",
                    help="rebuild archive byte-identically from its own extracted members")
    args = ap.parse_args()
    if args.reproduce:
        rep = write_reproduce_report()
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["pass"] else 1
    if args.verify:
        rep = verify_archive()
        print(json.dumps(rep, ensure_ascii=False, sort_keys=True))
        return 0 if rep["ok"] else 1
    if args.build or not args.verify:
        path, digest, members = build_archive()
        print(json.dumps({"ok": True, "archive": os.path.basename(path),
                          "archiveSha256": digest, "members": len(members)},
                         ensure_ascii=False, sort_keys=True))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
