#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Air-gapped recipient verifier for the downloadable release artifact bundle.

A recipient who receives only four files -- the deterministic tar.gz archive,
checksums.sha256, signature_manifest.json and the detached ECDSA .sig -- can
independently verify the entire distribution chain without the source workspace
or the owner private key:

  * archive + checksums digests bound to the canonical signing payload;
  * real ECDSA P-256 / SHA-256 detached signature verification via openssl;
  * deterministic gzip/tar properties (mtime=0, fixed uid/gid, no links);
  * path-safety, size bounds, forbidden material and exact checksum parity for
    every archived member;
  * honest-boundary flags embedded in the packed plugin.json;
  * isolated six-scenario tamper drill proving fail-closed detection.

Honest boundary: this is an integrity / owner-key-origin check for local offline
use. It is NOT code signing, platform notarization, external certification or a
public launch permit. unlocksNoGate is always true.

Usage:
  python3 artifact_verifier.py --verify
  python3 artifact_verifier.py --write
  python3 artifact_verifier.py --archive <tar.gz> --checksums <file> \\
      --manifest <json> --signature <sig> [--pubkey <pem>]
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import durable_io as DURABLE  # noqa: E402
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/artifact-verifier/1"
VERSION = "2.14.0"
ROOT_PREFIX = "redpacket-bangbang-%s/" % VERSION
ARCHIVE_NAME = "redpacket-bangbang-%s.tar.gz" % VERSION
DIST_DIR = os.path.join(HERE, "dist")
ARCHIVE = os.path.join(DIST_DIR, ARCHIVE_NAME)
SIGNATURE = os.path.join(DIST_DIR, ARCHIVE_NAME + ".sig")
CHECKSUMS = os.path.join(HERE, "checksums.sha256")
MANIFEST = os.path.join(HERE, "signature_manifest.json")
PUBLIC_KEY = os.path.join(HERE, "owner_keys", "owner_ecdsa_p256.pub")
REPORT_FILE = "artifact_verifier.json"
TRUST_ANCHOR = "owner_self_hosted_ecdsa_p256"
ALGORITHM = "ECDSA-P256-SHA256"

MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 512
FORBIDDEN_FRAGMENTS = ("owner_keys/", "__pycache__/", ".tmp.",
                       "user_safety_erase_receipt.json", "leaderboard_",
                       "consent_ledger", "receipt_ledger", ".env", "id_rsa",
                       "BEGIN EC PRIVATE KEY", "BEGIN PRIVATE KEY")
REQUIRED_PACKED = ("plugin.json", "release_notes.json", "README.md",
                   "SECURITY.md", "PRIVACY.md", "redpacket_bangbang.py",
                   "user_safety.py", ".github/workflows/verify.yml")
EXPECTED_PACKED_GATES = {
    "productionReadinessGate": "blocked",
    "publicLaunchAllowed": False,
    "productionCollectionEnabled": False,
    "realVendorPayoutReceiptsNow": 0,
    "assistantRevenueGenerated": 0,
}
CONSERVATIVE_RECIPIENT_GATES = {
    "externallyCertified": False,
    "ownerEvidenceCompleted": False,
    "standardsMatrixIsGate": False,
}


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def sha_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def root_hash(doc):
    return sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))


def openssl_bin():
    path = shutil.which("openssl")
    if not path:
        raise RuntimeError("openssl CLI unavailable; cannot verify signature")
    return path


def _run_openssl(args, payload=None, timeout=20):
    proc = subprocess.run([openssl_bin()] + list(args), input=payload,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout)
    return proc.returncode, proc.stdout


def public_key_fingerprint(pub_path):
    rc, der = _run_openssl(["pkey", "-pubin", "-in", pub_path, "-outform", "DER"])
    if rc != 0:
        raise RuntimeError("cannot parse recipient public key")
    return sha_hex(der)


def parse_checksums(text):
    """Parse SHA-256 checksum lines, ignoring comments and blank lines."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 64:
            continue
        digest, name = parts
        if any(c not in "0123456789abcdef" for c in digest):
            continue
        out[name] = digest
    return out


def signing_payload(archive_sha, checksums_sha, manifest_root):
    """Recompute the canonical signing payload without workspace source code."""
    return {
        "schema": "redpacket-bangbang/release-signing/1",
        "version": VERSION,
        "algorithm": ALGORITHM,
        "trustAnchor": TRUST_ANCHOR,
        "archive": "dist/%s" % ARCHIVE_NAME,
        "archiveSha256": archive_sha,
        "checksums": "checksums.sha256",
        "checksumsSha256": checksums_sha,
        "manifestRootSha256": manifest_root,
    }


def _member_path_ok(name):
    if not name.startswith(ROOT_PREFIX):
        return False
    rel = name[len(ROOT_PREFIX):]
    if not rel or rel.endswith("/") or "\\" in rel:
        return False
    if any(seg in ("", ".", "..") for seg in rel.split("/")):
        return False
    return not any(frag in name or frag in rel for frag in FORBIDDEN_FRAGMENTS)


def inspect_archive(archive_path, checksums_map):
    """Inspect deterministic tar/gzip hygiene, member safety and digest parity."""
    with open(archive_path, "rb") as fh:
        header = fh.read(10)
    gzip_mtime_zero = len(header) == 10 and header[:2] == b"\x1f\x8b" \
        and header[4:8] == b"\x00\x00\x00\x00"

    names, digests, violations = [], {}, []
    total = 0
    with tarfile.open(archive_path, "r:gz") as tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            violations.append("member_count_exceeded")
        seen = set()
        for m in members:
            name = m.name
            if name in seen:
                violations.append("duplicate_member")
            seen.add(name)
            if not _member_path_ok(name):
                violations.append("unsafe_path")
            if not m.isfile():
                violations.append("non_regular_member")
            if m.mtime != 0 or m.uid != 0 or m.gid != 0 \
                    or m.uname != "root" or m.gname != "root":
                violations.append("non_deterministic_metadata")
            if m.mode not in (0o644, 0o755):
                violations.append("unexpected_mode")
            if m.size > MAX_MEMBER_BYTES:
                violations.append("oversized_member")
            total += m.size
            if total > MAX_TOTAL_BYTES:
                violations.append("oversized_archive")
            if not m.isfile():
                continue
            fh = tar.extractfile(m)
            if fh is None:
                violations.append("unreadable_member")
                continue
            digests[name] = sha_hex(fh.read())
            names.append(name)
    expected_members = {k: v for k, v in checksums_map.items() if k != ARCHIVE_NAME}
    rel_names = {n[len(ROOT_PREFIX):] for n in names if n.startswith(ROOT_PREFIX)}
    packed_ok = all(rel in rel_names for rel in REQUIRED_PACKED)
    digest_matches = (digests == expected_members and len(digests) == len(names))
    return {
        "gzipMtimeZero": gzip_mtime_zero,
        "memberCount": len(names),
        "totalBytes": total,
        "violations": sorted(set(violations)),
        "packedRequiredPresent": packed_ok,
        "checksumParity": digest_matches,
        "expectedMemberCount": len(expected_members),
        "ok": (gzip_mtime_zero and not violations and packed_ok
               and digest_matches and len(expected_members) > 0),
    }


def _verify_openssl(payload_bytes, sig_bytes, pem_text):
    with tempfile.TemporaryDirectory(prefix="rb-av-") as td:
        payload = os.path.join(td, "payload")
        sig = os.path.join(td, "sig")
        pub = os.path.join(td, "pub.pem")
        with open(payload, "wb") as fh:
            fh.write(payload_bytes)
        with open(sig, "wb") as fh:
            fh.write(sig_bytes)
        DURABLE.atomic_write_text(pub, pem_text.strip() + "\n")
        rc, out = _run_openssl(["dgst", "-sha256", "-verify", pub,
                                "-signature", sig, payload])
        return rc == 0 and out.decode("utf-8", "replace").strip() == "Verified OK"


def verify_signature(archive_path, checksums_path, manifest, sig_path,
                     pubkey=None, checksums_text=None):
    """Verify canonical payload binding and real detached ECDSA signature."""
    archive_sha = sha_hex(open(archive_path, "rb").read())
    checksums_sha = sha_hex(open(checksums_path, "rb").read())
    expected = signing_payload(archive_sha, checksums_sha,
                               manifest.get("manifestRootSha256"))
    payload_ok = all(manifest.get(k) == v for k, v in expected.items())
    manifest_root_ok = manifest.get("rootSha256") == root_hash(manifest)
    sig_bytes = open(sig_path, "rb").read() if os.path.isfile(sig_path) else b""
    sig_b64 = manifest.get("signatureBase64", "")
    sig_doc = base64.b64decode(sig_b64) if sig_b64 else b""
    sig_parity = bool(sig_doc) and sig_bytes == sig_doc \
        and manifest.get("signatureBytes") == len(sig_doc)
    pem = manifest.get("publicKeyPem", "")
    pinned = None
    if pubkey and os.path.isfile(pubkey):
        pinned = public_key_fingerprint(pubkey)
        pem = open(pubkey, "r", encoding="utf-8").read()
    fp_ok = (isinstance(manifest.get("publicKeySha256"), str)
             and len(manifest["publicKeySha256"]) == 64)
    if pinned:
        fp_ok = fp_ok and manifest.get("publicKeySha256") == pinned
    verified = False
    tamper_rejected = False
    if sig_doc and pem:
        payload_bytes = jdump(expected).encode("utf-8")
        verified = _verify_openssl(payload_bytes, sig_doc, pem)
        tamper_rejected = not _verify_openssl(payload_bytes + b" ", sig_doc, pem)
    return {
        "payloadCanonical": payload_ok,
        "manifestRootValid": manifest_root_ok,
        "signatureDiskMatchesManifest": sig_parity,
        "publicKeyFingerprintBound": fp_ok,
        "publicKeyPinned": pinned is not None,
        "opensslSignatureVerified": verified,
        "tamperRejected": tamper_rejected,
        "algorithmBound": manifest.get("algorithm") == ALGORITHM
        and manifest.get("trustAnchor") == TRUST_ANCHOR,
        "ok": (payload_ok and manifest_root_ok and sig_parity and fp_ok
               and verified and tamper_rejected
               and manifest.get("algorithm") == ALGORITHM
               and manifest.get("trustAnchor") == TRUST_ANCHOR),
    }


def _packed_honest_boundary(archive_path):
    """Read honest-boundary gates directly from the packed plugin.json."""
    with tarfile.open(archive_path, "r:gz") as tar:
        member = tar.extractfile(ROOT_PREFIX + "plugin.json")
        if member is None:
            return {}
        doc = json.loads(member.read().decode("utf-8"))
    gates = doc.get("honestBoundary", {}).get("gates", {})
    return {k: gates.get(k) for k in EXPECTED_PACKED_GATES}


def _tamper_drill(archive_path, checksums_path, manifest, sig_path, pubkey):
    """Six isolated mutation scenarios; real artifacts are never modified."""
    results = []
    with tempfile.TemporaryDirectory(prefix="rb-av-drill-") as td:
        arc = os.path.join(td, "release.tar.gz")
        chk = os.path.join(td, "checksums.sha256")
        man = os.path.join(td, "manifest.json")
        sig = os.path.join(td, "release.sig")
        shutil.copyfile(archive_path, arc)
        shutil.copyfile(checksums_path, chk)
        shutil.copyfile(sig_path, sig)
        DURABLE.atomic_write_text(man, jdump(manifest) + "\n")
        base = verify_signature(arc, chk, manifest, sig, pubkey)["ok"]
        with open(arc, "ab") as fh:
            fh.write(b"x")
        results.append(("archive_byte_flip",
                        not verify_signature(arc, chk, manifest, sig, pubkey)["ok"]))
        shutil.copyfile(archive_path, arc)
        orig_chk = open(chk, "r", encoding="utf-8").read()
        first = orig_chk.splitlines()[2]
        bad = first[:3] + ("0" if first[3] != "0" else "1") + first[4:]
        DURABLE.atomic_write_text(chk, orig_chk.replace(first, bad, 1))
        results.append(("checksum_digest_flip",
                        not verify_signature(arc, chk, manifest, sig, pubkey)["ok"]))
        DURABLE.atomic_write_text(chk, orig_chk)
        with open(sig, "r+b") as fh:
            fh.seek(0)
            b = fh.read(1)
            fh.seek(0)
            fh.write(bytes([b[0] ^ 0x01]))
        results.append(("signature_byte_flip",
                        not verify_signature(arc, chk, manifest, sig, pubkey)["ok"]))
        shutil.copyfile(sig_path, sig)
        forged = dict(manifest, rootSha256="0" * 64)
        results.append(("manifest_root_corrupt",
                        not verify_signature(arc, chk, forged, sig, pubkey)["ok"]))
        with tarfile.open(arc, "r:gz") as src:
            members = src.getmembers()
            payloads = {m.name: src.extractfile(m).read() for m in members if m.isfile()}
        evil = os.path.join(td, "evil.tar.gz")
        with tarfile.open(evil, "w:gz") as dst:
            for m in members:
                if m.isfile():
                    info = tarfile.TarInfo(m.name)
                    info.size = len(payloads[m.name])
                    info.mtime = 0
                    info.mode = m.mode
                    dst.addfile(info, __import__("io").BytesIO(payloads[m.name]))
            ti = tarfile.TarInfo(ROOT_PREFIX + "../escape.txt")
            data = b"escape"
            ti.size = len(data)
            ti.mtime = 0
            dst.addfile(ti, __import__("io").BytesIO(data))
        cmap = parse_checksums(orig_chk)
        results.append(("path_traversal_member",
                        not inspect_archive(evil, cmap)["ok"]))
        sym = os.path.join(td, "symlink.tar.gz")
        with tarfile.open(sym, "w:gz") as dst:
            for m in members:
                if m.isfile():
                    info = tarfile.TarInfo(m.name)
                    info.size = len(payloads[m.name])
                    info.mtime = 0
                    info.mode = m.mode
                    dst.addfile(info, __import__("io").BytesIO(payloads[m.name]))
            link = tarfile.TarInfo(ROOT_PREFIX + "leak.txt")
            link.type = tarfile.SYMTYPE
            link.linkname = "/etc/hosts"
            link.mtime = 0
            dst.addfile(link)
        results.append(("symlink_member", not inspect_archive(sym, cmap)["ok"]))
    scenarios = [{"id": cid, "detected": ok} for cid, ok in results]
    return {
        "baselineValid": base,
        "scenarios": scenarios,
        "scenarioCount": len(scenarios),
        "allDetected": base and all(ok for _, ok in results),
        "realArtifactsTouched": False,
        "ok": base and all(ok for _, ok in results),
    }


def verify(archive=ARCHIVE, checksums=CHECKSUMS, manifest_path=MANIFEST,
           sig_path=SIGNATURE, pubkey=None):
    """Run full recipient-side verification and build a deterministic report."""
    checks = []

    def add(cid, ok, detail=None):
        item = {"id": cid, "ok": bool(ok)}
        if detail is not None:
            item["detail"] = detail
        checks.append(item)

    try:
        doc = json.load(open(manifest_path, "r", encoding="utf-8"))
    except (OSError, ValueError):
        doc = {}
    chk_text = open(checksums, "r", encoding="utf-8").read()
    cmap = parse_checksums(chk_text)
    archive_sha = sha_hex(open(archive, "rb").read())
    checksums_sha = sha_hex(open(checksums, "rb").read())
    add("manifest_root", bool(doc) and doc.get("rootSha256") == root_hash(doc))
    add("archive_digest_bound", cmap.get(ARCHIVE_NAME) == archive_sha
        and doc.get("archiveSha256") == archive_sha)
    add("checksums_digest_bound", doc.get("checksumsSha256") == checksums_sha)
    sig = verify_signature(archive, checksums, doc, sig_path, pubkey, chk_text)
    add("openssl_signature_verified", sig["opensslSignatureVerified"])
    add("signature_canonical_payload", sig["payloadCanonical"]
        and sig["manifestRootValid"] and sig["algorithmBound"])
    add("signature_disk_parity", sig["signatureDiskMatchesManifest"]
        and sig["publicKeyFingerprintBound"])
    insp = inspect_archive(archive, cmap)
    add("gzip_deterministic_header", insp["gzipMtimeZero"])
    add("tar_member_safety", not insp["violations"] and insp["packedRequiredPresent"],
        ",".join(insp["violations"]) or None)
    add("member_checksum_parity", insp["checksumParity"]
        and insp["memberCount"] == insp["expectedMemberCount"] > 0)
    packed = _packed_honest_boundary(archive)
    add("packed_honest_boundary", all(packed.get(k) == v
                                     for k, v in EXPECTED_PACKED_GATES.items()))
    drill = _tamper_drill(archive, checksums, doc, sig_path, pubkey)
    add("isolated_tamper_drill", drill["ok"] and not drill["realArtifactsTouched"])
    add("unlocks_no_gate", doc.get("unlocksNoGate") is True
        and doc.get("platformSigningCompleted") is False
        and doc.get("notarizationCompleted") is False
        and doc.get("publicLaunchAllowed") is False
        and doc.get("productionReadinessGate") == "blocked"
        and doc.get("publicReleaseBlockers") == 7)
    failed = [c["id"] for c in checks if not c["ok"]]
    report = {
        "schema": SCHEMA,
        "artifact": "artifact_verifier_report",
        "version": REL.VERSION,
        "inputs": {
            "archive": os.path.relpath(archive, HERE),
            "checksums": os.path.relpath(checksums, HERE),
            "manifest": os.path.relpath(manifest_path, HERE),
            "signature": os.path.relpath(sig_path, HERE),
            "publicKeyPinned": pubkey is not None,
        },
        "trustAnchor": TRUST_ANCHOR,
        "algorithm": ALGORITHM,
        "summary": {
            "checksTotal": len(checks),
            "checksPassed": len(checks) - len(failed),
            "checksFailed": len(failed),
            "failedIds": failed,
            "archiveSha256": archive_sha,
            "checksumsSha256": checksums_sha,
            "memberCount": insp["memberCount"],
            "tamperScenarios": drill["scenarioCount"],
            "publicLaunchAllowed": doc.get("publicLaunchAllowed"),
            "productionReadinessGate": doc.get("productionReadinessGate"),
            "ok": not failed,
        },
        "checks": checks,
        "signature": sig,
        "archiveInspection": insp,
        "packedHonestBoundary": packed,
        "tamperDrill": drill,
        "honestBoundary": {
            "recipientIntegrityCheckOnly": True,
            "notCodeSigning": True,
            "notPlatformNotarization": True,
            "notExternalCertification": True,
            "requiresNoSourceWorkspace": True,
            "requiresNoPrivateKey": True,
            "ownerEvidenceFlagsInArchive": False,
            "unlocksNoGate": True,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            **CONSERVATIVE_RECIPIENT_GATES,
        },
    }
    report["rootSha256"] = root_hash(report)
    return report


def write_report(report):
    path = os.path.join(HERE, REPORT_FILE)
    return DURABLE.atomic_write_text(path, jdump(report) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Air-gapped release artifact verifier")
    ap.add_argument("--verify", action="store_true", help="verify and exit non-zero on failure")
    ap.add_argument("--write", action="store_true", help="write deterministic report")
    ap.add_argument("--archive", default=ARCHIVE)
    ap.add_argument("--checksums", default=CHECKSUMS)
    ap.add_argument("--manifest", default=MANIFEST)
    ap.add_argument("--signature", default=SIGNATURE)
    ap.add_argument("--pubkey", default=None, help="optional owner public key PEM to pin")
    args = ap.parse_args(argv)
    report = verify(archive=args.archive, checksums=args.checksums,
                    manifest_path=args.manifest, sig_path=args.signature,
                    pubkey=args.pubkey)
    if args.write:
        write_report(report)
    print(jdump(report["summary"]))
    return 0 if report["summary"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
