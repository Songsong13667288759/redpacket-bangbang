#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Real detached distribution signing and verification engine (B05 technical layer).

What this module actually does:
  * Uses the host OpenSSL CLI (no Python third-party dependency) to generate an
    owner-held ECDSA P-256 / SHA-256 keypair and produce a real detached
    signature over the canonical digest of the release archive + checksums.
  * Verifies the signature cryptographically, rejects any tampered byte, and
    produces a deterministic, reproducible signature manifest.

Honest boundary:
  * The trust anchor is ``owner_self_hosted_ecdsa_p256``: it proves integrity
    and that the holder of the specific owner key signed this exact archive.
    It is NOT an Apple Developer ID signature, Microsoft Authenticode signature,
    platform notarization, or a public-CA identity certificate.
  * ``platformSigningCompleted`` / ``notarizationCompleted`` stay false until
    the real owner imports platform evidence via ``owner_evidence.py``.
  * ``unlocksNoGate`` is always true: signing never unlocks public launch,
    production collection, external channels or ranking.
  * Private keys live in ``owner_keys/`` and are NEVER packed into the release
    archive or manifest.
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/release-signing/1"
VERSION = "2.14.0"
KEY_DIR = os.path.join(HERE, "owner_keys")
PRIVATE_KEY = os.path.join(KEY_DIR, "owner_ecdsa_p256.key")
PUBLIC_KEY = os.path.join(KEY_DIR, "owner_ecdsa_p256.pub")
SIGNATURE_FILE = os.path.join(HERE, "dist", "redpacket-bangbang-%s.tar.gz.sig" % VERSION)
MANIFEST_FILE = os.path.join(HERE, "signature_manifest.json")
REPORT_FILE = os.path.join(HERE, "signature_report.json")
TRUST_ANCHOR = "owner_self_hosted_ecdsa_p256"
ALGORITHM = "ECDSA-P256-SHA256"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def root_hash(doc):
    return sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))


def openssl_bin():
    path = shutil.which("openssl")
    if not path:
        raise RuntimeError("openssl CLI unavailable; cannot perform real signing")
    return path


def _run(args, check=True):
    proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=20)
    out = proc.stdout.decode("utf-8", "replace").strip()
    err = proc.stderr.decode("utf-8", "replace").strip()
    if check and proc.returncode != 0:
        raise RuntimeError("openssl failed (%d): %s" % (proc.returncode, err or out))
    return proc.returncode, out, err


def public_key_fingerprint(pub_path):
    """SHA-256 of the DER-encoded SubjectPublicKeyInfo (owner key identity)."""
    der = subprocess.run([openssl_bin(), "pkey", "-pubin", "-in", pub_path,
                          "-outform", "DER"], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, check=True).stdout
    return hashlib.sha256(der).hexdigest()


def generate_keypair(priv=PRIVATE_KEY, pub=PUBLIC_KEY):
    """Generate an owner-held ECDSA P-256 keypair; refuse to overwrite by default."""
    os.makedirs(os.path.dirname(priv), exist_ok=True)
    if os.path.exists(priv) or os.path.exists(pub):
        raise FileExistsError("owner signing key already exists; refusing overwrite")
    _run([openssl_bin(), "ecparam", "-name", "prime256v1", "-genkey",
          "-noout", "-out", priv])
    os.chmod(priv, 0o600)
    _run([openssl_bin(), "pkey", "-in", priv, "-pubout", "-out", pub])
    return {"privateKey": os.path.relpath(priv, HERE),
            "publicKey": os.path.relpath(pub, HERE),
            "publicKeySha256": public_key_fingerprint(pub)}


def signing_payload(archive_sha, checksums_sha):
    """Canonical, timestamp-free payload bound to the exact release artifacts."""
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "algorithm": ALGORITHM,
        "trustAnchor": TRUST_ANCHOR,
        "archive": "dist/redpacket-bangbang-%s.tar.gz" % VERSION,
        "archiveSha256": archive_sha,
        "checksums": "checksums.sha256",
        "checksumsSha256": checksums_sha,
        "manifestRootSha256": REL.load_manifest().get("rootSha256"),
    }


def sign_release(priv=PRIVATE_KEY, pub=PUBLIC_KEY, archive=None, checksums=None,
                 sig_path=SIGNATURE_FILE, manifest_path=MANIFEST_FILE):
    """Produce a real detached signature and deterministic signature manifest."""
    archive = archive or os.path.join(HERE, "dist", "redpacket-bangbang-%s.tar.gz" % VERSION)
    checksums = checksums or os.path.join(HERE, "checksums.sha256")
    if not os.path.isfile(priv) or not os.path.isfile(pub):
        raise FileNotFoundError("owner keypair missing; run --generate-key as owner first")
    for path in (archive, checksums):
        if not os.path.isfile(path):
            raise FileNotFoundError(path)
    archive_sha = sha_hex(open(archive, "rb").read())
    checksums_sha = sha_hex(open(checksums, "rb").read())
    payload = signing_payload(archive_sha, checksums_sha)
    payload_bytes = jdump(payload).encode("utf-8")
    os.makedirs(os.path.dirname(sig_path), exist_ok=True)
    tmp_payload = payload_bytes  # pass via stdin to avoid stray files
    proc = subprocess.run([openssl_bin(), "dgst", "-sha256", "-sign", priv],
                          input=tmp_payload, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=20)
    if proc.returncode != 0:
        raise RuntimeError("signing failed: %s" % proc.stderr.decode("utf-8", "replace"))
    signature = proc.stdout
    tmp = sig_path + ".tmp.%d" % os.getpid()
    with open(tmp, "wb") as fh:
        fh.write(signature)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, sig_path)
    pub_pem = open(pub, "r", encoding="utf-8").read().strip() + "\n"
    doc = dict(payload)
    doc.update({
        "artifact": "release_signature_manifest",
        "signatureAlgorithm": ALGORITHM,
        "trustAnchor": TRUST_ANCHOR,
        "publicKeyPem": pub_pem,
        "publicKeySha256": public_key_fingerprint(pub),
        "signatureFile": os.path.relpath(sig_path, HERE),
        "signatureBase64": base64.b64encode(signature).decode("ascii"),
        "signatureBytes": len(signature),
        "platformSigningCompleted": False,
        "notarizationCompleted": False,
        "deviceMatrixCompleted": False,
        "ownerActionsRequired": True,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "publicReleaseBlockers": 7,
        "notice": ("自托管 ECDSA P-256 分离签名，证明归档与校验和由该公钥对应私钥签署且未被篡改；"
                   "不是 Apple Developer ID、Microsoft Authenticode、平台公证或公开上线许可。"),
    })
    doc["rootSha256"] = root_hash(doc)
    tmp = manifest_path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(doc) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, manifest_path)
    return doc


def verify_signature(priv=PRIVATE_KEY, pub=PUBLIC_KEY, archive=None, checksums=None,
                     sig_path=SIGNATURE_FILE, manifest_path=MANIFEST_FILE,
                     tamper_probe=True):
    """Cryptographically verify the detached signature; optionally prove tamper rejection."""
    archive = archive or os.path.join(HERE, "dist", "redpacket-bangbang-%s.tar.gz" % VERSION)
    checksums = checksums or os.path.join(HERE, "checksums.sha256")
    doc = json.load(open(manifest_path, "r", encoding="utf-8")) if os.path.isfile(manifest_path) else {}
    checks = []

    def add(cid, ok):
        checks.append({"id": cid, "ok": bool(ok)})

    add("manifest_present", bool(doc))
    add("manifest_root", doc.get("rootSha256") == root_hash(doc))
    add("algorithm_bound", doc.get("algorithm") == ALGORITHM
        and doc.get("trustAnchor") == TRUST_ANCHOR)
    gitignore = (open(os.path.join(HERE, ".gitignore"), encoding="utf-8").read()
                 if os.path.isfile(os.path.join(HERE, ".gitignore")) else "")
    add("key_not_packed", os.path.relpath(priv, HERE) not in REL.ARTIFACT_FILES
        and os.path.relpath(pub, HERE) not in REL.ARTIFACT_FILES
        and "owner_keys/" in gitignore)

    archive_sha = sha_hex(open(archive, "rb").read()) if os.path.isfile(archive) else None
    checksums_sha = sha_hex(open(checksums, "rb").read()) if os.path.isfile(checksums) else None
    expected = signing_payload(archive_sha, checksums_sha) if archive_sha else {}
    add("archive_digest_bound", archive_sha is not None
        and doc.get("archiveSha256") == archive_sha
        and doc.get("archive") == expected.get("archive"))
    add("checksums_digest_bound", checksums_sha is not None
        and doc.get("checksumsSha256") == checksums_sha)
    add("manifest_root_bound", doc.get("manifestRootSha256") == REL.load_manifest().get("rootSha256"))
    add("payload_canonical", all(doc.get(k) == v for k, v in expected.items()))

    sig_b64 = doc.get("signatureBase64", "")
    sig_disk = open(sig_path, "rb").read() if os.path.isfile(sig_path) else b""
    sig_doc = base64.b64decode(sig_b64) if sig_b64 else b""
    add("signature_disk_matches_manifest", bool(sig_doc) and sig_disk == sig_doc
        and doc.get("signatureBytes") == len(sig_doc))

    pub_pem = doc.get("publicKeyPem", "")
    pub_sha = None
    if pub_pem:
        import tempfile
        with tempfile.TemporaryDirectory(prefix="rb-pub-") as td:
            tmp_pub = os.path.join(td, "pub.pem")
            with open(tmp_pub, "w", encoding="utf-8") as fh:
                fh.write(pub_pem)
            pub_sha = public_key_fingerprint(tmp_pub)
    add("public_key_fingerprint", pub_sha == doc.get("publicKeySha256")
        and (not os.path.isfile(pub) or public_key_fingerprint(pub) == doc.get("publicKeySha256")))

    verified = False
    tamper_rejected = not tamper_probe
    if sig_doc and pub_pem and archive_sha and checksums_sha:
        payload = jdump(expected).encode("utf-8")
        import tempfile
        with tempfile.TemporaryDirectory(prefix="rb-sig-") as td:
            tmp_payload = os.path.join(td, "payload")
            tmp_sig = os.path.join(td, "sig")
            tmp_pub = os.path.join(td, "pub.pem")
            tmp_bad = os.path.join(td, "bad")
            with open(tmp_payload, "wb") as fh:
                fh.write(payload)
            with open(tmp_sig, "wb") as fh:
                fh.write(sig_doc)
            with open(tmp_pub, "w", encoding="utf-8") as fh:
                fh.write(pub_pem)
            rc, out, _ = _run([openssl_bin(), "dgst", "-sha256", "-verify", tmp_pub,
                               "-signature", tmp_sig, tmp_payload], check=False)
            verified = (rc == 0 and out == "Verified OK")
            if tamper_probe:
                with open(tmp_bad, "wb") as fh:
                    fh.write(payload + b" ")
                rc2, _, _ = _run([openssl_bin(), "dgst", "-sha256", "-verify", tmp_pub,
                                  "-signature", tmp_sig, tmp_bad], check=False)
                tamper_rejected = rc2 != 0
    add("openssl_signature_verified", verified)
    add("tamper_rejected", tamper_rejected)
    add("honest_boundary_preserved", doc.get("unlocksNoGate") is True
        and doc.get("platformSigningCompleted") is False
        and doc.get("notarizationCompleted") is False
        and doc.get("publicLaunchAllowed") is False
        and doc.get("productionReadinessGate") == "blocked")

    report = {
        "schema": SCHEMA + "/verification-report",
        "artifact": "release_signature_report",
        "version": VERSION,
        "algorithm": ALGORITHM,
        "trustAnchor": TRUST_ANCHOR,
        "publicKeySha256": doc.get("publicKeySha256"),
        "archiveSha256": archive_sha,
        "checksumsSha256": checksums_sha,
        "signatureVerified": verified,
        "tamperRejected": tamper_rejected,
        "platformSigningCompleted": False,
        "notarizationCompleted": False,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "checks": checks,
        "pass": all(c["ok"] for c in checks),
        "notice": ("真实自托管分离签名验签通过，仅证明本机归档完整性与签名者密钥持有；"
                   "平台证书、公证与真机矩阵仍需所有者提供真实证据。"),
    }
    report["rootSha256"] = root_hash(report)
    return report


def probe_platform_signing(app_path=None):
    """Honestly report host-native code signing availability (no fabrication)."""
    identities = 0
    tool = shutil.which("security")
    if tool:
        rc, out, _ = _run([tool, "find-identity", "-v", "-p", "codesigning"], check=False)
        if rc == 0:
            m = [line for line in out.splitlines() if "valid identities found" in line]
            if m:
                digits = m[-1].strip().split()[0]
                identities = int(digits) if digits.isdigit() else 0
    app_check = None
    if app_path and shutil.which("codesign"):
        rc, out, err = _run(["codesign", "--verify", "--deep", "--strict", app_path], check=False)
        app_check = {"path": app_path, "verified": rc == 0, "detail": out or err}
    return {
        "host": sys.platform,
        "codesigningIdentities": identities,
        "appVerification": app_check,
        "platformSignaturePresent": False,
        "notarizationCompleted": False,
        "unlocksNoGate": True,
        "notice": "本机原生代码签名身份与平台公证状态的只读探测；不伪造证书或公证回执。",
    }


def write_report(report=None):
    rep = report or verify_signature()
    tmp = REPORT_FILE + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(rep) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, REPORT_FILE)
    return rep


def main():
    ap = argparse.ArgumentParser(description="Real detached ECDSA distribution signing (B05 technical layer)")
    ap.add_argument("--generate-key", action="store_true", help="generate owner-held ECDSA P-256 keypair")
    ap.add_argument("--sign", action="store_true", help="sign release archive + checksums")
    ap.add_argument("--verify", action="store_true", help="cryptographically verify signature")
    ap.add_argument("--probe-platform", action="store_true", help="probe host native signing identities")
    args = ap.parse_args()
    if args.generate_key:
        print(jdump(generate_keypair()))
        return 0
    if args.sign:
        doc = sign_release()
        print(jdump({"ok": True, "signatureBase64": doc["signatureBase64"][:24] + "...",
                     "publicKeySha256": doc["publicKeySha256"],
                     "rootSha256": doc["rootSha256"]}))
        return 0
    if args.probe_platform:
        print(jdump(probe_platform_signing()))
        return 0
    rep = write_report(verify_signature())
    print(jdump({"pass": rep["pass"], "signatureVerified": rep["signatureVerified"],
                 "tamperRejected": rep["tamperRejected"],
                 "failed": [c["id"] for c in rep["checks"] if not c["ok"]]}))
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
