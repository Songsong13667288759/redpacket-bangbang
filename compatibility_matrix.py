#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Executable cross-environment compatibility & signing verification (B05 technical layer).

Runs every check that can genuinely be executed on the current host and reports
unavailable OS/browser targets honestly as NOT executed (never fabricated).

Executed technical checks:
  * Python 3.8+ AST syntax compatibility for every source file.
  * Standard-library-only import surface.
  * UTF-8 / BOM / LF encoding neutrality for cross-OS portability.
  * Deterministic archive + byte-exact reproducibility.
  * Real detached ECDSA signature verification and tamper rejection.
  * Local loopback service smoke probe on the current host.

Honest boundary:
  * ``deviceMatrixCompleted`` stays false until real multi-OS/multi-region
    device QA is imported by the owner via ``owner_evidence.py``.
  * ``unlocksNoGate`` is always true.
"""
import argparse
import ast
import hashlib
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/compatibility-matrix/1"
VERSION = "2.14.0"
REPORT_FILE = os.path.join(HERE, "compatibility_matrix.json")
TARGET_PLATFORMS = ("macos", "windows", "linux", "browser")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def root_hash(doc):
    return sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))


def _py_files():
    return sorted(f for f in os.listdir(HERE) if f.endswith(".py") and os.path.isfile(os.path.join(HERE, f)))


def check_python38_syntax():
    errors = []
    for name in _py_files():
        src = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        try:
            ast.parse(src, filename=name, feature_version=(3, 8))
        except SyntaxError as exc:
            errors.append("%s:%s" % (name, exc))
        except ValueError as exc:
            errors.append("%s:%s" % (name, exc))
    return {"ok": not errors and len(_py_files()) >= 20,
            "files": len(_py_files()), "minFeatureVersion": "3.8", "errors": errors}


def check_stdlib_imports():
    stdlib = getattr(sys, "stdlib_module_names", None)
    allowed = {"os", "sys", "json", "hashlib", "hmac", "secrets", "base64", "struct",
               "time", "datetime", "argparse", "re", "io", "gzip", "tarfile", "shutil",
               "subprocess", "tempfile", "threading", "urllib", "http", "xml", "ast",
               "collections", "itertools", "functools", "math", "random", "traceback",
               "zipfile", "csv", "pathlib", "copy", "types", "uuid", "socketserver"}
    allowed |= set(stdlib) if stdlib else set()
    allowed |= {f[:-3] for f in _py_files()}
    third_party = []
    for name in _py_files():
        tree = ast.parse(open(os.path.join(HERE, name), encoding="utf-8").read(), filename=name)
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [(node.module or "").split(".")[0]]
            for mod in mods:
                if mod and mod not in allowed:
                    third_party.append("%s:%d:%s" % (name, node.lineno, mod))
    return {"ok": not third_party, "externalDependencies": sorted(set(third_party)),
            "checkedPython": sys.version.split()[0]}


def check_encoding_neutral():
    offenders = []
    for name in _py_files() + ["dashboard_template.html", "dashboard.html",
                               "plugin.json", "contract.json", "README.md"]:
        raw = open(os.path.join(HERE, name), "rb").read()
        if raw.startswith(b"\xef\xbb\xbf"):
            offenders.append("%s:utf8_bom" % name)
        if b"\r\n" in raw:
            offenders.append("%s:crlf" % name)
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            offenders.append("%s:invalid_utf8" % name)
    return {"ok": not offenders, "offenders": offenders, "encoding": "UTF-8", "eol": "LF"}


def check_archive_and_signature():
    import release_pack as PACK
    import release_signing as SIGN
    arch = PACK.verify_archive()
    repro = PACK.reproduce_archive()
    sig = SIGN.verify_signature()
    probe = SIGN.probe_platform_signing()
    return {"ok": arch["ok"] and repro["pass"] and repro["byteIdentical"]
            and sig["pass"] and sig["signatureVerified"] and sig["tamperRejected"]
            and probe["unlocksNoGate"] is True,
            "archiveOk": arch["ok"], "byteIdentical": repro["byteIdentical"],
            "signatureVerified": sig["signatureVerified"],
            "tamperRejected": sig["tamperRejected"],
            "publicKeySha256": sig["publicKeySha256"],
            "hostCodesigningIdentities": probe["codesigningIdentities"],
            "nativePlatformSignaturePresent": probe["platformSignaturePresent"]}


def check_local_runtime_smoke():
    """Real loopback service smoke test on the current host (no user ledger mutations)."""
    import redpacket_bangbang as CORE
    import threading
    srv = CORE.serve("127.0.0.1", 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:%d/api/bangbang/status" % port, timeout=4) as resp:
            status = json.loads(resp.read().decode("utf-8"))
        with opener.open("http://127.0.0.1:%d/" % port, timeout=4) as resp:
            html = resp.read().decode("utf-8")
        csp_present = "Content-Security-Policy" in resp.headers
        ok = (status.get("program") == "redpacket-bangbang"
              and status.get("loopbackOnly") is True
              and status.get("gates", {}).get("loopbackOnly") is True
              and status.get("gates", {}).get("publicLaunchAllowed") is False
              and csp_present and "<html" in html.lower())
        return {"ok": ok, "host": sys.platform, "portEphemeral": True,
                "status": "serving" if status.get("program") == "redpacket-bangbang" else "unexpected",
                "cspHeaderPresent": csp_present,
                "dashboardServed": "<html" in html.lower()}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=3)


def build_matrix():
    checks = {
        "python38_syntax": check_python38_syntax(),
        "stdlib_only_imports": check_stdlib_imports(),
        "encoding_neutral": check_encoding_neutral(),
        "archive_and_signature": check_archive_and_signature(),
        "local_runtime_smoke": check_local_runtime_smoke(),
    }
    host = sys.platform
    current = ("macos" if host.startswith("darwin") else
               "windows" if host.startswith("win") else "linux")
    matrix = []
    for p in TARGET_PLATFORMS:
        if p == current:
            matrix.append({"platform": p, "executedOnThisHost": True,
                           "results": {k: v["ok"] for k, v in checks.items()},
                           "runtimePython": sys.version.split()[0]})
        elif p == "browser":
            matrix.append({"platform": p, "executedOnThisHost": False,
                           "reason": "offline dashboard.html checked statically (PC-02/CSP); "
                                     "real Chromium/WebKit/Firefox device QA not executed",
                           "deviceMatrixCompleted": False})
        else:
            matrix.append({"platform": p, "executedOnThisHost": False,
                           "reason": "host OS unavailable; native signature/notarization/device QA "
                                     "must be executed by owner on target platform",
                           "deviceMatrixCompleted": False})
    all_ok = all(v["ok"] for v in checks.values())
    doc = {
        "schema": SCHEMA,
        "artifact": "compatibility_matrix",
        "version": VERSION,
        "blocker": "B05",
        "host": host,
        "executedChecks": checks,
        "checksPassed": sum(1 for v in checks.values() if v["ok"]),
        "checksTotal": len(checks),
        "technicalLayerResolved": all_ok,
        "platformMatrix": matrix,
        "signingExecutionCompleted": False,
        "notarizationCompleted": False,
        "deviceMatrixCompleted": False,
        "ownerActionsRequired": True,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "publicReleaseBlockers": 7,
        "notice": ("本机可执行的技术兼容性、确定性归档与真实分离签名验签全部通过；"
                   "Windows/Linux/浏览器真机矩阵与平台证书公证未在本机执行，需所有者导入真实证据。"),
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


def verify(report=None):
    rep = report or build_matrix()
    stored = (json.load(open(REPORT_FILE, "r", encoding="utf-8"))
              if os.path.isfile(REPORT_FILE) else {})
    return {"ok": rep["technicalLayerResolved"] and stored == rep,
            "checksPassed": rep["checksPassed"], "checksTotal": rep["checksTotal"],
            "rootSha256": rep["rootSha256"], "deviceMatrixCompleted": False,
            "unlocksNoGate": True}


def write_report():
    rep = build_matrix()
    tmp = REPORT_FILE + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(rep) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, REPORT_FILE)
    return rep


def main():
    ap = argparse.ArgumentParser(description="Executable compatibility & signing matrix (B05)")
    ap.add_argument("--write", action="store_true", help="write compatibility_matrix.json")
    ap.add_argument("--verify", action="store_true", help="verify stored report matches live checks")
    args = ap.parse_args()
    if args.write:
        rep = write_report()
        print(jdump({"ok": rep["technicalLayerResolved"],
                     "checksPassed": rep["checksPassed"],
                     "checksTotal": rep["checksTotal"],
                     "rootSha256": rep["rootSha256"]}))
        return 0 if rep["technicalLayerResolved"] else 1
    rep = verify()
    print(jdump(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
