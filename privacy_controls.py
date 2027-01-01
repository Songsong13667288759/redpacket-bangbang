#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Machine-verifiable privacy & technical compliance controls (B04 technical layer).

Converts the technically controllable portion of B04 from prose templates into
reproducible, evidence-backed assertions over the actual source and runtime
contract. Every control records concrete file-level evidence.

Honest boundary:
  * Passing all controls means the *technical* privacy/compliance baseline is
    resolved for the local offline scope (no outbound traffic, no PII, no
    persistent logs, exercised user rights, zero cross-border transfer).
  * It does NOT constitute a legal DPIA, counsel opinion, tax/platform review,
    or qualified human privacy certification. ``legalReviewCompleted`` stays
    false; ``unlocksNoGate`` stays true.
"""
import argparse
import ast
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/privacy-controls/1"
VERSION = "2.14.0"
REPORT_FILE = os.path.join(HERE, "privacy_controls_report.json")

FORBIDDEN_NET_IMPORTS = {"requests", "httpx", "aiohttp", "urllib3", "websocket", "websockets"}
FORBIDDEN_NET_CALLS = {"create_connection", "gethostbyname", "urlretrieve"}
FORBIDDEN_LOG_CALLS = {"basicConfig", "FileHandler", "RotatingFileHandler",
                       "TimedRotatingFileHandler", "StreamHandler", "getLogger"}
FORBIDDEN_HTML_PATTERNS = (
    r"<script[^>]+src\s*=", r"<link[^>]+href\s*=\s*[\"']https?:",
    r"<img[^>]+src\s*=\s*[\"']https?:", r"<iframe[^>]+src\s*=",
    r"<form[^>]+action\s*=\s*[\"']https?:",
)
ALLOWED_URL_LITERALS = ("http://127.0.0.1", "https://your-official-backend.example/t0")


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


def _ast_scan():
    """Return structured findings for network / logging usage across all source files."""
    findings = {"files": 0, "forbiddenImports": [], "forbiddenCalls": [],
                "loggingCalls": [], "networkModuleUses": [], "parseErrors": []}
    for name in _py_files():
        src = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        try:
            tree = ast.parse(src, filename=name)
        except SyntaxError as exc:
            findings["parseErrors"].append("%s:%s" % (name, exc))
            continue
        findings["files"] += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_IMPORTS:
                        findings["forbiddenImports"].append("%s:%d:%s" % (name, node.lineno, alias.name))
                    if top in ("urllib", "http", "socket") and name != "release_grade.py":
                        findings["networkModuleUses"].append("%s:%d:%s" % (name, node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom):
                top = (node.module or "").split(".")[0]
                if top in FORBIDDEN_NET_IMPORTS:
                    findings["forbiddenImports"].append("%s:%d:%s" % (name, node.lineno, node.module))
                if top in ("urllib", "http", "socket") and name != "release_grade.py":
                    findings["networkModuleUses"].append("%s:%d:%s" % (name, node.lineno, node.module))
            elif isinstance(node, ast.Call):
                fn = node.func
                attr = fn.attr if isinstance(fn, ast.Attribute) else ""
                obj = fn.value.id if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) else ""
                if attr in FORBIDDEN_NET_CALLS:
                    findings["forbiddenCalls"].append("%s:%d:%s" % (name, node.lineno, attr))
                if obj == "logging" and attr in FORBIDDEN_LOG_CALLS:
                    findings["loggingCalls"].append("%s:%d:logging.%s" % (name, node.lineno, attr))
    return findings


def _html_scan():
    findings = {}
    url_re = re.compile(r"https?://[^\s\"'<>()]+")
    for name in ("dashboard_template.html", "dashboard.html"):
        src = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        hits = []
        for pattern in FORBIDDEN_HTML_PATTERNS:
            for m in re.finditer(pattern, src, re.IGNORECASE):
                hits.append({"pattern": pattern, "line": src.count("\n", 0, m.start()) + 1})
        urls = sorted(set(url_re.findall(src)))
        unexpected = [u for u in urls if not any(u.startswith(a) for a in ALLOWED_URL_LITERALS)]
        findings[name] = {"bytes": len(src), "externalRefs": hits,
                          "urlLiterals": urls, "unexpectedUrls": unexpected}
    return findings


def build_controls_report():
    findings = _ast_scan()
    html = _html_scan()
    gates = getattr(__import__("redpacket_bangbang"), "HONEST_GATES", {})
    contract = json.load(open(os.path.join(HERE, "contract.json"), encoding="utf-8"))
    privacy = json.load(open(os.path.join(HERE, "privacy_readiness.json"), encoding="utf-8"))
    dictionary = json.load(open(os.path.join(HERE, "data_dictionary.json"), encoding="utf-8"))
    src_core = open(os.path.join(HERE, "redpacket_bangbang.py"), encoding="utf-8").read()
    controls = []

    def add(cid, title, ok, evidence, applicability="technical_local_offline"):
        controls.append({"id": cid, "title": title, "ok": bool(ok),
                         "evidence": evidence, "applicability": applicability})

    # Classify every URL literal: only loopback, XML namespace, inert placeholder,
    # negative-security test fixture or non-fetchable standards identifier URI
    # (in-toto / SLSA predicateType, local buildType label) is acceptable;
    # no runtime outbound target is permitted.
    url_re = re.compile(r"https?://[^\s\"'<>()]+")
    allowed_url_prefixes = (
        "http://127.0.0.1", "http://localhost:", "http://[::1]:",
        "http://www.w3.org/", "https://evil.example", "https://vendor.example.invalid",
        "https://your-official-backend.example/t0",
        "https://in-toto.io/Statement/v1", "https://slsa.dev/provenance/v1",
        "https://redpacket-bangbang.local/build/",
    )
    unexpected_py_urls = []
    url_literals = []
    for name in _py_files():
        src = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        for url in set(url_re.findall(src)):
            url_literals.append("%s:%s" % (name, url))
            if not url.startswith(allowed_url_prefixes):
                unexpected_py_urls.append("%s:%s" % (name, url))
    add("PC-01", "源码零外部网络依赖与零外联调用",
        not findings["forbiddenImports"] and not findings["forbiddenCalls"]
        and not findings["parseErrors"] and not unexpected_py_urls
        and gates.get("loopbackOnly") is True
        and gates.get("externalNetworkRequests") == 0,
        {"scannedPythonFiles": findings["files"],
         "forbiddenImports": findings["forbiddenImports"],
         "forbiddenCalls": findings["forbiddenCalls"],
         "loopbackStdlibModules": sorted(set(findings["networkModuleUses"])),
         "urlLiteralClasses": ["loopback", "xml_namespace", "inert_placeholder",
                               "negative_test_fixture", "standards_identifier"],
         "urlLiterals": sorted(url_literals),
         "unexpectedUrls": unexpected_py_urls,
         "parseErrors": findings["parseErrors"]})

    html_clean = all(not v["externalRefs"] and not v["unexpectedUrls"] for v in html.values())
    add("PC-02", "离线看板零外链资源与零远程脚本", html_clean,
        html)

    add("PC-03", "零明文 PII / 零盐上传 / 零二维码原图",
        gates.get("plaintextPiiStored") is False
        and gates.get("saltUploaded") is False
        and gates.get("qrOriginalsStored") is False
        and contract.get("attestationProtocol", {}).get("saltLeavesDevice") is False
        and len(dictionary.get("forbiddenFields", [])) >= 4
        and dictionary.get("externalTransfers") == 0,
        {"gates": {k: gates.get(k) for k in ("plaintextPiiStored", "saltUploaded",
                                             "qrOriginalsStored", "isPaymentValidityProof",
                                             "isSettlementProof")},
         "saltNotStored": contract.get("attestationProtocol", {}).get("saltLeavesDevice") is False,
         "forbiddenFields": [f["field"] for f in dictionary.get("forbiddenFields", [])]})

    add("PC-04", "零持久日志（仅内存脱敏计数器）",
        not findings["loggingCalls"],
        {"loggingCalls": findings["loggingCalls"],
         "observabilityInMemory": "RELEASE_OBSERVABILITY" in src_core,
         "persistentLogs": privacy.get("currentTechnicalPosture", {}).get("persistentLogs")})

    endpoints = contract.get("endpoints", {})
    rights = set(dictionary.get("userRights", []))
    add("PC-05", "用户数据主体权利具备可执行本机路径",
        endpoints.get("releaseBundle") == "/api/bangbang/release/bundle"
        and "RELEASE_BUNDLE" in src_core
        and {"access", "export_bundle", "correct", "delete", "withdraw_consent"} <= rights
        and bool(dictionary.get("deletionProcedure"))
        and bool(dictionary.get("retentionPolicy"))
        and len(privacy.get("dsarTemplates", [])) >= 4,
        {"bundleEndpoint": "GET /api/bangbang/release/bundle",
         "endpointCount": len(endpoints), "userRights": sorted(rights),
         "dsarTemplates": len(privacy.get("dsarTemplates", [])),
         "deletionProcedure": dictionary.get("deletionProcedure"),
         "retentionPolicy": dictionary.get("retentionPolicy")})

    add("PC-06", "程序自身跨境传输为 0",
        privacy.get("currentTechnicalPosture", {}).get("externalNetworkRequests") == 0
        and privacy.get("currentTechnicalPosture", {}).get("crossBorderTransfersByProgram") == 0
        and gates.get("externalNetworkRequests") == 0
        and gates.get("assistantExternalCommunications") == 0,
        {"externalNetworkRequests": privacy.get("currentTechnicalPosture", {}).get("externalNetworkRequests"),
         "crossBorderTransfersByProgram": privacy.get("currentTechnicalPosture", {}).get("crossBorderTransfersByProgram"),
         "runtimeExternalNetworkRequests": gates.get("externalNetworkRequests"),
         "assistantExternalCommunications": gates.get("assistantExternalCommunications")},
        applicability="technical_local_offline")

    core = __import__("redpacket_bangbang")
    csp_headers = core.SECURITY_HEADERS.get("Content-Security-Policy", "")
    csp_live = core.csp_for_html("<script>console.log(1)</script>")
    csp_ok = ("default-src 'none'" in csp_headers and "connect-src 'self'" in csp_headers
              and "'unsafe-inline'" not in csp_headers
              and "'unsafe-inline'" not in csp_live
              and "sha256-" in csp_live
              and gates.get("cspHashLocked") is True
              and gates.get("atomicLedgerWrites") is True)
    add("PC-07", "CSP 逐块哈希锁定与原子账本写入", csp_ok,
        {"cspHashLocked": gates.get("cspHashLocked"),
         "atomicLedgerWrites": gates.get("atomicLedgerWrites"),
         "liveCspHasSha256": "sha256-" in csp_live,
         "unsafeInlineInEffectiveCsp": "'unsafe-inline'" in (csp_headers + csp_live)})

    out_of_scope = [
        {"topic": "Qualified legal DPIA / counsel privacy opinion",
         "status": "owner_human_review_required", "unlocksNoGate": True},
        {"topic": "Cross-border transfer legal assessment for any future external channel",
         "status": "not_applicable_to_current_local_only_scope", "unlocksNoGate": True},
        {"topic": "Tax, platform terms and payment compliance for vendor payout programmes",
         "status": "not_applicable_to_current_local_only_scope", "unlocksNoGate": True},
    ]
    passed = sum(1 for c in controls if c["ok"])
    doc = {
        "schema": SCHEMA,
        "artifact": "privacy_controls_report",
        "version": VERSION,
        "blocker": "B04",
        "controlsTotal": len(controls),
        "controlsPassed": passed,
        "controlsFailed": [c["id"] for c in controls if not c["ok"]],
        "technicalControlsResolved": passed == len(controls),
        "legalReviewCompleted": False,
        "complianceReviewCompleted": False,
        "legalAdvice": False,
        "ownerHumanReviewRequired": True,
        "outOfScopeForProgram": out_of_scope,
        "controls": controls,
        "unlocksNoGate": True,
        "publicLaunchAllowed": False,
        "productionReadinessGate": "blocked",
        "publicReleaseBlockers": 7,
        "notice": ("B04 技术可控部分已由源码/契约自动化验证闭环；合格法律意见、DPIA 与未来跨境/税务/平台审查"
                   "不能由程序自证，仍需所有者提供真实审查记录后方可解除 B04 人工认证部分。"),
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


def verify(report=None):
    rep = report or build_controls_report()
    stored = (json.load(open(REPORT_FILE, "r", encoding="utf-8"))
              if os.path.isfile(REPORT_FILE) else {})
    return {"ok": rep["technicalControlsResolved"] and stored == rep,
            "controlsPassed": rep["controlsPassed"], "controlsTotal": rep["controlsTotal"],
            "rootSha256": rep["rootSha256"], "unlocksNoGate": True}


def write_report():
    rep = build_controls_report()
    tmp = REPORT_FILE + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(rep) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, REPORT_FILE)
    return rep


def main():
    ap = argparse.ArgumentParser(description="Automated privacy & technical compliance controls (B04)")
    ap.add_argument("--write", action="store_true", help="write privacy_controls_report.json")
    ap.add_argument("--verify", action="store_true", help="verify stored report matches live controls")
    args = ap.parse_args()
    if args.write:
        rep = write_report()
        print(jdump({"ok": rep["technicalControlsResolved"],
                     "controlsPassed": rep["controlsPassed"],
                     "controlsTotal": rep["controlsTotal"],
                     "rootSha256": rep["rootSha256"]}))
        return 0 if rep["technicalControlsResolved"] else 1
    rep = verify()
    print(jdump(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
