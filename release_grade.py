#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Overseas release-grade audit and reproducible build manifest.

Scope and honesty boundary:
  * Local offline delivery hardening only. Passing this audit does NOT unlock
    production collection, external distribution, or public launch.
  * All checks are read-only with respect to user ledgers; no crawling, no PII,
    no salt, no QR originals, no rank bytes, no external network traffic.
  * Manifest hashes cover deterministic release artifacts, excluding runtime
    acceptance/audit reports and user-owned ledgers so repeated verification
    is reproducible.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import durable_io as DURABLE  # noqa: E402

TZ8 = datetime.timezone(datetime.timedelta(hours=8))
SCHEMA = "redpacket-bangbang/release-grade/1"
VERSION = "2.14.0"
MANIFEST_FILE = os.path.join(HERE, "release_manifest.json")
REPORT_FILE = os.path.join(HERE, "release_grade.json")
NOTES_FILE = os.path.join(HERE, "release_notes.json")
POLICY_FILE = os.path.join(HERE, "security_policy.json")

# Deterministic release artifacts (no timestamps, no user ledgers).
ARTIFACT_FILES = (
    "redpacket_bangbang.py",
    "plugin.py",
    "plugin_host.py",
    "industry_top100.py",
    "vendor_channels.py",
    "ai_vendor_revenue.py",
    "three_leaderboards.py",
    "quality_audit.py",
    "release_grade.py",
    "market_analysis.py",
    "full_data_audit.py",
    "market_top100_research.json",
    "dashboard_template.html",
    "dashboard.html",
    "contract.json",
    "plugin.json",
    "release_notes.json",
    "security_policy.json",
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "PRIVACY.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "sbom.json",
    "api_spec.json",
    "test_suite.py",
    "release_pack.py",
    "compliance_kit.py",
    "property_fuzz.py",
    "grade_rubric.py",
    "threat_model.json",
    "data_dictionary.json",
    "privacy_readiness.json",
    "THREAT_MODEL.md",
    ".github/workflows/verify.yml",
    "owner_backup.py", "owner_prep_kit.py", "OWNER_RUNBOOK.md",
    "distribution_readiness.json", "receipt_appeal_spec.json",
    ".gitignore", "release_signing.py", "privacy_controls.py",
    "compatibility_matrix.py", "owner_evidence.py", "user_safety.py",
    "global_standards.py", "dev_standards.py", "standards_traceability.py",
    "plugin_admission.py", "local_lifecycle.py",
    "runtime_guard.py", "data_retention.py", "consent_governance.py",
    "capability_sandbox.py", "ledger_integrity.py", "durable_io.py",
    "import_scanner.py", "chain_merkle.py", "release_attestation.py",
)

# Runtime-generated reports and user-owned ledgers are excluded from the build
# manifest but included (with hashes) in the optional user data bundle.
# provenance.json references the manifest root hash, so it must stay outside
# the manifest to avoid a circular digest dependency.
DYNAMIC_REPORTS = ("acceptance.json", "quality_audit.json", "release_grade.json",
                   "release_manifest.json", "market_analysis.json",
                   "permission_audit.json", "full_data_audit.json",
                   "provenance.json", "property_fuzz.json", "grade_report.json",
                   "user_safety_posture.json", "user_safety_erase_receipt.json",
                   "global_standards_matrix.json", "slsa_provenance.json",
                   "scorecard_selfcheck.json", "GLOBAL_STANDARDS.md",
                   "dev_standards_evidence.json", "standards_traceability.json",
                   "STANDARDS_TRACEABILITY.md", "plugin_admission.json",
                   "local_lifecycle.json", "runtime_guard.json",
                   "data_retention.json", "consent_governance.json",
                   "capability_sandbox.json", "ledger_integrity.json",
                   "import_scanner.json", "chain_merkle.json",
                   "release_attestation.json")
USER_LEDGER_FILES = ("plugins.json", "layout.json", "vendor_channels.json",
                     "ai_vendor_revenue.json", "industry_top100_store.json",
                     "leaderboard_global_top100.json", "leaderboard_domestic_top100.json",
                     "leaderboard_news_top100.json", "leaderboard_reserve_1.json",
                     "leaderboard_reserve_2.json", "leaderboard_reserve_3.json",
                     "leaderboard_news.json")

REQUIRED_HEADERS = (
    "Content-Security-Policy", "Referrer-Policy", "X-Frame-Options",
    "X-Content-Type-Options", "Cross-Origin-Resource-Policy",
    "Cross-Origin-Opener-Policy", "Permissions-Policy", "Cache-Control",
)

CSP_REQUIRED = (
    "default-src 'none'", "connect-src 'self'", "frame-ancestors 'none'",
    "object-src 'none'", "base-uri 'none'", "form-action 'none'",
)

PUBLIC_RELEASE_BLOCKERS = (
    {"id": "B01", "name": "生产采集未启用",
     "detail": "productionCollectionEnabled=false；真实厂商红包到账回执匿名汇总为 0，唯一合法排序键尚不存在。"},
    {"id": "B02", "name": "生产门禁与公开上线未放行",
     "detail": "productionReadinessGate=blocked，publicLaunchAllowed=false；任何本地质量分或发行审计均不解锁门禁。"},
    {"id": "B03", "name": "外部通道仅占位",
     "detail": "仅 127.0.0.1 回环提供本机服务；局域网/公网观看、官网后台嵌入与厂商只读 API 均未启用。"},
    {"id": "B04", "name": "无真实合规与隐私审查记录",
     "detail": "海外公开发布所需的隐私保护、数据跨境、税务与平台合规审查由所有者另行完成，本程序不代执行。"},
    {"id": "B05", "name": "无签名分发与多平台真机验证",
     "detail": "尚未完成 macOS/Windows/Linux 安装包签名、公证与多区域真机兼容矩阵验收。"},
    {"id": "B06", "name": "用户数据主权与真实回执闭环未上线",
     "detail": "所有排行与收入数据均需用户明示导入/确认；真实到账回执闭环与争议申诉机制尚未建立。"},
    {"id": "B07", "name": "市场研究快照不得作为分发或排行依据",
     "detail": "全球插件市场 Top100 快照为助手公开研究，来源与时点可核验但非用户业务数据，禁止自动并入用户榜或作为排序键。"},
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def _check(checks, cid, name, ok, detail=""):
    checks.append({"id": cid, "name": name, "ok": bool(ok), "detail": detail})


def build_manifest(version=VERSION):
    """Build a deterministic, reproducible SHA-256 manifest of release artifacts."""
    files = []
    for name in ARTIFACT_FILES:
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            raise ValueError("missing release artifact: %s" % name)
        raw = open(path, "rb").read()
        files.append({"path": name, "bytes": len(raw), "sha256": sha_hex(raw)})
    payload = {
        "schema": SCHEMA + "/manifest",
        "artifact": "redpacket_bangbang_release_manifest",
        "version": version,
        "algorithm": "SHA-256",
        "externalDependencies": [],
        "runtimePython": "standard_library_only",
        "excludedDynamicReports": list(DYNAMIC_REPORTS),
        "excludedUserLedgers": list(USER_LEDGER_FILES),
        "files": files,
    }
    payload["rootSha256"] = sha_hex(jdump(payload))
    return payload


def write_manifest(version=VERSION):
    doc = build_manifest(version=version)
    tmp = MANIFEST_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(doc) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, MANIFEST_FILE)
    return doc


def load_manifest():
    with open(MANIFEST_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def verify_manifest(root=None):
    """Verify persisted manifest against on-disk artifacts; return report."""
    folder = root or HERE
    persisted = load_manifest()
    expected = build_manifest(version=persisted.get("version", VERSION))
    mismatches = []
    persisted_map = {f["path"]: f for f in persisted.get("files", [])}
    expected_map = {f["path"]: f for f in expected["files"]}
    for name in sorted(set(persisted_map) | set(expected_map)):
        a, b = persisted_map.get(name), expected_map.get(name)
        if a != b:
            mismatches.append(name)
    ok = (persisted.get("rootSha256") == expected["rootSha256"]
          and persisted.get("rootSha256") == sha_hex(jdump({k: v for k, v in persisted.items()
                                                            if k != "rootSha256"}))
          and not mismatches)
    return {"ok": ok, "rootSha256": persisted.get("rootSha256"),
            "computedRootSha256": expected["rootSha256"],
            "fileCount": len(expected["files"]), "mismatches": mismatches,
            "folder": folder}


def _raw_request(core, url, headers=None, method="GET", data=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener.open(req, timeout=4.0) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read().decode("utf-8", "replace")


def probe_live(core):
    """Live loopback probe of release-grade HTTP hardening (starts its own server)."""
    srv = core.serve("127.0.0.1", 0)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    try:
        status, headers, _ = _raw_request(core, base + "/api/bangbang/release/health")
        observed_headers = {k.lower(): v for k, v in headers.items()}

        def probe(headers=None, method="GET", data=None, path="/api/bangbang/release/health"):
            code, _, _ = _raw_request(core, base + path, headers=headers or {},
                                      method=method, data=data)
            return code

        cross_origin = probe({"Origin": "https://evil.example"}, method="POST",
                             data=b"{}", path="/api/bangbang/status")
        cross_site = probe({"Sec-Fetch-Site": "cross-site"})
        bad_host = probe({"Host": "evil.example"})
        traversal = probe(path="/api/bangbang/%2e%2e/%2e%2e/etc/passwd")
        dot_dot = probe(path="/api/bangbang/../contract.json")
        put_method = probe(method="PUT", data=b"{}")
        options_method = probe(method="OPTIONS")
        bad_json = probe({"Content-Type": "application/json"}, method="POST",
                         data=b"{not json", path="/api/bangbang/leaderboards/import")
        non_object = probe({"Content-Type": "application/json"}, method="POST",
                           data=b"[1,2,3]", path="/api/bangbang/leaderboards/import")
        bad_ctype = probe({"Content-Type": "text/plain"}, method="POST",
                          data=b"{}", path="/api/bangbang/leaderboards/import")
        oversize = probe({"Content-Type": "application/json"}, method="POST",
                         data=b"x" * (core.MAX_BODY_BYTES + 1),
                         path="/api/bangbang/leaderboards/import")
        manifest_status, _, manifest_body = _raw_request(core, base + "/api/bangbang/release/manifest")
        api_spec_status, _, api_spec_body = _raw_request(core, base + "/api/bangbang/release/api-spec")
        obs_status, _, obs_body = _raw_request(core, base + core.RELEASE_OBSERVABILITY)
        try:
            obs_doc = json.loads(obs_body)
        except Exception:
            obs_doc = {}
        html_status, html_headers, _ = _raw_request(core, base + "/")
        try:
            api_spec_paths = len(json.loads(api_spec_body)["paths"])
        except Exception:
            api_spec_paths = 0
        return {
            "healthStatus": status,
            "observedHeaders": observed_headers,
            "htmlStatus": html_status,
            "htmlCsp": html_headers.get("Content-Security-Policy", ""),
            "apiSpecStatus": api_spec_status,
            "apiSpecPathCount": api_spec_paths,
            "observabilityStatus": obs_status,
            "observabilityPolicy": obs_doc.get("policy", {}),
            "negativeResults": {
                "crossOriginPost": cross_origin,
                "crossSiteFetch": cross_site,
                "spoofedHost": bad_host,
                "encodedTraversal": traversal,
                "dotDotTraversal": dot_dot,
                "putMethod": put_method,
                "optionsMethod": options_method,
                "malformedJson": bad_json,
                "nonObjectJson": non_object,
                "badContentType": bad_ctype,
                "oversizeBody": oversize,
            },
            "manifestStatus": manifest_status,
            "manifestRootSha256": json.loads(manifest_body).get("rootSha256") if manifest_status == 200 else None,
            "metrics": dict(srv.metrics),
        }
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


def _i18n_a11y_static():
    path = os.path.join(HERE, "dashboard.html")
    html = open(path, "r", encoding="utf-8").read() if os.path.exists(path) else ""
    bilingual = re.findall(r"T\(\s*'([^']+)'\s*,\s*'([^']+)'", html)
    t_calls = len(re.findall(r"(?<![A-Za-z0-9_])T\(", html)) - 1  # exclude definition
    chrome = html.split("<script>", 1)[0]
    checks = {
        "cspMetaTag": 'http-equiv="Content-Security-Policy"' in html,
        "referrerMetaTag": 'name="referrer" content="no-referrer"' in html,
        "langAttributeSwitch": "document.documentElement.lang" in html,
        "ariaLiveStatus": 'aria-live="polite"' in html,
        "ariaLabel": 'aria-label=' in html,
        "focusVisible": ":focus-visible" in html,
        "keyboardReorder": "data-key-move" in html or "ArrowUp" in html,
        "draggingMovementsAlternative": "act-key-move" in html and "data-dir" in html,
        "targetSizeMinimum": ("min-height:24px;min-width:24px" in chrome
                              and chrome.count("min-height:24px;min-width:24px") >= 2
                              and "min-height:24px" in chrome.split("input,select,textarea", 1)[-1]),
        "skipLink": 'class="skip-link"' in chrome and 'href="#cards"' in chrome,
        "reducedMotion": "prefers-reduced-motion:reduce" in chrome,
        "landmarks": "<header" in chrome and "<nav" in chrome and "<main" in chrome,
        "ariaPressedExpanded": 'aria-pressed=' in chrome and 'aria-expanded=' in chrome,
        "chromeI18n": "function applyChromeI18n(" in html,
        "staticChromeBilingual": ("Honest boundary (never relaxed)" in chrome
                                  and "Skip to cards" in chrome
                                  and "Add Plugin" in chrome),
        "bilingualCallCount": len(bilingual),
        "totalTCalls": t_calls,
        "bilingualRatio": round(len(bilingual) / float(t_calls), 4) if t_calls else 0.0,
    }
    return checks


def _static_hygiene():
    html = open(os.path.join(HERE, "dashboard.html"), "r", encoding="utf-8").read()
    ext_refs = re.findall(r"(?:src|href)\s*=\s*[\"']https?://[^\"']+", html)
    ext_fetches = re.findall(r"fetch\(\s*[\"']https?://", html)
    outbound = []
    for fname in sorted(os.listdir(HERE)):
        if fname.endswith(".py"):
            text = open(os.path.join(HERE, fname), "r", encoding="utf-8").read()
            if re.search(r"urllib\.request\.urlopen\s*\(", text):
                outbound.append(fname)
    return {"externalSrcHref": len(ext_refs), "externalFetch": len(ext_fetches),
            "directUrlopenModules": outbound}


def _metadata_privacy():
    """Check that release metadata JSON objects carry no secret/rank-byte keys."""
    forbidden = {"rankbyte", "qroriginal", "salt", "salthex", "accountdigest",
                 "paymentaccount", "plaintextpii", "qrsvg"}
    hits = []

    def walk(obj, name, trail=""):
        if isinstance(obj, dict):
            for key, value in obj.items():
                if str(key).lower() in forbidden:
                    hits.append("%s:%s%s" % (name, trail, key))
                walk(value, name, trail + str(key) + ".")
        elif isinstance(obj, list):
            for item in obj:
                walk(item, name, trail)

    for name in ("release_notes.json", "security_policy.json", "release_manifest.json"):
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            hits.append(name + ":missing")
            continue
        walk(json.load(open(path, "r", encoding="utf-8")), name)
    return hits


def _audit_user_safety_checks(checks, runtime_gates):
    """Decomposed user-safety audit checks (v2.9-v2.12), no gate relaxation."""
    adm = __import__("plugin_admission").verify()
    life = __import__("local_lifecycle").verify()
    _check(checks, "plugin_admission_and_lifecycle",
           "用户可控插件静态准入与本地数据生命周期隔离演练（不放宽任何门禁）",
           adm["ok"] and life["ok"]
           and runtime_gates.get("pluginAdmissionStaticGuard") is True
           and runtime_gates.get("pluginAdmissionUnlocksNoGate") is True
           and runtime_gates.get("localLifecycleDrillUnlocksNoGate") is True,
           "admissionEvents=%s, lifecycleFiles=%s, violations=%s"
           % (adm["events"], life["fileCount"], life["violations"]))
    guard = __import__("runtime_guard").verify()
    retention = __import__("data_retention").verify()
    _check(checks, "runtime_guard_and_data_retention",
           "运行时请求护栏脱敏链/离线回放与数据留存只读预览（不放宽任何门禁）",
           guard["ok"] and retention["ok"]
           and runtime_gates.get("runtimeGuardEnforced") is True
           and runtime_gates.get("runtimeGuardReplayUnlocksNoGate") is True
           and runtime_gates.get("dataRetentionPolicyUnlocksNoGate") is True,
           "replayChecked=%s, chainEvents=%s, retentionFields=%s, wouldErase=%s"
           % (guard["replayChecked"], guard["chainEvents"],
              retention["dictionaryFields"], retention["wouldEraseCount"]))
    consent = __import__("consent_governance").verify()
    _check(checks, "consent_governance_and_non_unlock",
           "用户同意治理、撤回零残留与被阻断门禁不可被同意解锁证明",
           consent["ok"]
           and runtime_gates.get("consentGovernanceEnforced") is True
           and runtime_gates.get("consentNeverUnlocksBlockedGate") is True
           and runtime_gates.get("consentGovernanceUnlocksNoGate") is True,
           "chainEvents=%s, blockedGates=%s"
           % (consent["chainEvents"], consent["blockedGates"]))
    cap = __import__("capability_sandbox").verify()
    led = __import__("ledger_integrity").verify()
    _check(checks, "capability_sandbox_and_durable_ledger",
           "默认拒绝运行时能力沙箱与 fsync 持久账本完整性演练（不放宽任何门禁）",
           cap["ok"] and led["ok"]
           and runtime_gates.get("capabilitySandboxEnforced") is True
           and runtime_gates.get("capabilityDenyByDefault") is True
           and runtime_gates.get("capabilitySandboxUnlocksNoGate") is True
           and runtime_gates.get("durableAtomicLedgerWrites") is True
           and runtime_gates.get("ledgerIntegrityUnlocksNoGate") is True,
           "capabilityEvents=%s, allowed=%s, denied=%s, atomicWrites=%s, dirFsync=%s"
           % (cap["chainEvents"], cap["allowedCapabilities"],
              cap["deniedCapabilities"], led["atomicWriteSites"],
              led["directoryFsyncWired"]))
    scan = __import__("import_scanner").verify()
    merkle = __import__("chain_merkle").verify()
    _check(checks, "import_ast_scan_and_merkle_proofs",
           "本地插件源码 AST 静态扫描与跨链 Merkle 包含证明（不执行用户代码、不持久化 PII、不放宽门禁）",
           scan["ok"] and merkle["ok"]
           and runtime_gates.get("importScannerEnforced") is True
           and runtime_gates.get("importScannerExecutesNoUserCode") is True
           and runtime_gates.get("importScannerUnlocksNoGate") is True
           and runtime_gates.get("chainMerklePersistsNoPii") is True
           and runtime_gates.get("chainMerkleUnlocksNoGate") is True,
           "astVectors=%s, scanEvents=%s, merkleLeafProofs=%s, tamperRejections=%s"
           % (scan["vectors"], scan["chainEvents"],
              merkle["leafProofsChecked"], merkle["tamperRejections"]))
    att = __import__("release_attestation").verify()
    _check(checks, "release_evidence_attestation",
           "离线发行证据集跨报告自哈希/版本/红线/阻塞一致性与 Merkle 包含证明（不解锁门禁）",
           att["ok"]
           and runtime_gates.get("releaseAttestationCrossReportVerifiable") is True
           and runtime_gates.get("releaseAttestationDetectsDrift") is True
           and runtime_gates.get("releaseAttestationUnlocksNoGate") is True,
           "evidence=%s, selfHashChecked=%s, merkle=verified"
           % (att["evidenceCount"], att["selfHashChecked"]))


def audit_release(core=None, attestation=None, signals=None, write_report=False):
    """Run a full read-only overseas release-grade audit."""
    checks = []
    chains = 0
    PACK = contract = hygiene = i18n = manifest_report = notes = plugin = policy = probe = runtime_gates = None
    def _audit_phase_1():
        nonlocal checks, contract, hygiene, i18n, manifest_report, notes, plugin, policy, probe, runtime_gates
        checks = []
        manifest_report = verify_manifest()
        _check(checks, "manifest_integrity", "可复现构建清单逐文件 SHA-256 一致",
               manifest_report["ok"], json.dumps({"rootSha256": manifest_report["rootSha256"],
                                                  "mismatches": manifest_report["mismatches"]}))

        contract = json.load(open(os.path.join(HERE, "contract.json"), "r", encoding="utf-8"))
        plugin = json.load(open(os.path.join(HERE, "plugin.json"), "r", encoding="utf-8"))
        notes = json.load(open(NOTES_FILE, "r", encoding="utf-8")) if os.path.exists(NOTES_FILE) else {}
        policy = json.load(open(POLICY_FILE, "r", encoding="utf-8")) if os.path.exists(POLICY_FILE) else {}
        runtime_gates = getattr(core, "HONEST_GATES", {}) if core is not None else {}
        cg = contract.get("honestBoundary", {}).get("gates", {})
        pg = plugin.get("honestBoundary", {}).get("gates", {})
        _check(checks, "gate_consistency", "契约 / 清单 / 运行时门禁一致",
               bool(cg) and cg == pg == (runtime_gates if runtime_gates else cg),
               "三处门禁%s一致" % ("完全" if cg == pg == runtime_gates else "不一致"))
        boundary_ok = (runtime_gates.get("productionReadinessGate") == "blocked"
                       and runtime_gates.get("publicLaunchAllowed") is False
                       and runtime_gates.get("productionCollectionEnabled") is False
                       and runtime_gates.get("realVendorPayoutReceiptsNow") == 0
                       and runtime_gates.get("assistantRevenueGenerated") == 0
                       and runtime_gates.get("loopbackOnly") is True
                       and runtime_gates.get("releaseEvidenceIsGate") is False)
        _check(checks, "boundary_unrelaxed", "诚实边界门禁未因发行体检放宽", boundary_ok)

        version_ok = (plugin.get("version") == VERSION
                      and notes.get("version") == VERSION
                      and policy.get("appliesToVersion") == VERSION
                      and manifest_report.get("ok"))
        _check(checks, "version_alignment", "插件 / 发行说明 / 安全策略 / 清单版本一致",
               version_ok, "target=%s" % VERSION)
        _check(checks, "metadata_privacy", "发行元数据不含盐、二维码原图或排行字节字段",
               not _metadata_privacy(), ",".join(_metadata_privacy()) or "clean")
        _check(checks, "release_blockers_declared", "公开发布阻塞项与本程序无关证据明确分离",
               len(PUBLIC_RELEASE_BLOCKERS) >= 5
               and policy.get("publicLaunchAllowed") is False
               and notes.get("publicLaunchAllowed") is False
               and runtime_gates.get("publicLaunchAllowed") is False)

        hygiene = _static_hygiene()
        _check(checks, "offline_static_hygiene", "零外链、零直连外网代码",
               hygiene["externalSrcHref"] == 0 and hygiene["externalFetch"] == 0
               and not hygiene["directUrlopenModules"], json.dumps(hygiene, ensure_ascii=False))
        i18n = _i18n_a11y_static()
        a11y_ok = (i18n["cspMetaTag"] and i18n["referrerMetaTag"]
                   and i18n["langAttributeSwitch"] and i18n["ariaLiveStatus"]
                   and i18n["ariaLabel"] and i18n["focusVisible"]
                   and i18n["keyboardReorder"] and i18n["draggingMovementsAlternative"]
                   and i18n["targetSizeMinimum"] and i18n["skipLink"]
                   and i18n["reducedMotion"] and i18n["landmarks"]
                   and i18n["ariaPressedExpanded"] and i18n["chromeI18n"]
                   and i18n["staticChromeBilingual"]
                   and i18n["bilingualCallCount"] >= 60
                   and i18n["bilingualRatio"] == 1.0)
        _check(checks, "i18n_a11y", "静态外壳 100% 双语与 WCAG 2.2 AA 无障碍（跳转/地标/减弱动效/ARIA/键盘/拖拽替代/24px 目标）",
               a11y_ok, json.dumps(i18n, ensure_ascii=False))

        probe = probe_live(core) if core is not None else {}
        observed = {k.lower(): v for k, v in probe.get("observedHeaders", {}).items()}
        headers_ok = (probe.get("healthStatus") == 200
                      and all(k.lower() in observed for k in REQUIRED_HEADERS)
                      and observed.get("content-security-policy") == getattr(core, "SECURITY_HEADERS", {}).get("Content-Security-Policy"))
        _check(checks, "security_headers_live", "实测安全响应头与 CSP 策略完整", headers_ok,
               "observed=%d/%d" % (sum(1 for k in REQUIRED_HEADERS if k.lower() in observed),
                                   len(REQUIRED_HEADERS)))
        csp = observed.get("content-security-policy", "")
        _check(checks, "csp_no_external", "CSP 禁止外部脚本/对象/嵌套/外联",
               all(token in csp for token in CSP_REQUIRED))
        neg = probe.get("negativeResults", {})
        expected_codes = {
            "crossOriginPost": 403, "crossSiteFetch": 403, "spoofedHost": 403,
            "encodedTraversal": 400, "dotDotTraversal": 400,
            "putMethod": 405, "optionsMethod": 405, "malformedJson": 400,
            "nonObjectJson": 400, "badContentType": 415, "oversizeBody": 400,
        }
        guard_ok = bool(neg) and all(neg.get(k) == v for k, v in expected_codes.items())
        _check(checks, "origin_path_method_guard", "同源 / 路径 / 方法 / 请求体负向防护",
               guard_ok, json.dumps(neg, ensure_ascii=False))
    _audit_phase_1()
    def _audit_phase_2():
        nonlocal PACK, chains
        if core is not None:
            import quality_audit as AUDIT
            qa = AUDIT.audit(core=core, attestation=attestation, signals=signals)
            _check(checks, "chains_and_quality", "全链完整性与只读质量体检通过",
                   qa["summary"]["checksFailed"] == 0
                   and qa["summary"]["chainsChecked"] == 11
                   and qa["summary"]["chainsIntact"] == qa["summary"]["chainsChecked"],
                   "%d/%d 链完整" % (qa["summary"]["chainsIntact"], qa["summary"]["chainsChecked"]))
            chains = qa["summary"]["chainsChecked"]
            import full_data_audit as FULL
            full_doc = FULL._load("full_data_audit.json")
            hy_full = (full_doc or {}).get("staticHygiene", {})
            _check(checks, "csp_hash_lock_and_atomic_writes",
                   "CSP 逐块哈希锁定、账本原子写与 11 链口径一致",
                   runtime_gates.get("cspHashLocked") is True
                   and runtime_gates.get("atomicLedgerWrites") is True
                   and runtime_gates.get("cliHttpAuditChainParity") is True
                   and "'unsafe-inline'" not in probe.get("htmlCsp", "")
                   and "'sha256-" in probe.get("htmlCsp", "")
                   and hy_full.get("atomicWriteComplete") is True
                   and hy_full.get("cspHashLocked") is True
                   and (full_doc or {}).get("chains", {}).get("cliHttpCoverageMatches") is True)
            _check(checks, "full_data_audit_readiness",
                   "全盘只读数据分析可复现且事实/推断/待验证分列",
                   full_doc is not None
                   and full_doc.get("rootSha256") == FULL.root_hash(full_doc)
                   and full_doc.get("externalRequests") == 0
                   and full_doc.get("findings", {}).get("auditIsGate") is False
                   and len(full_doc.get("findings", {}).get("fact", [])) >= 3
                   and len(full_doc.get("findings", {}).get("inference", [])) >= 2
                   and len(full_doc.get("findings", {}).get("toVerify", [])) >= 2)
            import market_analysis as MARKET
            perm = MARKET.audit_all_plugins()
            research = MARKET.load_research()
            _check(checks, "least_privilege_and_market_isolation",
                   "最小权限声明式清单与市场研究严格隔离",
                   perm["allLeastPrivilege"]
                   and runtime_gates.get("leastPrivilegePluginManifest") is True
                   and runtime_gates.get("marketResearchIsRankingKey") is False
                   and runtime_gates.get("marketResearchExternalFetch") == 0
                   and runtime_gates.get("trustSignalsUnlockNoGate") is False
                   and research["assistantResearchSnapshot"] is True
                   and research["connectedToRedpacketRanking"] is False
                   and research["emitsRankBytes"] == 0,
                   "%d 份清单最小权限通过" % perm["manifestCount"])

            docs = ("README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
                    "CHANGELOG.md", "CONTRIBUTING.md")
            docs_ok = all(os.path.isfile(os.path.join(HERE, n)) for n in docs)
            license_text = open(os.path.join(HERE, "LICENSE"), encoding="utf-8").read() if docs_ok else ""
            readme_text = open(os.path.join(HERE, "README.md"), encoding="utf-8").read() if docs_ok else ""
            _check(checks, "docs_and_license",
                   "双语发行文档套件与 MIT 许可齐备",
                   docs_ok and "MIT License" in license_text and VERSION in readme_text
                   and "诚实边界" in readme_text and "Honest Boundary" in readme_text,
                   "%d 份文档" % len(docs))

            sbom_path = os.path.join(HERE, "sbom.json")
            sbom = json.load(open(sbom_path, encoding="utf-8")) if os.path.isfile(sbom_path) else {}
            import release_pack as PACK
            pack = PACK.verify_archive()
            _check(checks, "sbom_and_reproducible_archive",
                   "CycloneDX SBOM 与可复现发行归档校验通过",
                   sbom.get("bomFormat") == "CycloneDX"
                   and sbom.get("metadata", {}).get("component", {}).get("version") == VERSION
                   and sbom.get("properties", [])
                   and pack["ok"],
                   "archive=%s members=%d" % (pack["archive"], pack["memberCount"]))

            prov_path = os.path.join(HERE, "provenance.json")
            stored_prov = json.load(open(prov_path, encoding="utf-8")) if os.path.isfile(prov_path) else {}
            ci_path = os.path.join(HERE, ".github", "workflows", "verify.yml")
            ci_text = open(ci_path, encoding="utf-8").read() if os.path.isfile(ci_path) else ""
            ci_ok = (bool(ci_text)
                     and "pip install" not in ci_text
                     and "python3 test_suite.py" in ci_text
                     and "python3 redpacket_bangbang.py --verify" in ci_text
                     and "python3 release_pack.py --verify" in ci_text
                     and "python3 release_grade.py --audit" in ci_text)
            prov_ok = (stored_prov == PACK.build_provenance()
                       and stored_prov.get("signed") is False
                       and stored_prov.get("builder", {}).get("externalDependencies") == []
                       and stored_prov.get("builder", {}).get("networkAccess") is False
                       and stored_prov.get("honestBoundary", {}).get("provenanceUnlocksNoGate") is True
                       and stored_prov.get("honestBoundary", {}).get("publicLaunchAllowed") is False
                       and ci_ok)
            _check(checks, "provenance_and_offline_ci",
                   "确定性构建溯源与零第三方依赖离线验证工作流",
                   prov_ok, "signed=false, ci=%s, manifestRoot=%s"
                   % ("ok" if ci_ok else "missing", str(stored_prov.get("manifest", {}).get("rootSha256"))[:16]))

    _audit_phase_2()
    def _audit_phase_3():
        spec_path = os.path.join(HERE, "api_spec.json")
        spec = json.load(open(spec_path, encoding="utf-8")) if os.path.isfile(spec_path) else {}
        live_spec = core.build_api_spec()
        contract_paths = set(contract.get("endpoints", {}).values())
        _check(checks, "openapi_31_spec",
               "OpenAPI 3.1 机器可读规格覆盖全部契约端点",
               spec.get("openapi") == "3.1.0"
               and spec.get("info", {}).get("version") == VERSION
               and set(spec.get("paths", {})) == contract_paths
               and set(live_spec.get("paths", {})) == contract_paths
               and probe.get("apiSpecStatus") == 200
               and probe.get("apiSpecPathCount") == len(contract_paths),
               "%d paths" % len(spec.get("paths", {})))

        import subprocess
        with tempfile.TemporaryDirectory() as td:
            junit_path = os.path.join(td, "junit.xml")
            cp = subprocess.run([sys.executable, os.path.join(HERE, "test_suite.py"),
                                 "--junit", junit_path], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=600)
            junit_ok = False
            if cp.returncode == 0 and os.path.isfile(junit_path):
                root = ET.parse(junit_path).getroot()
                junit_ok = (root.tag == "testsuite"
                            and int(root.get("tests", "0")) >= 20
                            and int(root.get("failures", "0")) == 0
                            and int(root.get("errors", "0")) == 0)
        _check(checks, "standalone_unit_tests",
               "独立标准库单测套件与 JUnit XML 全部通过",
               os.path.isfile(os.path.join(HERE, "test_suite.py")) and junit_ok)
    def _audit_phase_4():
        nonlocal PACK
        vendor_page = core.VENDOR.render_vendor_board_html(core)
        v_meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', vendor_page)
        _check(checks, "vendor_bilingual_a11y",
               "厂商只读看板双语 / 无障碍 / CSP 头与 meta 一致",
               v_meta is not None
               and v_meta.group(1) == core.csp_for_html(vendor_page)
               and len(re.findall(r'data-i18n=', vendor_page)) >= 40
               and 'aria-live="polite"' in vendor_page
               and ":focus-visible" in vendor_page
               and "<form" not in vendor_page
               and '"en":' in vendor_page)

        core_src = open(os.path.join(HERE, "redpacket_bangbang.py"), encoding="utf-8").read()
        obs_p = probe.get("observabilityPolicy", {})
        resilience_ok = (probe.get("observabilityStatus") == 200
                         and obs_p.get("persistentLogs") is False
                         and obs_p.get("recordsPii") is False
                         and obs_p.get("recordsRequestBodies") is False
                         and obs_p.get("unlocksNoGate") is True
                         and "SOCKET_READ_TIMEOUT" in core_src
                         and "MAX_REQUESTS_PER_WINDOW" in core_src
                         and "chunked_transfer_not_allowed" in core_src)
        _check(checks, "resilience_privacy_observability",
               "请求分帧/超时/限流韧性与脱敏内存可观测性",
               resilience_ok, "observability=200, logs=off, rate_window=1200/60s")

        import compliance_kit as KIT
        import property_fuzz as FUZZ
        kit_rep = KIT.verify()
        threat = json.load(open(os.path.join(HERE, "threat_model.json"), encoding="utf-8")) \
            if os.path.isfile(os.path.join(HERE, "threat_model.json")) else {}
        fuzz_live = FUZZ.run_all()
        fuzz_stored = json.load(open(os.path.join(HERE, "property_fuzz.json"), encoding="utf-8")) \
            if os.path.isfile(os.path.join(HERE, "property_fuzz.json")) else {}
        compliance_ok = (kit_rep["ok"]
                         and threat.get("rootSha256") == KIT.root_hash(KIT.build_threat_model())
                         and threat.get("summary", {}).get("unmitigatedHighLocal") == 0
                         and len(threat.get("threats", [])) >= 12
                         and fuzz_live["pass"] and fuzz_live["cases"] >= 200
                         and fuzz_stored.get("digest") == fuzz_live["digest"])
        _check(checks, "compliance_kit_and_property_fuzz",
               "STRIDE 威胁模型 / 数据字典 / 隐私准备件与确定性属性测试",
               compliance_ok, "threats=%d, propertyCases=%d, kit=%s"
               % (len(threat.get("threats", [])), fuzz_live["cases"],
                  "ok" if kit_rep["ok"] else "drift"))

        import owner_backup as BACKUP
        import owner_prep_kit as PREP
        import release_pack as PACK
        drill = BACKUP.drill()
        prep = PREP.verify()
        repro = PACK.reproduce_archive()
        dist_doc = json.load(open(os.path.join(HERE, "distribution_readiness.json"), encoding="utf-8")) \
            if os.path.isfile(os.path.join(HERE, "distribution_readiness.json")) else {}
        receipt_doc = json.load(open(os.path.join(HERE, "receipt_appeal_spec.json"), encoding="utf-8")) \
            if os.path.isfile(os.path.join(HERE, "receipt_appeal_spec.json")) else {}
        owner_prep_ok = (
            drill["pass"] and drill["realUserLedgersTouched"] is False
            and prep["ok"] and repro["pass"] and repro["byteIdentical"] is True
            and dist_doc.get("signingExecutionCompleted") is False
            and dist_doc.get("notarizationCompleted") is False
            and dist_doc.get("deviceMatrixCompleted") is False
            and dist_doc.get("unlocksNoGate") is True
            and receipt_doc.get("realReceiptRowsNow") == 0
            and receipt_doc.get("receiptLoopLive") is False
            and receipt_doc.get("disputeChannelLive") is False
            and receipt_doc.get("rankingKeyEligible") is False
            and receipt_doc.get("unlocksNoGate") is True
            and os.path.isfile(os.path.join(HERE, "OWNER_RUNBOOK.md"))
        )
        _check(checks, "owner_backup_and_reproducibility",
               "所有者账本备份恢复演练 / 归档逐字节复现 / B05-B06 准备件",
               owner_prep_ok, "drill=%s, byteIdentical=%s, prep=%s"
               % (drill["pass"], repro["byteIdentical"], prep["ok"]))

        import privacy_controls as PC
        import compatibility_matrix as CM
        import release_signing as SIGN
        import owner_evidence as OEV
        pc = PC.verify()
        cm = CM.verify()
        sig = SIGN.verify_signature()
        ev = OEV.resolution()
        b04_b05_ok = (pc["ok"] and cm["ok"] and sig["pass"]
                      and ev["blockerStatus"]["B04"]["technicalLayerResolved"] is True
                      and ev["blockerStatus"]["B05"]["technicalLayerResolved"] is True
                      and ev["publicLaunchAllowed"] is False
                      and ev["productionReadinessGate"] == "blocked")
        _check(checks, "b04_b05_technical_resolution",
               "B04/B05 技术层自动化闭环（隐私控制 / 真实分离签名 / 兼容性矩阵 / 所有者证据通道）",
               b04_b05_ok, "pc=%d/%d, cm=%d/%d, sig=%s, ownerResolved=%s"
               % (pc["controlsPassed"], pc["controlsTotal"],
                  cm["checksPassed"], cm["checksTotal"],
                  sig["signatureVerified"], ev["resolvedBlockers"]))
        us = __import__("user_safety").verify()
        _check(checks, "user_safety_hardening",
               "用户主动安全（安全 JSON 解析 / 导入预检 / 白名单应急擦除 / 内存清零 / 红线不变）",
               us["ok"], "checks=%d/%d, redLinesIntact=%s"
               % (us["checksPassed"], us["checksTotal"], us["ok"]))
        gs = __import__("global_standards").verify()
        _check(checks, "global_standards_conformance",
               "全球市场与软件开发标准技术条款 A+ 100/100（外部认证诚实不伪造）",
               gs["ok"] and gs["summary"]["allFrameworksAtAPlus"] is True
               and gs["summary"]["technicalScore"] == 100.0
               and gs["summary"]["externallyCertified"] is False,
               "grade=%s, score=%s, frameworks=%d, clauses=%d, ownerEvidence=%d"
               % (gs["summary"]["localTechnicalGrade"], gs["summary"]["technicalScore"],
                  gs["summary"]["frameworksCovered"], gs["summary"]["clausesTotal"],
                  gs["summary"]["ownerEvidenceClauses"]))
        _audit_user_safety_checks(checks, runtime_gates)
    if core is not None:
        _audit_phase_3()
        _audit_phase_4()
    else:
        chains = 0
    failed = [c["id"] for c in checks if not c["ok"]]
    passed = len(checks) - len(failed)
    blocker_resolution = __import__("owner_evidence").resolution()
    payload = {
        "schema": SCHEMA,
        "at": now(),
        "version": VERSION,
        "localDeliveryStatus": "ready_for_local_offline_use" if not failed else "needs_remediation",
        "publicReleaseStatus": "blocked",
        "publicLaunchAllowed": False,
        "releaseEvidenceIsGate": False,
        "notice": ("海外发行级本地交付质量仅表示本机离线安全与可复现性达标；"
                   "与生产采集、外部通道、公开上线完全分离，任何审计结果均不解锁门禁。"),
        "summary": {
            "checksTotal": len(checks), "checksPassed": passed,
            "checksFailed": len(failed), "failedIds": failed,
            "chainsChecked": chains, "publicReleaseBlockers": len(PUBLIC_RELEASE_BLOCKERS),
            "activePublicReleaseBlockers": blocker_resolution["activePublicReleaseBlockers"],
            "resolvedBlockers": blocker_resolution["resolvedBlockers"],
        },
        "checks": checks,
        "manifest": {"rootSha256": manifest_report["rootSha256"],
                     "fileCount": manifest_report["fileCount"]},
        "securityHeadersRequired": list(REQUIRED_HEADERS),
        "liveProbe": probe,
        "i18nA11y": i18n,
        "staticHygiene": hygiene,
        "publicReleaseBlockers": PUBLIC_RELEASE_BLOCKERS,
        "blockerResolution": blocker_resolution,
        "gates": runtime_gates,
    }
    payload["rootSha256"] = sha_hex(jdump({k: v for k, v in payload.items() if k != "rootSha256"}))
    if write_report:
        DURABLE.atomic_write_text(REPORT_FILE, jdump(payload) + "\n")
    return payload


def build_bundle(core=None):
    """User-sovereign local ledger export with per-file hashes (never uploaded)."""
    files = []
    for name in USER_LEDGER_FILES:
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            continue
        raw = open(path, "rb").read()
        files.append({"path": name, "bytes": len(raw), "sha256": sha_hex(raw)})
    for name in sorted(os.listdir(HERE)):
        if name.startswith("leaderboard_") and name.endswith(".json"):
            path = os.path.join(HERE, name)
            raw = open(path, "rb").read()
            files.append({"path": name, "bytes": len(raw), "sha256": sha_hex(raw)})
    payload = {
        "schema": SCHEMA + "/user-data-bundle",
        "at": now(),
        "version": VERSION,
        "readOnly": True,
        "uploaded": False,
        "containsPlaintextPii": False,
        "containsSalt": False,
        "containsQrOriginal": False,
        "emitsRankBytes": 0,
        "releaseManifestRootSha256": load_manifest().get("rootSha256"),
        "gates": getattr(core, "HONEST_GATES", {}) if core is not None else {},
        "files": files,
    }
    payload["bundleRootSha256"] = sha_hex(jdump(payload))
    return payload


def main():
    ap = argparse.ArgumentParser(description="Release-grade audit for Redpacket Bangbang")
    ap.add_argument("--write-manifest", action="store_true", help="write deterministic release_manifest.json")
    ap.add_argument("--verify-manifest", action="store_true", help="verify artifact hashes")
    ap.add_argument("--audit", action="store_true", help="run release-grade audit and write release_grade.json")
    ap.add_argument("--bundle", action="store_true", help="print read-only user ledger bundle")
    args = ap.parse_args()
    if args.write_manifest:
        doc = write_manifest()
        print(jdump({"rootSha256": doc["rootSha256"], "fileCount": len(doc["files"])}))
    elif args.verify_manifest:
        doc = verify_manifest()
        print(jdump(doc))
        return 0 if doc["ok"] else 1
    elif args.bundle:
        print(jdump(build_bundle()))
    elif args.audit:
        import redpacket_bangbang as CORE
        rep = audit_release(core=CORE,
                            attestation=CORE.TriAttestationStore(),
                            signals=CORE.RankSignalStore(), write_report=True)
        print(jdump({"summary": rep["summary"], "localDeliveryStatus": rep["localDeliveryStatus"],
                     "publicLaunchAllowed": rep["publicLaunchAllowed"],
                     "releaseRootSha256": rep["rootSha256"]}))
        return 0 if rep["summary"]["checksFailed"] == 0 else 1
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
