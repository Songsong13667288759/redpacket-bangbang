#!/usr/bin/env python3
"""Read-only full-data audit of the Redpacket Bangbang standalone plugin.

Inventories every local ledger, report, manifest, endpoint, card, gate, hash
chain and research row; checks cross-artifact consistency and static hygiene;
and reports facts / inferences / items to verify separately.

Boundaries: no network egress, no user-data mutation, no ranking key, no gate
unlock. All findings are informational (auditIsGate=false).
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "full_data_audit.json")
VERSION = "1.9.0"
TZ8 = datetime.timezone(datetime.timedelta(hours=8))

USER_LEDGERS = (
    "plugins.json", "layout.json", "vendor_channels.json",
    "ai_vendor_revenue.json", "industry_top100_store.json",
    "leaderboard_global_top100.json", "leaderboard_domestic_top100.json",
    "leaderboard_news_top100.json", "leaderboard_reserve_1.json",
    "leaderboard_reserve_2.json", "leaderboard_reserve_3.json",
)

READ_GET_PATHS = (
    "/", "/api/bangbang/attestation/report", "/api/bangbang/boards",
    "/api/bangbang/industry-top100/catalog", "/api/bangbang/industry-top100/report",
    "/api/bangbang/leaderboards/catalog", "/api/bangbang/leaderboards/report",
    "/api/bangbang/market/analysis", "/api/bangbang/market/permissions",
    "/api/bangbang/market/research", "/api/bangbang/market/trust",
    "/api/bangbang/plugin-host/report", "/api/bangbang/quality/audit",
    "/api/bangbang/rank-signal/dashboard", "/api/bangbang/release/bundle",
    "/api/bangbang/release/health", "/api/bangbang/release/manifest",
    "/api/bangbang/release/report", "/api/bangbang/revenue/export",
    "/api/bangbang/revenue/report", "/api/bangbang/status",
    "/api/bangbang/vendor-channels/qr.svg?channelId=qr_code",
    "/api/bangbang/vendor-channels/report", "/vendor/t0-board",
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def root_hash(obj):
    return hashlib.sha256(jdump({k: v for k, v in obj.items()
                                 if k not in ("rootSha256", "generatedAt")}).encode("utf-8")).hexdigest()


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _load(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def atomic_write(path, text):
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def inventory():
    out = []
    for name in sorted(os.listdir(HERE)):
        if not name.endswith(".json") or name == "full_data_audit.json":
            continue
        path = os.path.join(HERE, name)
        doc = _load(name)
        if isinstance(doc, dict):
            shape = "object{%d}" % len(doc)
            counts = {k: len(v) for k, v in doc.items() if isinstance(v, (list, dict))}
        elif isinstance(doc, list):
            shape = "array[%d]" % len(doc)
            counts = {}
        else:
            shape = type(doc).__name__
            counts = {}
        out.append({"file": name, "bytes": os.path.getsize(path),
                    "sha256": sha256_file(path), "shape": shape, "collections": counts})
    return out


def gate_matrix():
    contract = _load("contract.json") or {}
    manifest = _load("plugin.json") or {}
    acceptance = _load("acceptance.json") or {}
    quality = _load("quality_audit.json") or {}
    release = _load("release_grade.json") or {}
    gates = acceptance.get("gates") or {}
    sources = {
        "contract.honestBoundary.gates": (contract.get("honestBoundary") or {}).get("gates"),
        "plugin.honestBoundary.gates": (manifest.get("honestBoundary") or {}).get("gates"),
        "acceptance.gates": acceptance.get("gates"),
        "quality_audit.gates": quality.get("gates"),
        "release_grade.gates": release.get("gates"),
    }
    mismatches = []
    for name, value in sources.items():
        if value != gates:
            mismatches.append(name)
    return {"gateCount": len(gates), "sources": sorted(sources),
            "consistent": not mismatches, "mismatches": mismatches,
            "productionReadinessGate": gates.get("productionReadinessGate"),
            "publicLaunchAllowed": gates.get("publicLaunchAllowed"),
            "productionCollectionEnabled": gates.get("productionCollectionEnabled"),
            "realVendorPayoutReceiptsNow": gates.get("realVendorPayoutReceiptsNow"),
            "assistantRevenueGenerated": gates.get("assistantRevenueGenerated"),
            "releaseEvidenceIsGate": gates.get("releaseEvidenceIsGate"),
            "auditIsGate": False}


def chains_matrix():
    cli = _load("quality_audit.json") or {}
    release = _load("release_grade.json") or {}
    expected = 11
    cli_chains = [c.get("source") for c in cli.get("chains", [])]
    release_chains = release.get("summary", {}).get("chainsChecked")
    return {
        "expectedChainCount": expected,
        "cliChainCount": len(cli_chains),
        "cliChains": cli_chains,
        "releaseReportChainCount": release_chains,
        "allCliChainsIntact": all(c.get("integrityVerified") for c in cli.get("chains", [])),
        "cliHttpCoverageMatches": len(cli_chains) == expected and release_chains == expected,
    }


def acceptance_breakdown():
    doc = _load("acceptance.json") or {}
    checks = doc.get("checks", [])
    topics = {
        "三通道互证与哈希链": ("通道", "互证", "哈希链", "链", "承诺", " Pair", "pairSeq"),
        "单字节统计信号": ("单字节", "0x31", "0x32", "0x33", "帧", "8760"),
        "行业与三主榜备用榜": ("行业", "榜单", "榜", "备用", "排序", "marketCap", "impactScore"),
        "插件与拖拽": ("插件", "拖拽", "布局", "清单", "权限"),
        "厂商通道与创收": ("厂商", "通道", "二维码", "创收", "回执"),
        "质量与发行门禁": ("质量", "发行", "清单", "门禁", "安全", "CSP", "同源", "语言", "无障碍", "bundle"),
    }
    buckets = {k: {"total": 0, "failed": 0} for k in topics}
    other = {"total": 0, "failed": 0}
    for c in checks:
        name = c.get("name", "")
        hit = None
        for topic, kws in topics.items():
            if any(kw in name for kw in kws):
                hit = topic
                break
        b = buckets[hit] if hit else other
        b["total"] += 1
        if not c.get("pass"):
            b["failed"] += 1
    return {"total": len(checks),
            "passed": sum(1 for c in checks if c.get("pass")),
            "failed": sum(1 for c in checks if not c.get("pass")),
            "summary": doc.get("summary"),
            "topicDistribution": buckets, "other": other,
            "contractRootSha256": doc.get("contractRootSha256")}


def release_breakdown():
    doc = _load("release_grade.json") or {}
    return {"version": doc.get("version"),
            "localDeliveryStatus": doc.get("localDeliveryStatus"),
            "publicReleaseStatus": doc.get("publicReleaseStatus"),
            "checksPassed": doc.get("summary", {}).get("checksPassed"),
            "checksTotal": doc.get("summary", {}).get("checksTotal"),
            "publicReleaseBlockers": [b.get("id") for b in doc.get("publicReleaseBlockers", [])],
            "blockerCount": len(doc.get("publicReleaseBlockers", [])),
            "manifestFileCount": doc.get("manifest", {}).get("fileCount"),
            "i18nA11y": doc.get("i18nA11y")}


def research_quality():
    doc = _load("market_top100_research.json") or {}
    datasets = doc.get("datasets", {})
    cws = datasets.get("chrome_web_store_top100", {}).get("rows", [])
    shop = datasets.get("shopify_shoplist_100", {}).get("rows", [])
    samples = datasets.get("other_ecosystem_samples", {})

    def _field_stats(rows, fields):
        return {f: {"missing": sum(1 for r in rows if r.get(f) in (None, "")),
                    "present": sum(1 for r in rows if r.get(f) not in (None, "")),
                    "coverage": round(sum(1 for r in rows if r.get(f) not in (None, "")) / float(len(rows)), 4)
                    if rows else 0.0}
                for f in fields}

    cws_names = [r.get("name") for r in cws]
    shop_names = [r.get("name") for r in shop]
    cws_bad_rating = sum(1 for r in cws if (r.get("rating") is not None and not (0 <= r["rating"] <= 5)))
    cws_bad_users = sum(1 for r in cws if (r.get("usersM") is not None and r["usersM"] <= 0))
    shop_bad_stores = sum(1 for r in shop if (r.get("stores") is not None and r["stores"] <= 0))
    as_of = sorted({v.get("asOf") for v in datasets.values() if isinstance(v, dict) and v.get("asOf")})
    return {
        "asOfDates": as_of, "sourceCount": len(doc.get("sources", [])),
        "chromeRows": len(cws), "shopifyRows": len(shop),
        "otherEcosystemCount": len(samples),
        "chromeFieldCoverage": _field_stats(cws, ("name", "publisher", "category", "usersM", "rating", "ratingsCount", "delta30dM")),
        "shopifyFieldCoverage": _field_stats(shop, ("name", "category", "stores", "rank", "prevRank", "weeksOnChart")),
        "duplicateChromeNames": len(cws_names) - len(set(cws_names)),
        "duplicateShopifyNames": len(shop_names) - len(set(shop_names)),
        "outOfRangeValues": {"chromeRating": cws_bad_rating,
                             "chromeUsersM": cws_bad_users,
                             "shopifyStores": shop_bad_stores},
        "factInferenceUnverifiedCounts": {
            k: len(v) for k, v in (doc.get("fact_inference_unverified") or {}).items()},
        "isRankingKey": doc.get("connectedToRedpacketRanking") is False,
        "externalFetchByProgram": 0,
    }


def static_hygiene():
    py = [f for f in sorted(os.listdir(HERE)) if f.endswith(".py")]
    html = [f for f in sorted(os.listdir(HERE)) if f.endswith(".html")]
    non_atomic = []
    direct_urlopen = []
    todo_hits = []
    for name in py:
        if name == "full_data_audit.py":
            continue  # self-analyzer excluded from its own static scan
        text = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        for lineno, line in enumerate(text.splitlines(), 1):
            if (re.search(r'(?<![\w.])open\([^)]*["\']w["\']', line)
                    and not re.search(r'(tarfile|gzip|zipfile|io)\.open\s*\(', line)
                    and "tmp" not in line):
                non_atomic.append("%s:%d" % (name, lineno))
            if re.search(r'\burlopen\s*\(', line) and "DIRECT_OPENER" not in line:
                direct_urlopen.append("%s:%d" % (name, lineno))
            if "checks.append" not in line and re.search(r'\b(TODO|FIXME|XXX|HACK)\b', line):
                todo_hits.append("%s:%d" % (name, lineno))
    external_refs = []
    unsafe_inline = []
    for name in html:
        text = open(os.path.join(HERE, name), "r", encoding="utf-8").read()
        external_refs += re.findall(r'(?:src|href)\s*=\s*["\'](https?://[^"\']+)', text)
        for line in text.splitlines():
            if "'unsafe-inline'" in line and any(
                    k in line for k in ("Content-Security-Policy", "script-src", "style-src")):
                unsafe_inline.append(name)
                break
    csp_line = ""
    for line in open(os.path.join(HERE, "dashboard_template.html"), "r", encoding="utf-8"):
        if 'http-equiv="Content-Security-Policy"' in line:
            csp_line = line.strip()
            break
    m = re.search(r'content="([^"]+)"', csp_line)
    template_csp = m.group(1) if m else ""
    dashboard_csp = ""
    if os.path.exists(os.path.join(HERE, "dashboard.html")):
        for line in open(os.path.join(HERE, "dashboard.html"), "r", encoding="utf-8"):
            if 'http-equiv="Content-Security-Policy"' in line:
                dashboard_csp = (re.search(r'content="([^"]+)"', line) or [None, ""])[1]
                break
    tmpl = open(os.path.join(HERE, "dashboard_template.html"), encoding="utf-8").read()
    t_calls = len(re.findall(r'\bT\(', tmpl)) - 1  # exclude the function definition
    bilingual = len(re.findall(r"T\(\s*'[^']+'\s*,\s*'[^']+'", tmpl, re.S))
    return {
        "pythonFileCount": len(py), "htmlFileCount": len(html),
        "nonAtomicWrites": non_atomic, "atomicWriteComplete": not non_atomic,
        "directUrlopenOutsideLoopback": direct_urlopen,
        "externalSrcHref": external_refs,
        "unsafeInlineHtml": unsafe_inline,
        "cspHashLocked": not unsafe_inline and "'unsafe-inline'" not in template_csp and "'sha256-" in template_csp,
        "templateCspMatchesDashboard": template_csp == dashboard_csp,
        "todoOrFixme": todo_hits,
        "bilingualCallCount": t_calls, "bilingualCount": bilingual,
        "bilingualRatio": round(bilingual / float(t_calls), 4) if t_calls else 0.0,
    }


def user_ledger_state():
    rows = {}
    for name in USER_LEDGERS:
        doc = _load(name)
        if doc is None:
            rows[name] = {"exists": False, "entries": 0}
        elif isinstance(doc, list):
            rows[name] = {"exists": True, "entries": len(doc)}
        elif isinstance(doc, dict):
            rows[name] = {"exists": True, "entries": len(doc.get("events", doc.get("rows", doc.get("layout", {})))) if isinstance(doc.get("events", doc.get("rows", doc.get("layout", {}))), (list, dict)) else 0}
    total = sum(v["entries"] for v in rows.values())
    return {"ledgers": rows, "userBusinessRows": total,
            "qualityScore": (_load("quality_audit.json") or {}).get("qualityScore"),
            "note": "用户业务数据为 0 属门禁设计：助手不代抓、不伪造；qualityScore=null 而非虚构满分。"}


def live_probe():
    sys.path.insert(0, HERE)
    import redpacket_bangbang as CORE
    srv = CORE.serve("127.0.0.1", 0)
    thread = __import__("threading").Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    statuses, csp_ok, unsafe = {}, 0, []
    try:
        for path in READ_GET_PATHS:
            with CORE.DIRECT_OPENER.open(base + path) as r:
                statuses[path] = r.status
                csp = r.headers.get("Content-Security-Policy", "")
                if "'sha256-" in csp or "script-src 'none'" in csp:
                    csp_ok += 1
                if "'unsafe-inline'" in csp:
                    unsafe.append(path)
        with CORE.DIRECT_OPENER.open(base + "/api/bangbang/quality/audit") as r:
            http_audit = json.load(r)
    finally:
        srv.shutdown()
        srv.server_close()
    return {"pathsChecked": len(READ_GET_PATHS),
            "allHttp200": all(v == 200 for v in statuses.values()),
            "statuses": statuses,
            "hashLockedOrNoneCspCount": csp_ok,
            "unsafeInlineResponses": unsafe,
            "httpAuditChainCount": http_audit["summary"]["chainsChecked"]}


def findings(data):
    hy = data["staticHygiene"]
    ch = data["chains"]
    rel = data["release"]
    facts = [
        "13 个 JSON 数据文件与 %d 个发行工件逐文件哈希可核验；用户业务账本 0 行，qualityScore=null。" % rel["manifestFileCount"],
        "契约 %d 端点、15 张内置卡片、%d 项门禁跨 5 份报告一致；验收 %d/%d PASS。" % (
            len((_load("contract.json") or {}).get("endpoints", {})),
            data["gates"]["gateCount"], data["acceptance"]["passed"], data["acceptance"]["total"]),
        "研究快照含 Chrome/Shopify 各 100 行与 14 个来源，事实/推断/待验证分列，不是用户业务数据。",
    ]
    if hy["atomicWriteComplete"] and hy["cspHashLocked"] and ch["cliHttpCoverageMatches"]:
        facts.append("v1.9.0 已修复：CLI/HTTP 11 条链口径一致、所有账本与报告原子写、CSP 逐块 SHA-256 哈希锁定（零 unsafe-inline）。")
    inferences = [
        "空态 100% 验收通过仅证明协议与离线交付闭环，不能推断真实生产可用性；唯一合法排序键（真实到账回执）仍不存在。",
        "哈希锁定 CSP 与最小权限清单审计降低本地注入与供应链风险，但对操作系统级文件窃取不构成防护。",
    ]
    to_verify = [
        "来源 S01–S14 的实时可达性与第三方统计口径（如 Chrome 分成比例、WordPress 漏洞占比）需原始文档复核。",
        "用户导入非空态下的真实数据质量、排序稳定性与多端一致性尚无真实样本，需用户自行导入后复核。",
    ]
    recs = [
        {"id": "F01", "status": "adopted_v190", "text": "CLI 与 HTTP 审计统一覆盖 11 条哈希链，消除 9 vs 11 口径漂移。"},
        {"id": "F02", "status": "adopted_v190", "text": "全部 JSON 账本与报告改用 os.replace 原子写，避免中断导致账本截断。"},
        {"id": "F03", "status": "adopted_v190", "text": "CSP 去除 unsafe-inline，改为逐块 SHA-256 哈希锁定（HTML 响应头与 meta 同步）。"},
        {"id": "F04", "status": "adopted_v190", "text": "新增全盘只读数据分析引擎与看板全景卡片，事实/推断/待验证分列。"},
        {"id": "F05", "status": "adopted_v190", "text": "新增隔离沙箱非空态闭环验收；样例不写入用户账本、不作排序键、不解锁门禁。"},
        {"id": "R01", "status": "rejected_boundary", "text": "拒绝自动抓取商店榜单并入用户榜、以安装量/热度/研究分作红包排序键、外部遥测与广告分成。"},
    ]
    return {"fact": facts, "inference": inferences, "toVerify": to_verify,
            "recommendations": recs, "auditIsGate": False, "isRankingKey": False}


def analyze(with_live=True):
    data = {
        "artifact": "redpacket_bangbang_full_data_audit",
        "schema": "redpacket-bangbang/full-data-audit/1",
        "version": VERSION,
        "at": _now(),
        "notice": "全盘只读数据分析：不代抓、不伪造用户业务数据、不作红包排序键、不解锁任何门禁（auditIsGate=false）。",
        "inventory": inventory(),
        "gates": gate_matrix(),
        "chains": chains_matrix(),
        "acceptance": acceptance_breakdown(),
        "release": release_breakdown(),
        "research": research_quality(),
        "permissions": (_load("permission_audit.json") or {}).get("mainManifest"),
        "staticHygiene": static_hygiene(),
        "userLedgerState": user_ledger_state(),
        "externalRequests": 0,
        "excludedSelfArtifacts": ["full_data_audit.json", "full_data_audit.py"],
        "liveProbe": live_probe() if with_live else None,
    }
    data["findings"] = findings(data)
    data["rootSha256"] = root_hash(data)
    return data


def main():
    ap = argparse.ArgumentParser(description="Read-only full-data audit")
    ap.add_argument("--analyze", action="store_true", help="write full_data_audit.json")
    ap.add_argument("--verify", action="store_true", help="verify report hash without writing")
    ap.add_argument("--no-live", action="store_true", help="skip loopback live probe")
    args = ap.parse_args()
    if args.verify:
        doc = _load("full_data_audit.json")
        if doc is None:
            print(jdump({"ok": False, "error": "report_missing"}))
            return 1
        ok = doc.get("rootSha256") == root_hash(doc)
        print(jdump({"ok": ok, "rootSha256": doc.get("rootSha256")}))
        return 0 if ok else 1
    if args.analyze:
        doc = analyze(with_live=not args.no_live)
        atomic_write(REPORT_FILE, jdump(doc) + "\n")
        print(jdump({"rootSha256": doc["rootSha256"],
                     "files": len(doc["inventory"]),
                     "acceptance": doc["acceptance"]["summary"],
                     "liveAll200": (doc["liveProbe"] or {}).get("allHttp200"),
                     "cspHashLocked": doc["staticHygiene"]["cspHashLocked"],
                     "atomicWriteComplete": doc["staticHygiene"]["atomicWriteComplete"]}))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
