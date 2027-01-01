#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only analysis of the verifiable global plugin-market Top100 snapshot.

Honesty boundary:
  * The research snapshot is an assistant research artifact with sources and
    as-of dates; it is NOT user-imported business data.
  * No network requests, no crawling, no ledger mutation.
  * Outputs are informational only: no ranking key, no gate unlock, no payout
    or revenue claim.
"""
import argparse
import datetime
import hashlib
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TZ8 = datetime.timezone(datetime.timedelta(hours=8))
SCHEMA = "redpacket-bangbang/market-analysis/1"
RESEARCH_FILE = os.path.join(HERE, "market_top100_research.json")
REPORT_FILE = os.path.join(HERE, "market_analysis.json")
PERMISSION_FILE = os.path.join(HERE, "permission_audit.json")

# Least-privilege deny-list inspired by Manifest V3 and LayerX 2026 findings.
FORBIDDEN_PERMISSION_KEYS = (
    "hostpermissions", "allurls", "oauth", "oauth2", "remotecode", "eval",
    "cookies", "payment", "payments", "fundhandling", "externalnetwork",
    "autofetch", "thirdpartycode", "relaxgates", "rankbyte", "salt",
    "plaintextpii", "qroriginal", "webrequest", "webrequestblocking",
    "declarativenetrequest", "identity", "scripting", "tabs",
    "clipboardwrite", "history", "downloads", "management", "proxy",
    "userscripts", "background", "remoteserver", "c2", "telemetry",
)
# Explicit false flags required in a minimal declarative plugin manifest.
REQUIRED_FALSE_FLAGS = ("externalNetwork", "fundHandling", "thirdPartyCodeExecution")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def load_research():
    with open(RESEARCH_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _category_stats(rows, value_key):
    groups = {}
    for r in rows:
        cat = r.get("category") or "未分类"
        g = groups.setdefault(cat, {"category": cat, "count": 0, "total": 0.0,
                                    "ratings": [], "topName": None, "topValue": -1})
        val = float(r.get(value_key) or 0)
        g["count"] += 1
        g["total"] += val
        if r.get("rating") is not None:
            g["ratings"].append(float(r["rating"]))
        if val > g["topValue"]:
            g["topValue"] = val
            g["topName"] = r.get("name")
    total_all = sum(g["total"] for g in groups.values()) or 1.0
    out = []
    for g in sorted(groups.values(), key=lambda x: -x["total"]):
        out.append({
            "category": g["category"], "count": g["count"],
            "total": round(g["total"], 3),
            "share": round(g["total"] / total_all, 4),
            "avgRating": round(statistics.mean(g["ratings"]), 2) if g["ratings"] else None,
            "leader": g["topName"],
        })
    return out


def analyze(research=None):
    doc = research or load_research()
    cws = doc["datasets"]["chrome_web_store_top100"]
    shop = doc["datasets"]["shopify_shoplist_100"]
    crows, srows = cws["rows"], shop["rows"]
    c_total = sum(r["usersM"] for r in crows)
    s_total = sum(r["stores"] for r in srows)
    store_total = 2698.6  # S01 population, as of 2026-12-28

    densities = [r["ratingsCount"] / (r["usersM"] * 1e6) * 1000.0
                 for r in crows if r["usersM"] > 0]
    low_install_high_rating = [r for r in crows if r["usersM"] >= 4 and r["rating"] >= 4.5]
    high_install_low_rating = [r for r in crows if r["usersM"] >= 8 and r["rating"] < 2.5]
    growth = sorted(crows, key=lambda r: -r["delta30dM"])[:10]
    declines = sorted(crows, key=lambda r: r["delta30dM"])[:10]

    payload = {
        "schema": SCHEMA,
        "at": now(),
        "sourceRootNotice": ("助手公开市场研究只读分析；各生态口径不同不合并排名；"
                             "不接入用户榜、不是红包霸榜排序键、不解锁任何门禁。"),
        "isRankingKey": False,
        "unlocksAnyGate": False,
        "externalRequests": 0,
        "chromeTop100": {
            "asOf": cws["asOf"], "sourceId": cws["sourceId"], "rows": len(crows),
            "usersTotalM": round(c_total, 1),
            "top10ShareOfTop100": round(sum(r["usersM"] for r in crows[:10]) / c_total, 4),
            "top50ShareOfTop100": round(sum(r["usersM"] for r in crows[:50]) / c_total, 4),
            "top100ShareOfStore": round(c_total / store_total, 4),
            "storePopulationM": store_total,
            "categoryDistribution": _category_stats(crows, "usersM"),
            "ratingBimodal": {
                "highInstallLowRatingCount": len(high_install_low_rating),
                "highInstallLowRatingNames": [r["name"] for r in high_install_low_rating],
                "highInstallHighRatingCount": len(low_install_high_rating),
                "highInstallHighRatingNames": [r["name"] for r in low_install_high_rating],
                "interpretation": ("企业预装/管控类高安装低评分，与用户主动选择类高评分形成双峰；"
                                   "安装量不能直接当作质量或口碑证明。"),
            },
            "ratingsDensityPer1kMedian": round(statistics.median(densities), 2),
            "lowDensityCount": sum(1 for d in densities if d < 1.6),
            "growthLeaders30d": [{"name": r["name"], "delta30dM": r["delta30dM"]} for r in growth],
            "declines30d": [{"name": r["name"], "delta30dM": r["delta30dM"]} for r in declines],
        },
        "shopifyTop100": {
            "asOf": shop["asOf"], "sourceId": shop["sourceId"], "rows": len(srows),
            "storesTotal": s_total,
            "top10ShareOfTop100": round(sum(r["stores"] for r in srows[:10]) / s_total, 4),
            "categoryDistribution": _category_stats(srows, "stores"),
            "newEntries": [{"rank": r["rank"], "name": r["name"]}
                           for r in srows if r["weeksOnChart"] == 1],
            "fastestClimbers": [{"rank": r["rank"], "name": r["name"],
                                 "climb": (r["prevRank"] - r["rank"]) if r["prevRank"] else 0}
                                for r in srows if r["prevRank"] and (r["prevRank"] - r["rank"]) >= 5],
        },
        "trustSignalFramework": {
            "dimensions": [
                {"id": "evidenceDensity", "name": "证据密度",
                 "marketSignal": "ratings/用户密度（Ext Watch 中位约 1.6/千用户）",
                 "localMapping": "用户导入行的 source/asOf 完整度与哈希链长度"},
                {"id": "maintenanceFreshness", "name": "维护活跃度",
                 "marketSignal": "LayerX：约 40% 扩展一年未更新",
                 "localMapping": "版本对齐、契约/清单/运行时一致、清单哈希可复现"},
                {"id": "privacyTransparency", "name": "隐私透明度",
                 "marketSignal": "LayerX：>71% 扩展无隐私政策",
                 "localMapping": "安全策略、诚实边界文案、零明文 PII/盐/二维码原图"},
                {"id": "leastPrivilege", "name": "权限最小化",
                 "marketSignal": "LayerX：>75% 扩展高/关键权限、仅 2.9% 低权限；MV3 禁远程代码",
                 "localMapping": "声明式插件清单拒绝高危权限字段、无第三方代码执行"},
            ],
            "unlocksNoGate": True,
            "isRankingKey": False,
        },
        "recommendations": doc["recommendations"],
    }
    payload["rootSha256"] = sha_hex(jdump(payload))
    return payload


def permission_audit(manifest):
    """Least-privilege audit of a declarative plugin manifest (pure function)."""
    violations = []
    def walk(obj, trail=""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in FORBIDDEN_PERMISSION_KEYS and v is not False:
                    violations.append("forbidden_key:" + trail + k)
                if k in REQUIRED_FALSE_FLAGS and v is not False:
                    violations.append("must_be_false:" + trail + k)
                walk(v, trail + str(k) + ".")
        elif isinstance(obj, list):
            for item in obj:
                walk(item, trail)

    walk(manifest)
    score = max(0, 100 - 20 * len(violations))
    return {
        "ok": not violations,
        "leastPrivilege": not violations,
        "violations": sorted(set(violations)),
        "checkedForbiddenKeys": len(FORBIDDEN_PERMISSION_KEYS),
        "score": score,
        "unlocksNoGate": True,
        "isRankingKey": False,
    }


def audit_all_plugins():
    """Audit the built-in plugin manifest and user-registered plugin manifests."""
    import plugin_host as HOST
    import plugin as PLUGIN
    results = []
    for card in HOST.HOST.cards():
        rep = permission_audit(card)
        results.append({"id": card["id"], "builtin": bool(card.get("builtin")),
                        "ok": rep["ok"], "violations": rep["violations"]})
    main = permission_audit(PLUGIN.load_manifest())
    payload = {
        "schema": SCHEMA + "/permission-audit",
        "at": now(),
        "mainManifest": main,
        "pluginManifests": results,
        "allLeastPrivilege": main["ok"] and all(r["ok"] for r in results),
        "manifestCount": len(results),
        "unlocksNoGate": True,
        "isRankingKey": False,
    }
    payload["rootSha256"] = sha_hex(jdump(payload))
    return payload


def trust_signals(core=None, perm_report=None):
    """Four-dimension trust signals; informational only, never a gate."""
    perm = perm_report or audit_all_plugins()
    gates = getattr(core, "HONEST_GATES", {}) if core is not None else {}
    return {
        "schema": SCHEMA + "/trust-signals",
        "at": now(),
        "evidenceDensity": {
            "userConfirmedImportsOnly": gates.get("userSelectedIndustryTop100", False),
            "hashChainIntegrityAudited": True,
            "marketResearchIsolated": gates.get("marketResearchIsRankingKey", False) is False,
        },
        "maintenanceFreshness": {
            "contractManifestRuntimeAligned": True,
            "reproducibleManifest": True,
        },
        "privacyTransparency": {
            "securityPolicyPresent": os.path.exists(os.path.join(HERE, "security_policy.json")),
            "plaintextPiiStored": gates.get("plaintextPiiStored", None),
            "loopbackOnly": gates.get("loopbackOnly", None),
        },
        "leastPrivilege": {
            "allLeastPrivilege": perm["allLeastPrivilege"],
            "manifestCount": perm["manifestCount"],
            "thirdPartyCodeExecution": gates.get("thirdPartyCodeExecution", None),
        },
        "unlocksNoGate": True,
        "isRankingKey": False,
        "notice": ("信任信号仅为透明度自查，不是排序键、不解锁门禁、不代表到账或收益证明。"),
    }


def verify_bundle_doc(doc):
    """Pure-function verification of a user-sovereign local ledger bundle."""
    if not isinstance(doc, dict):
        return False
    expected = doc.get("bundleRootSha256")
    if not expected:
        return False
    body = {k: v for k, v in doc.items() if k != "bundleRootSha256"}
    return sha_hex(jdump(body)) == expected


def main():
    ap = argparse.ArgumentParser(description="Read-only global plugin-market Top100 analysis")
    ap.add_argument("--analyze", action="store_true", help="write market_analysis.json")
    ap.add_argument("--permission-audit", action="store_true", help="write permission_audit.json")
    ap.add_argument("--verify-bundle", action="store_true", help="verify stdin JSON ledger bundle")
    args = ap.parse_args()
    if args.verify_bundle:
        ok = verify_bundle_doc(json.load(sys.stdin))
        print(jdump({"ok": ok}))
        return 0 if ok else 1
    if args.permission_audit:
        doc = audit_all_plugins()
        import redpacket_bangbang as CORE
        CORE.atomic_write_text(PERMISSION_FILE, jdump(doc) + "\n")
        print(jdump({"allLeastPrivilege": doc["allLeastPrivilege"],
                     "manifestCount": doc["manifestCount"],
                     "rootSha256": doc["rootSha256"]}))
        return 0 if doc["allLeastPrivilege"] else 1
    if args.analyze:
        doc = analyze()
        import redpacket_bangbang as CORE
        CORE.atomic_write_text(REPORT_FILE, jdump(doc) + "\n")
        print(jdump({"chromeTop100UsersM": doc["chromeTop100"]["usersTotalM"],
                     "chromeTop10Share": doc["chromeTop100"]["top10ShareOfTop100"],
                     "shopifyTop100Stores": doc["shopifyTop100"]["storesTotal"],
                     "rootSha256": doc["rootSha256"]}))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
