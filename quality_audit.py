#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read-only quality audit for the standalone Redpacket Bangbang plugin.

Principles:
  * Never mutates any ledger, never crawls, never fabricates data.
  * Never relaxes any honest-boundary gate; qualityScoreIsGate is always False.
  * Audits hash chains, gate consistency across contract/manifest/runtime,
    data quality of user-imported leaderboards, and offline static hygiene.
"""
import datetime
import hashlib
import json
import os
import re

import industry_top100 as IND
import vendor_channels as VENDOR
import ai_vendor_revenue as REVENUE
import three_leaderboards as LB

HERE = os.path.dirname(os.path.abspath(__file__))
TZ8 = datetime.timezone(datetime.timedelta(hours=8))
SCHEMA = "redpacket-bangbang/quality-audit/1"
FRESH_DAYS = 365
MAX_OUTLIER_RATIO = 1000.0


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


def _parse_as_of(value):
    if not value:
        return None
    text = str(value).strip()[:10]
    try:
        d = datetime.date.fromisoformat(text)
    except ValueError:
        return None
    return (datetime.datetime.now(TZ8).date() - d).days


def _chain_snapshot(core=None, attestation=None, signals=None):
    items = []
    pairs = [
        ("industry_top100", IND.STORE),
        ("vendor_channels", VENDOR),
        ("ai_vendor_revenue", REVENUE),
    ] + [("leaderboard_" + bid, LB.STORES[bid]) for bid in LB.BOARD_SPECS]
    for name, obj in pairs:
        if hasattr(obj, "events"):
            length = len(obj.events)
        elif hasattr(obj, "imports"):
            length = len(obj.imports)
        else:
            length = len(obj.load_store().get("events", []))
        items.append({"source": name, "length": length, "integrityVerified": obj.verify_chain()})
    if attestation is not None:
        items.append({"source": "runtime_attestation",
                      "length": len(attestation.records),
                      "integrityVerified": attestation.verify_chain()})
    if signals is not None:
        items.append({"source": "runtime_rank_signal",
                      "length": len(signals.events),
                      "integrityVerified": signals.verify_chain()})
    return items


def _board_quality(rep, warnings):
    rows = rep.get("ranking") or []
    bid = rep.get("boardId")
    if not rows:
        return {"boardId": bid, "rows": 0, "qualityScore": None, "noRowsYet": True}
    n = len(rows)
    with_source = sum(1 for r in rows if r.get("source"))
    with_asof = sum(1 for r in rows if r.get("asOf"))
    selected = (rep.get("selection") or {}).get("industryCode")
    industry_rows = [r for r in rows if r.get("industry")]
    mismatches = [r for r in industry_rows if selected and r.get("industry") != selected]
    ages = [_parse_as_of(r.get("asOf")) for r in rows]
    parsed_ages = [a for a in ages if a is not None]
    stale = [a for a in parsed_ages if a > FRESH_DAYS]
    score_field = rep.get("scoreField") or "score"
    values = [float(r.get(score_field) or 0) for r in rows]
    descending = all(values[i] >= values[i + 1] for i in range(len(values) - 1))
    distinct = len(set(values)) == n

    consistency = (1.0 - len(mismatches) / float(len(industry_rows))) if industry_rows else 1.0
    freshness = (sum(1.0 if a <= FRESH_DAYS else max(0.0, 1.0 - (a - FRESH_DAYS) / float(FRESH_DAYS))
                     for a in parsed_ages) + 0.5 * (len(ages) - len(parsed_ages))) / float(n)
    quality = round(30.0 * with_source / n + 20.0 * with_asof / n
                    + 20.0 * consistency + 15.0 * min(1.0, freshness)
                    + 15.0 * (1.0 if descending else 0.0), 1)

    if mismatches:
        warnings.append({"boardId": bid, "level": "info",
                         "message": "%d 行内 industry 与所选行业 %s 不一致，仅提示不改写" % (len(mismatches), selected)})
    if len(parsed_ages) < n:
        warnings.append({"boardId": bid, "level": "info",
                         "message": "%d 行 asOf 非 YYYY-MM-DD 日期，无法判定新鲜度" % (n - len(parsed_ages))})
    if stale:
        warnings.append({"boardId": bid, "level": "info",
                         "message": "%d 行 asOf 早于 %d 天，建议用户复核时点" % (len(stale), FRESH_DAYS)})
    if not descending:
        warnings.append({"boardId": bid, "level": "warning", "message": "排序非降序，请用户复核导入数据"})
    if len(values) >= 4 and min(values) > 0 and (max(values) / min(values)) > MAX_OUTLIER_RATIO:
        warnings.append({"boardId": bid, "level": "info",
                         "message": "分值跨度超过 %gx，请用户复核单位或货币口径" % MAX_OUTLIER_RATIO})
    if not distinct:
        warnings.append({"boardId": bid, "level": "info", "message": "存在相同分值，按名称字典序决胜"})
    if with_source / float(n) < 0.8:
        warnings.append({"boardId": bid, "level": "info",
                         "message": "来源证据密度低于 80%，建议用户复核来源留痕（仅提示不改写）"})

    return {
        "boardId": bid, "rows": n, "qualityScore": quality, "noRowsYet": False,
        "evidenceDensity": {
            "sourceCompleteness": round(with_source / float(n), 4),
            "asOfCompleteness": round(with_asof / float(n), 4),
            "sourcePer1kRows": round(with_source / float(n) * 1000, 1),
            "notice": "证据密度仅用于用户自查，不是排序键、不解锁门禁",
        },
        "sourceCompleteness": round(with_source / float(n), 4),
        "asOfCompleteness": round(with_asof / float(n), 4),
        "industryConsistency": round(consistency, 4),
        "industryMismatches": len(mismatches),
        "staleRows": len(stale),
        "sortDescending": descending,
        "sortKey": score_field,
    }


def _static_hygiene():
    dashboard = os.path.join(HERE, "dashboard.html")
    html = open(dashboard, "r", encoding="utf-8").read() if os.path.exists(dashboard) else ""
    ext_refs = re.findall(r"(?:src|href)\s*=\s*[\"']https?://[^\"']+", html)
    ext_fetches = re.findall(r"fetch\(\s*[\"']https?://", html)
    outbound_calls = []
    non_atomic = []
    unsafe_inline = []
    for fname in sorted(os.listdir(HERE)):
        if fname.endswith(".html"):
            for line in open(os.path.join(HERE, fname), "r", encoding="utf-8"):
                if "'unsafe-inline'" in line and any(
                        k in line for k in ("Content-Security-Policy", "script-src", "style-src")):
                    unsafe_inline.append(fname)
                    break
        elif fname.endswith(".py"):
            text = open(os.path.join(HERE, fname), "r", encoding="utf-8").read()
            if re.search(r"urllib\.request\.urlopen\s*\(", text):
                outbound_calls.append(fname)
            if fname != "quality_audit.py":
                for lineno, line in enumerate(text.splitlines(), 1):
                    if (re.search(r'(?<![\w.])open\([^)]*["\']w["\']', line)
                            and not re.search(r'(tarfile|gzip|zipfile|io)\.open\s*\(', line)
                            and "tmp" not in line):
                        non_atomic.append("%s:%d" % (fname, lineno))
    return {"externalSrcHref": len(ext_refs), "externalFetch": len(ext_fetches),
            "directUrlopenModules": outbound_calls,
            "unsafeInlineHtml": unsafe_inline, "nonAtomicWrites": non_atomic}


def audit(core=None, attestation=None, signals=None, write_report=False):
    """Run a full read-only quality audit; return a self-contained report."""
    checks = []
    warnings = []
    chains = _chain_snapshot(core=core, attestation=attestation, signals=signals)
    _check(checks, "chains_integrity", "全部哈希链完整性",
           all(c["integrityVerified"] for c in chains),
           "%d/%d 条链通过" % (sum(1 for c in chains if c["integrityVerified"]), len(chains)))

    contract_path = os.path.join(HERE, "contract.json")
    manifest_path = os.path.join(HERE, "plugin.json")
    contract = json.load(open(contract_path, "r", encoding="utf-8")) if os.path.exists(contract_path) else {}
    manifest = json.load(open(manifest_path, "r", encoding="utf-8")) if os.path.exists(manifest_path) else {}
    runtime_gates = getattr(core, "HONEST_GATES", {}) if core is not None else {}
    cg = contract.get("honestBoundary", {}).get("gates", {})
    mg = manifest.get("honestBoundary", {}).get("gates", {})
    _check(checks, "gate_consistency", "契约 / 清单 / 运行时门禁一致",
           bool(cg) and cg == mg == runtime_gates,
           "三处门禁%s一致" % ("完全" if cg == mg == runtime_gates else "不一致"))
    boundary_ok = (runtime_gates.get("productionReadinessGate") == "blocked"
                   and runtime_gates.get("publicLaunchAllowed") is False
                   and runtime_gates.get("productionCollectionEnabled") is False
                   and runtime_gates.get("realVendorPayoutReceiptsNow") == 0
                   and runtime_gates.get("assistantRevenueGenerated") == 0
                   and runtime_gates.get("loopbackOnly") is True)
    _check(checks, "boundary_unrelaxed", "诚实边界门禁未放宽", boundary_ok)

    lb = LB.report()
    exact_names = [lb["boards"][bid]["titleZh"] for bid in LB.MAIN_BOARD_IDS] == [
        "全球Top100", "国内Top100", "资讯Top100"]
    _check(checks, "exact_main_names", "三主榜精确命名", exact_names)
    _check(checks, "main_user_selected_industry", "三主榜均由用户选择行业",
           lb.get("userSelectedIndustryForAllMainBoards") is True
           and all(lb["boards"][bid]["dimensionKey"] == "industryCode" for bid in LB.MAIN_BOARD_IDS))
    reserves = [b for b in lb["boards"].values() if b["reserved"]]
    _check(checks, "reserve_state_valid", "3 个备用榜槽位状态合法（未激活惰性 / 已授权激活）",
           lb.get("reserveSlotCount") == 3
           and all((b["state"] == "reserved_pending_owner" and b["rowCount"] == 0)
                   or (b["state"] == "owner_activated_local"
                       and b["gates"]["ownerActivatedOnly"])
                   for b in reserves))
    _check(checks, "board_isolation", "六榜隔离、URL 不外联、不发排行字节",
           lb["isolation"]["noCrossBoardRowMixing"]
           and lb["isolation"]["urlFieldsNeverFetched"]
           and lb["isolation"]["emitsRankBytes"] == 0
           and lb["isolation"]["honestBoundaryGatesUnmodified"])

    hygiene = _static_hygiene()
    _check(checks, "static_hygiene", "离线看板无外链、CSP 哈希锁定且账本原子写",
           hygiene["externalSrcHref"] == 0 and hygiene["externalFetch"] == 0
           and not hygiene["directUrlopenModules"]
           and not hygiene["unsafeInlineHtml"] and not hygiene["nonAtomicWrites"],
           json.dumps(hygiene, ensure_ascii=False))

    qr_ok = VENDOR.verify_qr(VENDOR.viewer_url(8770, "qr_code"))["ok"]
    _check(checks, "qr_structure", "本机观看二维码结构有效", qr_ok)

    data_quality = [_board_quality(rep, warnings) for rep in lb["boards"].values()]
    ind_rep = IND.STORE.report()
    data_quality.append(_board_quality(dict(ind_rep, boardId="industry_top100"), warnings))
    scored = [d["qualityScore"] for d in data_quality if d["qualityScore"] is not None]
    quality_score = round(sum(scored) / float(len(scored)), 1) if scored else None

    failed_checks = [c["id"] for c in checks if not c["ok"]]
    payload = {
        "schema": SCHEMA,
        "at": now(),
        "qualityScore": quality_score,
        "qualityScoreIsGate": False,
        "qualityScoreNotice": ("质量分仅用于用户自查数据完整度与一致性，不是排序键、不解锁任何门禁、不代表到账或收益证明；"
                               "尚无用户导入数据时质量分为 null，不虚构满分。"),
        "summary": {
            "checksTotal": len(checks),
            "checksPassed": len(checks) - len(failed_checks),
            "checksFailed": len(failed_checks),
            "failedIds": failed_checks,
            "warningCount": len(warnings),
            "chainsChecked": len(chains),
            "chainsIntact": sum(1 for c in chains if c["integrityVerified"]),
            "boardsWithRows": len(scored),
        },
        "checks": checks,
        "chains": chains,
        "dataQuality": data_quality,
        "warnings": warnings,
        "staticHygiene": hygiene,
        "gates": runtime_gates,
    }
    payload["rootSha256"] = sha_hex(jdump(payload))
    if write_report:
        target = os.path.join(HERE, "quality_audit.json")
        __import__("durable_io").atomic_write_text(target, jdump(payload) + "\n")
    return payload


if __name__ == "__main__":
    import pprint
    import redpacket_bangbang as CORE
    # Delegate to the authoritative CLI audit so standalone invocation covers the
    # same 11 hash chains, live gates and honest boundary as --audit / HTTP.
    pprint.pprint(CORE.AUDIT.audit(
        core=CORE,
        attestation=CORE.TriAttestationStore(),
        signals=CORE.RankSignalStore(),
        write_report=True))
