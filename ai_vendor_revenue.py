#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Complementary revenue channels for AI-model-vendor users (owner-configured).

Directive (2026-12-29 13:57 +08:00):
  "为AI大模型厂商用户实现意外创收"

Meaning & honest boundary:
  * "意外创收" is implemented as OPTIONAL, owner-configured value-added /
    monetization channels available to users who are AI model vendors. The
    assistant NEVER fabricates revenue, NEVER promises earnings, NEVER collects
    or settles funds, NEVER performs external commercial actions, and NEVER
    relaxes any existing gate (productionReadinessGate=blocked,
    publicLaunchAllowed=false, realVendorPayoutReceiptsNow=0).
  * Revenue records are written ONLY when the user explicitly confirms them
    ("userConfirmed=true" + source + asOf); default confirmed revenue is 0.
  * All channels are isolated from the redpacket ranking: no 0x31/0x32/0x33
    bytes, no attestation-as-settlement claim, no objective TOP100 mutation.
  * Every configuration and revenue record is appended to a SHA-256 hash chain
    in ai_vendor_revenue.json for auditability.
"""
import datetime
import hashlib
import json
import os
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REVENUE_FILE = os.path.join(HERE, "ai_vendor_revenue.json")
TZ8 = datetime.timezone(datetime.timedelta(hours=8))
REPORT_ENDPOINT = "/api/bangbang/revenue/report"
CONFIGURE_ENDPOINT = "/api/bangbang/revenue/configure"
RECORD_ENDPOINT = "/api/bangbang/revenue/record"
EXPORT_ENDPOINT = "/api/bangbang/revenue/export"

FORBIDDEN_FIELDS = (
    "salt", "saltHex", "saltBytes", "account", "accountText", "qrImage",
    "qrBase64", "qrData", "qrFile", "screenshot", "rankByte", "rankBytes",
    "signalByte", "payoutReceipt", "vendorPayoutReceipt", "plaintextPii",
    "collectPayment", "paymentGateway", "bankAccount", "guaranteedRevenue",
    "assistantGenerated", "autoExternalCall",
)

CHANNELS = [
    {
        "id": "sponsor_slot", "kind": "local", "scope": "官网后台 / 看板品牌位",
        "labelZh": "厂商品牌与赞助展示位", "labelEn": "Vendor Brand & Sponsor Slot",
        "noteZh": "用户自主填写厂商名称、文案与来源；仅本机只读呈现，不自动外链加载，不构成到账或效果承诺。",
        "noteEn": "Owner-supplied vendor name, copy and source; local read-only rendering only, no auto external loading or performance claim.",
    },
    {
        "id": "insight_export", "kind": "local", "scope": "T0 聚合洞察导出",
        "labelZh": "T0 只读聚合洞察报告导出", "labelEn": "T0 Read-Only Aggregate Insight Export",
        "noteZh": "用户自主导出三通道互证与字节统计的聚合快照（带时点与哈希），自行定价分发；程序不代收款。",
        "noteEn": "Owner exports timestamped aggregate attestation/byte snapshots and distributes at their own pricing; program never collects funds.",
    },
    {
        "id": "plugin_marketplace", "kind": "local", "scope": "声明式插件卡片生态",
        "labelZh": "增值插件卡片上架展示", "labelEn": "Value-Added Plugin Card Listing",
        "noteZh": "复用本地插件宿主，用户可上架自有声明式卡片；零第三方代码执行、零外联权限，不放宽门禁。",
        "noteEn": "Reuses local plugin host for owner's declarative cards; no third-party code execution or outbound network, no gate relaxation.",
    },
    {
        "id": "tiered_viewer_access", "kind": "external", "scope": "分级观看授权",
        "labelZh": "厂商分级只读观看授权", "labelEn": "Tiered Vendor Read-Only Access",
        "noteZh": "限时令牌 + 白名单 + 水印方案留痕；门禁放行前仅预留，不签发公网访问权。",
        "noteEn": "Expiring token + allowlist + watermark plan recorded only; no public access issued before gate release.",
    },
    {
        "id": "industry_top100_report", "kind": "local", "scope": "自选行业 TOP100 报告",
        "labelZh": "自选行业全球全产业链 TOP100 报告服务", "labelEn": "User-Selected Industry Global TOP100 Report",
        "noteZh": "用户自选行业并自主导入带 source/asOf 的市值估值数据，形成可交付只读报告；助手不代抓不伪造。",
        "noteEn": "Owner selects industry and imports sourced/as-of valuations into a deliverable read-only report; assistant never fetches or fabricates.",
    },
    {
        "id": "ai_model_benchmark", "kind": "local", "scope": "AI 大模型选型对照",
        "labelZh": "AI 大模型厂商选型/评测对照专区", "labelEn": "AI Model Vendor Comparison & Benchmark Pane",
        "noteZh": "用户自主导入公开评测、价格与算力口径（带来源与时点），与红包霸榜和客观 TOP100 严格隔离。",
        "noteEn": "Owner imports sourced public benchmarks, pricing and compute scope; strictly isolated from redpacket ranking and objective TOP100.",
    },
]

RECOMMENDATIONS = [
    {
        "id": "no_fake_revenue",
        "zh": "不预设或虚构任何创收数字；本程序仅提供通道与留痕，真实收入必须由用户另行确认并记账（默认 0）。",
        "en": "Never prefill or fabricate revenue figures; the program only provides channels and audit records, confirmed revenue is user-entered (default 0).",
    },
    {
        "id": "no_fund_custody",
        "zh": "程序不接支付网关、不代收代付、不触碰资金账户；商务合同、开票与收款由厂商用户自行完成。",
        "en": "No payment gateway, fund custody or settlement; contracts, invoicing and collection remain entirely with the vendor user.",
    },
    {
        "id": "keep_gates_intact",
        "zh": "创收通道不改变 productionReadinessGate=blocked 与 publicLaunchAllowed=false；门禁放行前只做本机展示与留痕。",
        "en": "Monetization channels do not change productionReadinessGate=blocked or publicLaunchAllowed=false; local display and audit only before release.",
    },
    {
        "id": "separate_from_redpacket",
        "zh": "创收、赞助与选型数据不得作为 1/2/3 字节信号、不得影响红包霸榜或客观 TOP100、不得被表述为到账证明。",
        "en": "Revenue, sponsorship and benchmark data never become 1/2/3 rank bytes, never affect redpacket/objective TOP100, and are never settlement proof.",
    },
    {
        "id": "sourced_deliverables",
        "zh": "对外交付的洞察报告与行业 TOP100 必须带 source、asOf、currency、valuationBasis，避免误导性商业宣传。",
        "en": "Externally delivered insight reports and TOP100 must carry source, asOf, currency and valuationBasis to avoid misleading claims.",
    },
    {
        "id": "expiring_access_audit",
        "zh": "对外授权采用限时只读令牌 + 厂商白名单 + 水印，并对每次配置与导出写入哈希链便于追溯。",
        "en": "Use expiring read-only tokens, vendor allowlists and watermarks; hash-chain every config and export for traceability.",
    },
]

_LOCK = threading.Lock()


def _now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def _jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _empty_store():
    return {
        "artifact": "redpacket_bangbang_ai_vendor_revenue",
        "schema": "redpacket-bangbang/ai-vendor-revenue/1",
        "channels": {}, "records": [], "events": [], "head": "0" * 64,
    }


def load_store():
    if not os.path.exists(REVENUE_FILE):
        return _empty_store()
    with open(REVENUE_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_store(store):
    tmp = REVENUE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_jdump(store) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, REVENUE_FILE)


def _append_event(store, event):
    event["seq"] = len(store["events"]) + 1
    event["at"] = _now()
    event["prev"] = store["head"]
    event["hash"] = _sha(_jdump({k: v for k, v in event.items() if k != "hash"}).encode("utf-8"))
    store["events"].append(event)
    store["head"] = event["hash"]


def verify_chain(store=None):
    store = store or load_store()
    prev = "0" * 64
    for ev in store.get("events", []):
        if ev.get("prev") != prev:
            return False
        expected = _sha(_jdump({k: v for k, v in ev.items() if k != "hash"}).encode("utf-8"))
        if ev.get("hash") != expected:
            return False
        prev = expected
    return prev == store.get("head", "0" * 64)


def configure(body, gates=None):
    """Owner-authorized channel configuration; external channels stay reserved."""
    if not isinstance(body, dict):
        raise ValueError("payload must be an object")
    forbidden = [k for k in body if k in FORBIDDEN_FIELDS]
    if forbidden:
        raise ValueError("forbidden fields: " + ",".join(sorted(forbidden)))
    cid = body.get("channelId")
    specs = {c["id"]: c for c in CHANNELS}
    if cid not in specs:
        raise ValueError("unknown revenue channel id")
    if body.get("ownerAuthorized") is not True:
        raise ValueError("ownerAuthorized must be true")
    spec = specs[cid]
    requested = body.get("enabled", True)
    if not isinstance(requested, bool):
        raise ValueError("enabled must be boolean")
    gates = gates or {}
    gate_blocked = (gates.get("productionReadinessGate", "blocked") != "released"
                    or not gates.get("publicLaunchAllowed", False))
    if spec["kind"] == "external" and gate_blocked:
        state, effective = "reserved_pending_gate", False
        gate_reason = "productionReadinessGate=blocked, publicLaunchAllowed=false; external access withheld"
    else:
        state = "owner_enabled_local" if requested else "disabled_by_owner"
        effective = bool(requested)
        gate_reason = None
    entry = {
        "channelId": cid, "labelZh": str(body.get("labelZh") or spec["labelZh"])[:80],
        "labelEn": str(body.get("labelEn") or spec["labelEn"])[:120],
        "displayUrl": str(body.get("displayUrl") or "")[:300],
        "source": str(body.get("source") or "")[:160],
        "enabled": requested, "effective": effective, "state": state,
        "gateReason": gate_reason, "ownerAuthorized": True, "configuredAt": _now(),
    }
    with _LOCK:
        store = load_store()
        store["channels"][cid] = entry
        _append_event(store, {"type": "channel_configure", "channelId": cid,
                              "requestedEnabled": requested, "effective": effective,
                              "state": state, "ownerAuthorized": True,
                              "gateReason": gate_reason})
        save_store(store)
    return dict(entry, ok=True)


def record_revenue(body):
    """Append a user-confirmed revenue record; never generated by the assistant."""
    if not isinstance(body, dict):
        raise ValueError("payload must be an object")
    forbidden = [k for k in body if k in FORBIDDEN_FIELDS]
    if forbidden:
        raise ValueError("forbidden fields: " + ",".join(sorted(forbidden)))
    if body.get("userConfirmed") is not True:
        raise ValueError("userConfirmed must be true")
    source = str(body.get("source") or "").strip()
    as_of = str(body.get("asOf") or "").strip()
    cid = body.get("channelId")
    if cid not in {c["id"] for c in CHANNELS}:
        raise ValueError("unknown revenue channel id")
    if not source or not as_of:
        raise ValueError("source and asOf are required")
    amount = body.get("amount")
    if not isinstance(amount, (int, float)) or isinstance(amount, bool) or amount < 0:
        raise ValueError("amount must be a non-negative number")
    currency = str(body.get("currency") or "CNY").strip()[:16]
    rec = {
        "channelId": cid, "source": source[:160], "asOf": as_of[:40],
        "amount": float(amount), "currency": currency,
        "note": str(body.get("note") or "")[:300], "userConfirmed": True,
        "at": _now(),
    }
    with _LOCK:
        store = load_store()
        store["records"].append(rec)
        _append_event(store, {"type": "revenue_record", "channelId": cid,
                              "source": rec["source"], "asOf": rec["asOf"],
                              "amount": rec["amount"], "currency": rec["currency"],
                              "userConfirmed": True})
        save_store(store)
    return dict(rec, ok=True)


def report(gates=None):
    store = load_store()
    ch_map = store.get("channels", {})
    channels = []
    for spec in CHANNELS:
        ov = ch_map.get(spec["id"])
        if ov:
            state, effective = ov["state"], ov["effective"]
            label_zh, label_en = ov["labelZh"], ov["labelEn"]
            source, display_url, note = ov["source"], ov["displayUrl"], ov["gateReason"] or spec["noteZh"]
            note_en = ov["gateReason"] or spec["noteEn"]
        else:
            state = "reserved_pending_gate" if spec["kind"] == "external" else "available_owner_config"
            effective = False
            label_zh, label_en = spec["labelZh"], spec["labelEn"]
            source, display_url = "", ""
            note, note_en = spec["noteZh"], spec["noteEn"]
        channels.append(dict(spec, state=state, effective=effective,
                             labelZh=label_zh, labelEn=label_en, source=source,
                             displayUrl=display_url, noteZh=note, noteEn=note_en,
                             readOnly=True, requiresOwnerAuthorization=True))
    records = store.get("records", [])
    confirmed_total = sum(float(r["amount"]) for r in records)
    return {
        "artifact": "redpacket_bangbang_ai_vendor_revenue",
        "schema": "redpacket-bangbang/ai-vendor-revenue/1",
        "endpoints": {"report": REPORT_ENDPOINT, "configure": CONFIGURE_ENDPOINT,
                      "record": RECORD_ENDPOINT, "export": EXPORT_ENDPOINT},
        "channels": channels,
        "ledger": {
            "userConfirmedEntries": len(records),
            "userConfirmedTotal": confirmed_total,
            "currency": "CNY/USD mixed per record; no auto FX conversion",
            "assistantRevenueGenerated": 0,
            "realVendorPayoutReceiptsNow": 0,
            "records": records[-12:],
        },
        "auditChain": {
            "length": len(store.get("events", [])),
            "integrityVerified": verify_chain(store),
            "head": store.get("head"),
            "recent": store.get("events", [])[-8:],
        },
        "recommendations": RECOMMENDATIONS,
        "gates": {
            "aiVendorRevenueChannelsReserved": True,
            "revenueClaimsUserConfirmedOnly": True,
            "assistantRevenueGenerated": 0,
            "paymentCollectionDelegated": False,
            "revenueAffectsRedpacketRanking": False,
            "externalRevenueActions": 0,
            "productionReadinessGate": (gates or {}).get("productionReadinessGate", "blocked"),
            "publicLaunchAllowed": (gates or {}).get("publicLaunchAllowed", False),
        },
    }


def export_report(core):
    """Owner-exportable read-only aggregate package with provenance and hash."""
    att = core.TriAttestationStore().report()
    sig = core.RankSignalStore().dashboard()
    ind = core.IND.STORE.report()
    doc = {
        "artifact": "redpacket_bangbang_ai_vendor_revenue_export",
        "exportedAt": _now(),
        "readOnly": True,
        "t0Snapshot": {
            "attestationOverview": att["overview"],
            "rankSignalOverview": {
                "totalSignals": sig["totalSignals"],
                "signalCounts": sig["signalCounts"],
                "hourlySlots": sig["hourlySlots"],
                "chainIntegrityVerified": sig["chainIntegrityVerified"],
            },
            "boundary": "T0 read-only snapshot; not settlement proof, not ranking key",
        },
        "industryTop100": {
            "provenance": ind["provenance"],
            "rowCount": ind["rowCount"],
            "ranking": ind["ranking"][:100],
            "isolatedFromRedpacket": True,
        },
        "revenueReport": report(core.HONEST_GATES),
        "honestBoundary": core.HONEST_GATES,
    }
    doc["exportRootSha256"] = _sha(_jdump({k: v for k, v in doc.items() if k != "exportRootSha256"}).encode("utf-8"))
    return doc
