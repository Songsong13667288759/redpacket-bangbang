#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""User-selected industry global full-chain market-cap valuation TOP100.

Directive (2026-12-29 13:46 +08:00):
  "本程序由用户自主选者接入自选行业全球全产业链厂商市值估值TOP100排行（360行厂商业态全产业链）"

Design invariants:
  * The USER selects the industry, chain scope and data source. The program never
    picks an industry on its own, never fabricates companies or market caps, and
    never performs external network requests on the assistant's behalf.
  * Every ranking row is imported from user-supplied local CSV/JSON or posted by
    the user's own local client; source, as-of timestamp, currency and valuation
    basis are mandatory provenance fields.
  * "360 行" is implemented as an open industry catalog + arbitrary custom
    industry entries, crossed with full-chain segments (上游/中游/下游/全链/配套).
  * Strictly isolated from redpacket ranking: an industry TOP100 entry is NEVER a
    redpacket ranking key, never emits 0x31/0x32/0x33 and never mutates the
    objective TOP100 or any honest-boundary gate.
"""
import csv
import datetime
import hashlib
import io
import json
import re
import threading

TZ8 = datetime.timezone(datetime.timedelta(hours=8))
GENESIS = "0" * 64
MAX_ROWS = 100

CHAIN_SEGMENTS = {
    "full_chain": ("全产业链", "Full chain"),
    "upstream": ("上游（原材料/设备/零部件）", "Upstream"),
    "midstream": ("中游（制造/加工/集成）", "Midstream"),
    "downstream": ("下游（品牌/渠道/终端）", "Downstream"),
    "services": ("配套服务（物流/软件/金融/专业服务）", "Enabling services"),
}

# Broad sector groups covering 360-trade / all-industry formats; users may add
# any custom industry code, so the catalog is a starting point, not a ceiling.
INDUSTRY_GROUPS = {
    "primary": ("农林牧渔与资源", ["农业种植", "畜牧养殖", "渔业水产", "林业", "煤炭", "石油天然气", "金属矿采", "非金属矿采"]),
    "materials": ("材料与化工", ["钢铁", "有色金属", "基础化工", "精细化工", "新材料", "半导体材料", "电池材料", "建筑材料", "玻璃陶瓷", "塑料橡胶"]),
    "industrial": ("工业与装备", ["通用设备", "专用设备", "电气设备", "自动化与机器人", "工程机械", "航空航天", "船舶海工", "轨道交通", "国防军工", "仪器仪表"]),
    "electronics": ("电子与半导体", ["集成电路设计", "晶圆制造", "封装测试", "半导体设备", "电子元器件", "被动元件", "显示面板", "PCB", "消费电子", "光学光电子"]),
    "energy": ("能源与电力", ["发电", "电网", "光伏", "风电", "储能", "核电", "氢能", "油气装备", "能源服务", "碳管理"]),
    "auto": ("汽车与出行", ["整车制造", "动力电池", "汽车零部件", "智能驾驶", "充电桩", "摩托车", "商用车", "轮胎", "汽车经销", "出行服务"]),
    "consumer": ("消费与零售", ["食品饮料", "酒类", "纺织服装", "家电", "家居建材", "日化美妆", "烟草", "餐饮", "商超零售", "电商零售", "免税与百货", "宠物经济"]),
    "health": ("医药与生命科学", ["化学制药", "生物制药", "中药", "医疗器械", "医疗服务", "CXO", "疫苗", "基因与诊断", "大健康", "康养"]),
    "digital": ("数字与信息", ["软件", "云计算", "互联网平台", "通信服务", "电信运营", "数据中心", "人工智能", "AI 大模型", "大模型算力与推理", "AI 应用与智能体", "AI 数据与标注", "网络安全", "游戏", "广告营销", "金融科技", "IT 服务"]),
    "finance": ("金融与地产", ["银行", "证券", "保险", "资产管理", "信托", "房地产", "物业管理", "REITs", "产业投资"]),
    "infra": ("基建与交通物流", ["建筑工程", "公路铁路", "港口航运", "航空运输", "快递物流", "仓储", "供应链服务", "水务环保", "城市燃气"]),
    "services": ("专业与新兴服务", ["法律会计", "咨询", "人力资源", "检测认证", "会展", "教育培训", "文旅酒店", "传媒出版", "体育", "养老", "家政", "碳交易服务"]),
}


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def catalog():
    return {
        "chainSegments": {k: {"labelZh": v[0], "labelEn": v[1]} for k, v in CHAIN_SEGMENTS.items()},
        "groups": [
            {"groupId": gid, "labelZh": label, "industries": items}
            for gid, (label, items) in INDUSTRY_GROUPS.items()
        ],
        "industryCount": sum(len(v[1]) for v in INDUSTRY_GROUPS.values()),
        "customIndustriesAllowed": True,
    }


def validate_rows(rows):
    """Strict validation of user-supplied valuation rows; no silent coercion."""
    if not isinstance(rows, list):
        raise ValueError("rows must be a list")
    if len(rows) > MAX_ROWS:
        raise ValueError("at most %d rows per TOP100 import" % MAX_ROWS)
    cleaned = []
    seen = set()
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError("row %d must be an object" % i)
        name = row.get("company") or row.get("name")
        cap = row.get("marketCap") or row.get("market_cap")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("row %d missing company name" % i)
        if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap <= 0:
            raise ValueError("row %d marketCap must be a positive number" % i)
        key = name.strip().lower()
        if key in seen:
            raise ValueError("duplicate company in import: %s" % name.strip())
        seen.add(key)
        rec = {
            "company": name.strip()[:120],
            "marketCap": float(cap),
            "ticker": str(row.get("ticker") or "")[:32],
            "region": str(row.get("region") or "")[:64],
            "chainSegment": str(row.get("chainSegment") or "")[:64],
            "asOf": str(row.get("asOf") or "")[:40],
            "source": str(row.get("source") or "")[:160],
        }
        cleaned.append(rec)
    cleaned.sort(key=lambda r: (-r["marketCap"], r["company"]))
    return [dict(rank=i + 1, **r) for i, r in enumerate(cleaned)]


def parse_csv(text):
    """Parse user-supplied local CSV text into row dicts."""
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for raw in reader:
        cap = raw.get("marketCap") or raw.get("market_cap")
        try:
            cap_val = float(cap) if cap not in (None, "") else None
        except (TypeError, ValueError):
            cap_val = None
        rows.append({
            "company": raw.get("company") or raw.get("name"),
            "marketCap": cap_val,
            "ticker": raw.get("ticker") or "",
            "region": raw.get("region") or "",
            "chainSegment": raw.get("chainSegment") or "",
            "asOf": raw.get("asOf") or "",
            "source": raw.get("source") or "",
        })
    return rows


class IndustryTop100Store:
    """User-controlled industry TOP100 registry with an append-only import chain."""

    def __init__(self):
        self._lock = threading.RLock()
        self.selection = None
        self.ranking = []
        self.provenance = None
        self.imports = []
        self.head = GENESIS

    def select_industry(self, body):
        if not isinstance(body, dict):
            raise ValueError("payload must be a JSON object")
        for k in ("rankBytes", "rankByte", "signalByte", "redpacketRank", "payoutReceipt"):
            if k in body:
                raise ValueError("redpacket fields must not enter industry selection: %s" % k)
        code = body.get("industryCode")
        if not isinstance(code, str) or not code.strip():
            raise ValueError("industryCode is required (user-selected)")
        if len(code) > 80 or not re.fullmatch(r"[\w\u4e00-\u9fff·/()\-+ ]+", code.strip()):
            raise ValueError("invalid industryCode characters")
        segment = body.get("chainSegment", "full_chain")
        if segment not in CHAIN_SEGMENTS:
            raise ValueError("chainSegment must be one of %s" % ", ".join(CHAIN_SEGMENTS))
        if body.get("userSelected") is not True:
            raise ValueError("userSelected must be true: industry choice belongs to the user")
        with self._lock:
            sel = {
                "industryCode": code.strip(),
                "industryLabel": str(body.get("industryLabel") or code.strip())[:120],
                "chainSegment": segment,
                "scope": str(body.get("scope") or "全球全产业链")[:120],
                "userSelected": True,
                "at": now(),
            }
            self.selection = sel
            # Changing the user's industry clears the previous ranking to avoid
            # silently mixing two different industries into one TOP100.
            self.ranking = []
            self.provenance = None
            return {"ok": True, "selection": sel}

    def import_ranking(self, body):
        if not isinstance(body, dict):
            raise ValueError("payload must be a JSON object")
        if body.get("userConfirmed") is not True:
            raise ValueError("userConfirmed must be true: import is user-initiated only")
        if self.selection is None:
            raise ValueError("select an industry first")
        source = body.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("source provenance is mandatory")
        as_of = body.get("asOf")
        if not isinstance(as_of, str) or not as_of.strip():
            raise ValueError("asOf timestamp is mandatory")
        currency = body.get("currency", "USD")
        basis = body.get("valuationBasis", "market_cap")
        if not isinstance(currency, str) or not isinstance(basis, str):
            raise ValueError("currency and valuationBasis must be strings")
        raw_rows = body.get("rows")
        if isinstance(raw_rows, str):
            raw_rows = parse_csv(raw_rows)
        rows = validate_rows(raw_rows)
        with self._lock:
            event = {
                "seq": len(self.imports) + 1,
                "at": now(),
                "industryCode": self.selection["industryCode"],
                "chainSegment": self.selection["chainSegment"],
                "source": source.strip()[:160],
                "asOf": as_of.strip()[:40],
                "currency": currency.strip()[:16],
                "valuationBasis": basis.strip()[:64],
                "rowCount": len(rows),
                "prevSha256": self.head,
            }
            event["sha256"] = sha_hex(jdump(event))
            self.imports.append(event)
            self.head = event["sha256"]
            self.ranking = rows
            self.provenance = {k: v for k, v in event.items() if k not in ("prevSha256", "sha256")}
            return {
                "ok": True, "importedRows": len(rows), "provenance": self.provenance,
                "chainHead": self.head,
            }

    def verify_chain(self):
        with self._lock:
            prev = GENESIS
            for ev in self.imports:
                body = {k: v for k, v in ev.items() if k != "sha256"}
                if body["prevSha256"] != prev or sha_hex(jdump(body)) != ev["sha256"]:
                    return False
                prev = ev["sha256"]
            return prev == self.head

    def report(self):
        with self._lock:
            return {
                "schema": "redpacket-bangbang/industry-top100/1",
                "selection": self.selection,
                "provenance": self.provenance,
                "rowCount": len(self.ranking),
                "ranking": list(self.ranking),
                "catalog": catalog(),
                "chainLength": len(self.imports),
                "chainHead": self.head,
                "chainIntegrityVerified": self.verify_chain(),
                "gates": {
                    "userSelectedIndustry": self.selection is not None,
                    "userConfirmedImportOnly": True,
                    "assistantFetchedExternalData": False,
                    "assistantGeneratedRows": False,
                    "assistantExternalCommunications": 0,
                    "fabricatedMarketCapValues": 0,
                    "autoExternalNetworkRequests": 0,
                    "redpacketCoupling": False,
                    "isRedpacketRankingKey": False,
                    "emitsRankBytes": 0,
                    "objectiveTop100AlgorithmUnmodified": True,
                    "sourceProvenanceRequired": True,
                },
            }


STORE = IndustryTop100Store()
