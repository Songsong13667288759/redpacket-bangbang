#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Three main TOP100 leaderboards + three owner-activatable reserve slots.

Directive (2026-12-29 14:14 +08:00):
  "名称：全球Top100·国内Top100·资讯Top100（用户选择行业），备用榜预留+3"

Main boards (active, all with user-selected industry):
  * global_top100   — 全球Top100
  * domestic_top100 — 国内Top100
  * news_top100     — 资讯Top100

Reserve slots (pre-allocated, inert until owner explicitly configures):
  * reserve_1 / reserve_2 / reserve_3

Design invariants:
  * Every slot is an independent registry with its own dimension, sort rule,
    local ledger file and append-only SHA-256 chain. Rows never mix across
    boards; global and domestic market-cap boards share a valuation metric but
    are separated by scope, selection and ledger.
  * The USER chooses each board's dimension and explicitly imports all rows
    with mandatory source and asOf provenance. The assistant neither crawls
    nor fabricates any company, market cap, news item, score or publisher.
  * Reserve slots have no rows, no selection and no effect until the owner
    calls configure_reserve with ownerAuthorized=true and provenance.
  * Any `url` field is inert provenance text only: never fetched, and rendered
    as plain code text in the dashboard.
  * Strictly isolated from redpacket ranking: no board emits 0x31/0x32/0x33,
    none is a redpacket ranking key or settlement proof, and none relaxes any
    honest-boundary gate or mutates the objective TOP100 algorithm.
"""
import csv
import datetime
import hashlib
import io
import json
import os
import re
import threading

import industry_top100 as IND

HERE = os.path.dirname(os.path.abspath(__file__))
TZ8 = datetime.timezone(datetime.timedelta(hours=8))
GENESIS = "0" * 64
MAX_ROWS = 100

MAIN_BOARD_IDS = ("global_top100", "domestic_top100", "news_top100")
RESERVE_BOARD_IDS = ("reserve_1", "reserve_2", "reserve_3")
RESERVE_SCORE_FIELDS = ("customScore", "marketCap", "heatScore", "impactScore")
RESERVE_TITLE_FIELDS = ("title", "topic", "company")
SCORE_LABELS = {
    "marketCap": ("市值估值", "Market cap valuation"),
    "heatScore": ("热度分", "Heat score"),
    "impactScore": ("影响分", "Impact score"),
    "customScore": ("自定义分值", "Custom score"),
}

FORBIDDEN_FIELDS = (
    "rankByte", "rankBytes", "signalByte", "byte1", "byte2", "byte3",
    "salt", "saltHex", "saltBytes", "qrImage", "qrBase64", "qrData",
    "qrOriginal", "qrFile", "screenshot", "account", "accountText",
    "accountDigest", "commitment", "nameText", "phoneText", "namePlain",
    "phonePlain", "plaintextPii", "payoutReceipt", "settlementProof",
    "collectPayment", "paymentGateway", "autoFetch", "autoCrawl",
    "assistantGenerated", "relaxGate", "productionReadinessGate",
    "publicLaunchAllowed",
)

HOTSPOT_CATEGORIES = [
    "AI 与大模型", "半导体与算力", "资本与并购", "产业与供应链",
    "政策与监管", "能源与双碳", "消费与出海", "全球宏观",
    "科研与前沿", "社会与民生",
]

NEWS_CATEGORIES = [
    "公司公告", "产业资讯", "财报与估值", "政策监管", "技术论文与发布",
    "资本市场", "全球宏观", "AI 与大模型", "能源与材料", "科研动态",
]

TIME_WINDOWS = ("24h", "7d", "30d", "90d", "custom")
SOURCE_TYPES = ("官方公告", "主流媒体", "研报", "行业媒体", "社区", "用户自有台账", "自定义")


def _company_spec(board_id, title_zh, title_en, short_zh, short_en, scope_zh, scope_en,
                  alternatives, file_name):
    return {
        "id": board_id, "role": "main", "reserved": False, "rowKind": "company",
        "titleZh": title_zh, "titleEn": title_en, "shortZh": short_zh, "shortEn": short_en,
        "nameAlternatives": alternatives,
        "subtitleZh": "用户自选行业 · %s厂商市值估值 TOP100" % scope_zh,
        "subtitleEn": "User-selected industry · %s market-cap TOP100" % scope_en,
        "dimensionLabelZh": "用户选择行业（360 行全产业链，可自定义）",
        "dimensionLabelEn": "User-selected industry (360-trade open catalog)",
        "dimensionKey": "industryCode",
        "defaultScope": scope_zh, "defaultRegion": "全球" if board_id == "global_top100" else "中国内地",
        "titleField": "company", "titleAlias": ("name",),
        "scoreField": "marketCap", "scoreAlias": ("market_cap", "score"),
        "scoreLabelZh": "市值估值", "scoreLabelEn": "Market cap valuation",
        "scoreMustBePositive": True,
        "selectorFields": ("chainSegment", "region"),
        "extraProvenance": ("currency", "valuationBasis"),
        "csvHeaders": "company,marketCap,ticker,region,chainSegment,asOf,source",
        "sortDirection": "desc", "file": file_name,
        "sortRule": "按用户导入的 marketCap 降序取前 100；同值按名称字典序",
        "sortRuleEn": "Descending by user-imported marketCap, top 100; tie-break by name",
    }


def _reserve_spec(board_id, idx, suggested_zh, suggested_en, row_kind, title_field, score_field):
    return {
        "id": board_id, "role": "reserve", "reserved": True, "rowKind": row_kind,
        "titleZh": "备用榜 %d · 预留" % idx,
        "titleEn": "Reserve Slot %d · Pre-allocated" % idx,
        "shortZh": "备用 %d" % idx, "shortEn": "Reserve %d" % idx,
        "nameAlternatives": [],
        "suggestedUseZh": suggested_zh, "suggestedUseEn": suggested_en,
        "subtitleZh": "用户明示启用前不采集、不排序、不写入任何数据",
        "subtitleEn": "Inert until explicitly activated by the owner; no rows or ranking",
        "dimensionLabelZh": "用户自定义维度",
        "dimensionLabelEn": "Owner-defined dimension",
        "dimensionKey": "category", "defaultScope": "用户自选", "defaultRegion": "全球",
        "titleField": title_field, "titleAlias": ("title", "topic", "company", "name"),
        "scoreField": score_field,
        "scoreAlias": ("score", "marketCap", "heatScore", "impactScore", "customScore"),
        "scoreLabelZh": SCORE_LABELS[score_field][0], "scoreLabelEn": SCORE_LABELS[score_field][1],
        "scoreMustBePositive": score_field == "marketCap",
        "selectorFields": ("timeWindow", "region"),
        "extraProvenance": ("metricBasis",),
        "csvHeaders": "%s,%s,category,region,url,asOf,source" % (title_field, score_field),
        "sortDirection": "desc", "file": "leaderboard_%s.json" % board_id,
        "sortRule": "用户启用后按其自选排序键降序取前 100",
        "sortRuleEn": "After owner activation, descending by the chosen sort key, top 100",
    }


BOARD_SPECS = {
    "global_top100": _company_spec(
        "global_top100", "全球Top100",
        "Global Top100", "全球Top100", "Global Top100",
        "全球全产业链", "global full-chain",
        ["全球产业 TOP100 · 自选市值榜", "全球全产业链厂商市值 TOP100", "360 行全球估值 TOP100"],
        "leaderboard_global_top100.json"),
    "domestic_top100": _company_spec(
        "domestic_top100", "国内Top100",
        "Domestic Top100", "国内Top100", "Domestic Top100",
        "中国内地全产业链", "China mainland full-chain",
        ["国内产业 TOP100 · 自选市值榜", "国内全产业链厂商市值 TOP100", "国内 360 行估值 TOP100"],
        "leaderboard_domestic_top100.json"),
    "news_top100": {
        "id": "news_top100", "role": "main", "reserved": False, "rowKind": "news",
        "titleZh": "资讯Top100",
        "titleEn": "News Top100",
        "shortZh": "资讯Top100", "shortEn": "News Top100",
        "nameAlternatives": ["资讯影响 TOP100 · 可溯源信源榜", "资讯信源影响 TOP100", "可溯源资讯 TOP100"],
        "subtitleZh": "用户选择行业 · 资讯影响力 TOP100（可溯源信源）",
        "subtitleEn": "User-selected industry · news impact TOP100 (provenance-traced)",
        "dimensionLabelZh": "用户选择行业（360 行全产业链，可自定义）",
        "dimensionLabelEn": "User-selected industry (360-trade open catalog)",
        "dimensionKey": "industryCode", "defaultScope": "用户自选行业", "defaultRegion": "全球",
        "titleField": "title", "titleAlias": ("headline", "name"),
        "scoreField": "impactScore", "scoreAlias": ("impact", "score"),
        "scoreLabelZh": "影响分", "scoreLabelEn": "Impact score",
        "scoreMustBePositive": False,
        "selectorFields": ("chainSegment", "sourceType", "timeWindow"),
        "extraProvenance": ("metricBasis",),
        "csvHeaders": "title,impactScore,publisher,publishedAt,industry,url,summary,asOf,source",
        "sortDirection": "desc", "file": "leaderboard_news_top100.json",
        "sortRule": "按用户导入的 impactScore 降序取前 100；同值按标题字典序",
        "sortRuleEn": "Descending by user-imported impactScore, top 100; tie-break by title",
    },
    "reserve_1": _reserve_spec(
        "reserve_1", 1, "热点风向榜 · 自选时间窗", "Hotspot Pulse Board · Selected Time Window",
        "hotspot", "topic", "heatScore"),
    "reserve_2": _reserve_spec(
        "reserve_2", 2, "细分赛道 / 产业链环节榜", "Niche Segment / Supply-Chain Board",
        "generic", "title", "customScore"),
    "reserve_3": _reserve_spec(
        "reserve_3", 3, "用户自定义主题榜", "Owner-Defined Theme Board",
        "generic", "title", "customScore"),
}

RECOMMENDATIONS = [
    {"zh": "名称与主备结构：全球Top100、国内Top100、资讯Top100 为常设主榜，三榜均由用户选择行业；另有 3 个备用榜槽位默认不采集、不排序、不写入，由用户明示启用并命名。",
     "en": "Exact names and slots: Global Top100, Domestic Top100 and News Top100 are active main boards with user-selected industry; three reserve slots stay inert until owner activation and naming."},
    {"zh": "全球与国内榜同为市值估值口径，但地域范围、行业选择、本地账本与哈希链完全分离，绝不混算；资讯Top100 按用户选择行业并按影响分独立排序。",
     "en": "Global and domestic boards share a market-cap metric but have separate scope, selected industry, local ledgers and hash chains; News Top100 is industry-selected and ranked by impact score."},
    {"zh": "数据主权归用户：三主榜均由用户选择行业（360 行全产业链开放目录，可自定义）并明示导入带 source/asOf 的本机 CSV/JSON；助手不代抓、不伪造公司、资讯或分值。",
     "en": "Data sovereignty stays with the user: all three main boards require user-selected industry (360-trade open catalog, custom allowed) and local CSV/JSON import with source/asOf; the assistant never crawls or fabricates data."},
    {"zh": "URL 只作留痕文本：资讯与备用榜中的网址字段永不自动请求，避免外联、版权与被动态污染。",
     "en": "URLs are inert provenance text and never auto-fetched, avoiding outbound calls, copyright and freshness drift."},
    {"zh": "全部榜位与红包霸榜、客观 TOP100 严格隔离：不产生 0x31/0x32/0x33，不是红包排序键、不是到账证明，赞助与创收不得购买或影响名次。",
     "en": "All slots are strictly isolated from redpacket ranking and objective TOP100: no 0x31/0x32/0x33, no ranking key or settlement proof, and sponsorship never buys rank."},
    {"zh": "官网后台展示时按主榜分栏只读呈现，备用槽位仅显示「预留」占位；门禁 blocked 期间仅本机回环可读，不生成公网链接或二维码。",
     "en": "In the official backend, show main boards in read-only columns and reserve slots as placeholders; while gates are blocked, keep them loopback-only."},
]


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def catalog():
    """Return all six slot specs (3 main + 3 reserve) plus selector options."""
    ind_cat = IND.catalog()
    industries = []
    for g in ind_cat["groups"]:
        industries.extend(g["industries"])
    return {
        "schema": "redpacket-bangbang/six-leaderboard-slots-catalog/1",
        "mainBoardIds": list(MAIN_BOARD_IDS),
        "reserveBoardIds": list(RESERVE_BOARD_IDS),
        "reserveSlotCount": len(RESERVE_BOARD_IDS),
        "slotCount": len(BOARD_SPECS),
        "groupNameZh": "全球Top100 · 国内Top100 · 资讯Top100（用户选择行业）+ 备用榜预留 ×3",
        "groupNameEn": "Global Top100 · Domestic Top100 · News Top100 (User-Selected Industry) + 3 Reserve Slots",
        "userSelectedIndustryForAllMainBoards": True,
        "namingGuide": [
            {"boardId": "global_top100", "recommendedZh": "全球Top100",
             "reasonZh": "用户选择行业后的全球全产业链厂商市值估值 TOP100，不冒充实时/权威/官方榜"},
            {"boardId": "domestic_top100", "recommendedZh": "国内Top100",
             "reasonZh": "用户选择行业后的中国内地全产业链厂商市值估值 TOP100，与全球榜分账本、分链，不混算"},
            {"boardId": "news_top100", "recommendedZh": "资讯Top100",
             "reasonZh": "用户选择行业后的可溯源资讯影响力 TOP100，按影响分排序，URL 仅留痕不外联"},
            {"boardId": "reserve_1", "recommendedZh": "备用榜 1 · 预留（建议：热点风向榜）",
             "reasonZh": "由用户明示启用并命名，启用前不采集、不排序、不写入"},
            {"boardId": "reserve_2", "recommendedZh": "备用榜 2 · 预留（建议：细分赛道榜）",
             "reasonZh": "由用户明示启用并命名，启用前不采集、不排序、不写入"},
            {"boardId": "reserve_3", "recommendedZh": "备用榜 3 · 预留（建议：自定义主题榜）",
             "reasonZh": "由用户明示启用并命名，启用前不采集、不排序、不写入"},
        ],
        "boards": [
            {
                "id": s["id"], "role": s["role"], "reserved": s["reserved"],
                "suggestedUseZh": s.get("suggestedUseZh"), "suggestedUseEn": s.get("suggestedUseEn"),
                "titleZh": s["titleZh"], "titleEn": s["titleEn"],
                "shortZh": s["shortZh"], "shortEn": s["shortEn"],
                "nameAlternatives": list(s["nameAlternatives"]),
                "subtitleZh": s["subtitleZh"], "subtitleEn": s["subtitleEn"],
                "dimensionLabelZh": s["dimensionLabelZh"],
                "dimensionLabelEn": s["dimensionLabelEn"],
                "dimensionKey": s["dimensionKey"],
                "titleField": s["titleField"], "scoreField": s["scoreField"],
                "scoreLabelZh": s["scoreLabelZh"], "scoreLabelEn": s["scoreLabelEn"],
                "selectorFields": list(s["selectorFields"]),
                "extraProvenance": list(s["extraProvenance"]),
                "csvHeaders": s["csvHeaders"],
                "sortRule": s["sortRule"], "sortRuleEn": s["sortRuleEn"],
                "maxRows": MAX_ROWS,
                "options": {
                    "industries": industries,
                    "chainSegments": ind_cat["chainSegments"],
                    "hotspotCategories": HOTSPOT_CATEGORIES,
                    "newsCategories": NEWS_CATEGORIES,
                    "timeWindows": list(TIME_WINDOWS),
                    "sourceTypes": list(SOURCE_TYPES),
                    "reserveScoreFields": list(RESERVE_SCORE_FIELDS),
                    "reserveTitleFields": list(RESERVE_TITLE_FIELDS),
                },
            }
            for s in BOARD_SPECS.values()
        ],
        "customDimensionAllowed": True,
        "recommendations": RECOMMENDATIONS,
    }


def _check_forbidden(obj, where):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_FIELDS:
                raise ValueError("forbidden field in %s: %s" % (where, k))
            _check_forbidden(v, where)
    elif isinstance(obj, list):
        for item in obj:
            _check_forbidden(item, where)


def _clean_text(value, limit=160, required=False, label="field"):
    if value is None:
        if required:
            raise ValueError("%s is required" % label)
        return ""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise ValueError("%s must be a string" % label)
    text = str(value).strip()
    if required and not text:
        raise ValueError("%s is required" % label)
    return text[:limit]


def _pick(row, field, aliases):
    for k in (field,) + aliases:
        if k in row and row[k] not in (None, ""):
            return row[k]
    return None


def parse_csv(text):
    reader = csv.DictReader(io.StringIO(text))
    return [dict((k.strip(), (v.strip() if isinstance(v, str) else v)) for k, v in row.items() if k is not None)
            for row in reader]


def validate_rows(spec, rows):
    """Strictly validate and rank user-supplied rows; no silent data fabrication."""
    if isinstance(rows, str):
        rows = parse_csv(rows)
    if not isinstance(rows, list):
        raise ValueError("rows must be a list or CSV text")
    if len(rows) > MAX_ROWS:
        raise ValueError("at most %d rows per leaderboard" % MAX_ROWS)
    cleaned = []
    seen = set()
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError("row %d must be an object" % i)
        _check_forbidden(row, "row %d" % i)
        title_raw = _pick(row, spec["titleField"], spec["titleAlias"])
        title = _clean_text(title_raw, 160, required=True, label="row %d %s" % (i, spec["titleField"]))
        score_raw = _pick(row, spec["scoreField"], spec["scoreAlias"])
        if isinstance(score_raw, bool) or not isinstance(score_raw, (int, float)):
            try:
                score_raw = float(score_raw)
            except (TypeError, ValueError):
                raise ValueError("row %d %s must be a number" % (i, spec["scoreField"]))
        score = float(score_raw)
        if score != score or score in (float("inf"), float("-inf")):
            raise ValueError("row %d %s must be finite" % (i, spec["scoreField"]))
        if spec["scoreMustBePositive"] and score <= 0:
            raise ValueError("row %d %s must be positive" % (i, spec["scoreField"]))
        if score < 0:
            raise ValueError("row %d %s must not be negative" % (i, spec["scoreField"]))
        key = title.lower()
        if key in seen:
            raise ValueError("duplicate title in import: %s" % title)
        seen.add(key)
        rec = {
            spec["titleField"]: title,
            spec["scoreField"]: score,
            "asOf": _clean_text(row.get("asOf"), 40),
            "source": _clean_text(row.get("source"), 160),
        }
        kind = spec["rowKind"]
        if kind == "company":
            rec.update({
                "ticker": _clean_text(row.get("ticker"), 32),
                "region": _clean_text(row.get("region"), 64),
                "chainSegment": _clean_text(row.get("chainSegment"), 64),
            })
        elif kind == "hotspot":
            rec.update({
                "category": _clean_text(row.get("category"), 80),
                "region": _clean_text(row.get("region"), 64),
                "url": _clean_text(row.get("url"), 300),
            })
        elif kind == "news":
            rec.update({
                "publisher": _clean_text(row.get("publisher"), 120),
                "publishedAt": _clean_text(row.get("publishedAt"), 40),
                "industry": _clean_text(row.get("industry"), 80),
                "url": _clean_text(row.get("url"), 300),
                "summary": _clean_text(row.get("summary"), 300),
            })
        else:
            rec.update({
                "category": _clean_text(row.get("category"), 80),
                "region": _clean_text(row.get("region"), 64),
                "publisher": _clean_text(row.get("publisher"), 120),
                "url": _clean_text(row.get("url"), 300),
            })
        cleaned.append(rec)
    cleaned.sort(key=lambda r: (-r[spec["scoreField"]], r[spec["titleField"]]))
    return [dict(rank=i + 1, **r) for i, r in enumerate(cleaned)]


class LeaderboardStore:
    """One append-only, user-controlled leaderboard or reserve slot."""

    def __init__(self, board_id):
        self.board_id = board_id
        self.base_spec = BOARD_SPECS[board_id]
        self.file = os.path.join(HERE, self.base_spec["file"])
        self._lock = threading.RLock()
        self.custom_spec = None
        self.selection = None
        self.ranking = []
        self.provenance = None
        self.events = []
        self.head = GENESIS
        self._load()

    @property
    def spec(self):
        if self.custom_spec:
            merged = dict(self.base_spec)
            merged.update(self.custom_spec)
            return merged
        return self.base_spec

    @property
    def state(self):
        if self.base_spec["reserved"]:
            return "owner_activated_local" if self.custom_spec else "reserved_pending_owner"
        return "active_main"

    def _load(self):
        if not os.path.exists(self.file):
            return
        try:
            with open(self.file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if data.get("boardId") != self.board_id:
                return
            self.custom_spec = data.get("customSpec")
            self.selection = data.get("selection")
            self.ranking = data.get("ranking") or []
            self.provenance = data.get("provenance")
            self.events = data.get("events") or []
            self.head = data.get("head") or GENESIS
        except (OSError, ValueError):
            return

    def _save(self):
        payload = {
            "boardId": self.board_id,
            "customSpec": self.custom_spec,
            "selection": self.selection,
            "ranking": self.ranking,
            "provenance": self.provenance,
            "events": self.events,
            "head": self.head,
        }
        tmp = self.file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(jdump(payload) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.file)

    def _append_event(self, kind, body):
        event = {
            "seq": len(self.events) + 1,
            "at": now(),
            "boardId": self.board_id,
            "kind": kind,
            "body": body,
            "prevSha256": self.head,
        }
        event["sha256"] = sha_hex(jdump(event))
        self.events.append(event)
        self.head = event["sha256"]
        return event

    def _require_active(self):
        if self.base_spec["reserved"] and not self.custom_spec:
            raise ValueError("reserve slot is not activated; configure with ownerAuthorized=true first")

    def configure_reserve(self, payload):
        """Owner explicitly activates and names a pre-allocated reserve slot."""
        if not self.base_spec["reserved"]:
            raise ValueError("only reserve slots can be configured here")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        _check_forbidden(payload, "reserve_configure")
        if payload.get("boardId") != self.board_id:
            raise ValueError("boardId mismatch")
        if payload.get("ownerAuthorized") is not True:
            raise ValueError("ownerAuthorized must be true: reserve activation belongs to the owner")
        source = _clean_text(payload.get("source"), 160, required=True, label="source")
        title_zh = _clean_text(payload.get("titleZh"), 80, required=True, label="titleZh")
        title_en = _clean_text(payload.get("titleEn"), 120) or title_zh
        score_field = payload.get("scoreField") or self.base_spec["scoreField"]
        if score_field not in RESERVE_SCORE_FIELDS:
            raise ValueError("scoreField must be one of %s" % ", ".join(RESERVE_SCORE_FIELDS))
        title_field = payload.get("titleField") or self.base_spec["titleField"]
        if title_field not in RESERVE_TITLE_FIELDS:
            raise ValueError("titleField must be one of %s" % ", ".join(RESERVE_TITLE_FIELDS))
        dim_label_zh = _clean_text(payload.get("dimensionLabelZh"), 80) or "用户自定义分类"
        row_kind = "company" if title_field == "company" else (
            "hotspot" if score_field == "heatScore" else "generic")
        custom = {
            "titleZh": title_zh,
            "titleEn": title_en,
            "shortZh": _clean_text(payload.get("shortZh"), 40) or title_zh[:16],
            "shortEn": _clean_text(payload.get("shortEn"), 60) or title_en[:24],
            "dimensionLabelZh": dim_label_zh,
            "dimensionLabelEn": _clean_text(payload.get("dimensionLabelEn"), 120) or "Owner-defined dimension",
            "titleField": title_field,
            "scoreField": score_field,
            "scoreLabelZh": SCORE_LABELS[score_field][0],
            "scoreLabelEn": SCORE_LABELS[score_field][1],
            "scoreMustBePositive": score_field == "marketCap",
            "rowKind": row_kind,
            "selectorFields": ("chainSegment", "region") if title_field == "company" else ("timeWindow", "region"),
            "extraProvenance": ("currency", "valuationBasis") if score_field == "marketCap" else ("metricBasis",),
            "csvHeaders": "%s,%s,category,region,url,asOf,source" % (title_field, score_field),
            "sortRule": "按用户导入的 %s 降序取前 100；同值按名称字典序" % score_field,
            "sortRuleEn": "Descending by user-imported %s, top 100; tie-break by name" % score_field,
            "activatedAt": now(),
            "activatedSource": source,
        }
        with self._lock:
            self.custom_spec = custom
            self.selection = None
            self.ranking = []
            self.provenance = None
            self._append_event("reserve_configure", {
                "titleZh": title_zh, "scoreField": score_field,
                "titleField": title_field, "source": source,
            })
            self._save()
            return {"ok": True, "boardId": self.board_id, "state": self.state,
                    "spec": custom, "chainHead": self.head}

    def select(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        self._require_active()
        _check_forbidden(payload, "selection")
        if payload.get("boardId") != self.board_id:
            raise ValueError("boardId mismatch")
        if payload.get("userSelected") is not True:
            raise ValueError("userSelected must be true: dimension choice belongs to the user")
        spec = self.spec
        dim_key = spec["dimensionKey"]
        dimension = _clean_text(payload.get(dim_key), 80, required=True, label=dim_key)
        if not re.fullmatch(r"[\w\u4e00-\u9fff·/()\-+ ]+", dimension):
            raise ValueError("invalid %s characters" % dim_key)
        sel = {
            dim_key: dimension,
            "scope": _clean_text(payload.get("scope"), 120) or spec["defaultScope"],
            "userSelected": True,
            "at": now(),
        }
        if dim_key == "industryCode":
            seg = payload.get("chainSegment", "full_chain")
            if seg not in IND.CHAIN_SEGMENTS:
                raise ValueError("chainSegment must be one of %s" % ", ".join(IND.CHAIN_SEGMENTS))
            sel["chainSegment"] = seg
            sel["region"] = _clean_text(payload.get("region"), 64) or spec["defaultRegion"]
            if "sourceType" in spec["selectorFields"]:
                sel["sourceType"] = _clean_text(payload.get("sourceType"), 64) or "用户自有台账"
            if "timeWindow" in spec["selectorFields"]:
                tw = payload.get("timeWindow", "7d")
                if tw not in TIME_WINDOWS:
                    raise ValueError("timeWindow must be one of %s" % ", ".join(TIME_WINDOWS))
                sel["timeWindow"] = tw
        else:
            tw = payload.get("timeWindow", "7d")
            if tw not in TIME_WINDOWS:
                raise ValueError("timeWindow must be one of %s" % ", ".join(TIME_WINDOWS))
            sel["timeWindow"] = tw
            sel["region"] = _clean_text(payload.get("region"), 64) or spec["defaultRegion"]
            if "sourceType" in spec["selectorFields"]:
                sel["sourceType"] = _clean_text(payload.get("sourceType"), 64) or "用户自有台账"
        with self._lock:
            self.selection = sel
            self.ranking = []
            self.provenance = None
            self._append_event("selection", sel)
            self._save()
            return {"ok": True, "boardId": self.board_id, "selection": sel, "chainHead": self.head}

    def import_rows(self, payload):
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        self._require_active()
        _check_forbidden(payload, "import")
        if payload.get("boardId") != self.board_id:
            raise ValueError("boardId mismatch")
        if payload.get("userConfirmed") is not True:
            raise ValueError("userConfirmed must be true: import is user-initiated only")
        source = _clean_text(payload.get("source"), 160, required=True, label="source")
        as_of = _clean_text(payload.get("asOf"), 40, required=True, label="asOf")
        spec = self.spec
        rows = validate_rows(spec, payload.get("rows"))
        with self._lock:
            if self.selection is None:
                raise ValueError("select this board's dimension first")
            prov = {
                "source": source,
                "asOf": as_of,
                "dimension": self.selection[spec["dimensionKey"]],
                "rowCount": len(rows),
                "rankingSha256": sha_hex(jdump(rows)),
            }
            for key in spec["extraProvenance"]:
                default = "USD" if key == "currency" else ("market_cap" if key == "valuationBasis" else "user_imported_metric")
                prov[key] = _clean_text(payload.get(key), 64) or default
            self._append_event("import", prov)
            self.ranking = rows
            self.provenance = prov
            self._save()
            return {
                "ok": True, "boardId": self.board_id, "importedRows": len(rows),
                "provenance": prov, "chainHead": self.head,
            }

    def verify_chain(self):
        with self._lock:
            return verify_chain_events(self.events, self.head)

    def report(self):
        spec = self.spec
        with self._lock:
            return {
                "boardId": self.board_id,
                "role": self.base_spec["role"],
                "reserved": self.base_spec["reserved"],
                "state": self.state,
                "suggestedUseZh": self.base_spec.get("suggestedUseZh"),
                "suggestedUseEn": self.base_spec.get("suggestedUseEn"),
                "titleZh": spec["titleZh"], "titleEn": spec["titleEn"],
                "shortZh": spec["shortZh"], "shortEn": spec["shortEn"],
                "nameAlternatives": list(spec["nameAlternatives"]),
                "subtitleZh": spec["subtitleZh"], "subtitleEn": spec["subtitleEn"],
                "rowKind": spec["rowKind"],
                "dimensionKey": spec["dimensionKey"],
                "dimensionLabelZh": spec["dimensionLabelZh"],
                "dimensionLabelEn": spec["dimensionLabelEn"],
                "titleField": spec["titleField"], "scoreField": spec["scoreField"],
                "scoreLabelZh": spec["scoreLabelZh"], "scoreLabelEn": spec["scoreLabelEn"],
                "selectorFields": list(spec["selectorFields"]),
                "extraProvenance": list(spec["extraProvenance"]),
                "sortRule": spec["sortRule"], "sortRuleEn": spec["sortRuleEn"],
                "csvHeaders": spec["csvHeaders"], "maxRows": MAX_ROWS,
                "selection": self.selection,
                "provenance": self.provenance,
                "rowCount": len(self.ranking),
                "ranking": list(self.ranking),
                "chainLength": len(self.events),
                "chainHead": self.head,
                "chainIntegrityVerified": self.verify_chain(),
                "urlFieldsNeverFetched": True,
                "gates": {
                    "ownerActivatedOnly": (self.state == "owner_activated_local") if self.base_spec["reserved"] else True,
                    "userSelectedDimension": self.selection is not None,
                    "userConfirmedImportOnly": True,
                    "sourceProvenanceRequired": True,
                    "assistantFetchedExternalData": False,
                    "assistantGeneratedRows": False,
                    "autoExternalNetworkRequests": 0,
                    "fabricatedRows": 0,
                    "emitsRankBytes": 0,
                    "isRedpacketRankingKey": False,
                    "isSettlementProof": False,
                    "noCrossBoardRowMixing": True,
                    "objectiveTop100AlgorithmUnmodified": True,
                    "honestBoundaryGatesUnmodified": True,
                },
            }


STORES = {bid: LeaderboardStore(bid) for bid in BOARD_SPECS}


def verify_chain_events(events, head):
    """Pure hash-chain verifier, reusable for tamper-detection tests."""
    prev = GENESIS
    for ev in events:
        body = {k: v for k, v in ev.items() if k != "sha256"}
        if body.get("prevSha256") != prev or sha_hex(jdump(body)) != ev.get("sha256"):
            return False
        prev = ev.get("sha256")
    return prev == head


def select(payload):
    bid = payload.get("boardId") if isinstance(payload, dict) else None
    if bid not in STORES:
        raise ValueError("unknown boardId: %s" % bid)
    return STORES[bid].select(payload)


def import_rows(payload):
    bid = payload.get("boardId") if isinstance(payload, dict) else None
    if bid not in STORES:
        raise ValueError("unknown boardId: %s" % bid)
    return STORES[bid].import_rows(payload)


def configure_reserve(payload):
    bid = payload.get("boardId") if isinstance(payload, dict) else None
    if bid not in RESERVE_BOARD_IDS:
        raise ValueError("unknown reserve boardId: %s" % bid)
    return STORES[bid].configure_reserve(payload)


def report(board_id=None):
    if board_id is not None:
        if board_id not in STORES:
            raise ValueError("unknown boardId: %s" % board_id)
        return STORES[board_id].report()
    boards = {bid: st.report() for bid, st in STORES.items()}
    return {
        "schema": "redpacket-bangbang/three-main-plus-three-reserve/1",
        "mainBoardIds": list(MAIN_BOARD_IDS),
        "reserveBoardIds": list(RESERVE_BOARD_IDS),
        "reserveSlotCount": len(RESERVE_BOARD_IDS),
        "userSelectedIndustryForAllMainBoards": all(
            STORES[bid].spec["dimensionKey"] == "industryCode" for bid in MAIN_BOARD_IDS),
        "reserveSlotsAvailable": sum(1 for bid in RESERVE_BOARD_IDS
                                     if boards[bid]["state"] == "reserved_pending_owner"),
        "boardCount": len(boards),
        "boards": boards,
        "isolation": {
            "threeMainBoardsStrictlySeparated": True,
            "threeReserveSlotsPreallocated": True,
            "reserveSlotsInertUntilOwnerActivation": True,
            "sortKeysByBoard": {bid: st.spec["scoreField"] for bid, st in STORES.items()},
            "independentSortingPerBoard": True,
            "noCrossBoardRowMixing": True,
            "separateAuditChains": True,
            "separateLocalLedgers": True,
            "urlFieldsNeverFetched": True,
            "emitsRankBytes": 0,
            "notRedpacketRankingKey": True,
            "notSettlementProof": True,
            "objectiveTop100AlgorithmUnmodified": True,
            "honestBoundaryGatesUnmodified": True,
        },
        "recommendations": RECOMMENDATIONS,
    }
