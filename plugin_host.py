#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local extensible plugin host + user-controlled drag-and-drop layout.

Directive (2026-12-29 13:46 +08:00):
  "用户本地部署本程序能加入任何插件以及由用户选择自由拖拽"

Design invariants:
  * A local deployment can register ANY plugin card that conforms to the minimal
    declarative manifest (id, name, version, card, permissions, honestBoundary).
    The host never executes third-party Python/JS from a dropped manifest; plugin
    cards are declarative UI adapters bound to a loopback data endpoint or static
    content. Native code extensions remain a user-side trusted installation.
  * Layout (card order, column span, dock zone, visibility) is persisted locally
    in layout.json and is entirely driven by the user's drag-and-drop choices.
  * External network, fund handling, PII/salt storage and gate relaxation are
    denied by the host for every registered plugin.
"""
import hashlib
import json
import os
import re
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGINS_FILE = os.path.join(HERE, "plugins.json")
LAYOUT_FILE = os.path.join(HERE, "layout.json")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
DENY_GATES = (
    "externalNetwork", "fundHandling", "qrOriginalStorage",
    "plaintextPiiStorage", "saltUpload", "relaxesHonestBoundary",
)

BUILTIN_CARDS = [
    {
        "id": "attestation-board", "name": "红包霸榜 · 3 通道盲化互证", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "红包霸榜 · 3 通道盲化互证分栏",
            "titleEn": "Redpacket Ranking · 3-Channel Blinded Attestation",
            "descriptionZh": "A/B/C 三路本机盲化承诺同一性互证与哈希链",
            "descriptionEn": "A/B/C local blinded same-identity attestation and hash chain",
            "endpoint": "/api/bangbang/attestation/report",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "rank-signal-board", "name": "1/2/3 字节统计信号", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "1 / 2 / 3 字节统计信号分栏",
            "titleEn": "1 / 2 / 3 Byte Statistics Signal",
            "descriptionZh": "仅本机显示排行统计触发，不是到账证明或排序键",
            "descriptionEn": "Display-rank statistics trigger only; not settlement proof or ranking key",
            "endpoint": "/api/bangbang/rank-signal/dashboard",
            "span": 1, "zone": "main",
        },
    },
    {
        "id": "industry-top100-board", "name": "自选行业全球全产业链市值估值 TOP100", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "自选行业 · 全球全产业链厂商市值估值 TOP100",
            "titleEn": "User-Selected Industry · Global Full-Chain Market-Cap TOP100",
            "descriptionZh": "360 行全产业链自选行业，用户自主导入带来源的估值数据",
            "descriptionEn": "360-trade full-chain selection, user-imported valuation data with provenance",
            "endpoint": "/api/bangbang/industry-top100/report",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "global-top100-board", "name": "全球Top100", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "全球Top100",
            "titleEn": "Global Top100",
            "descriptionZh": "主榜之一：用户选择行业与全产业链环节，导入带来源的市值估值取前 100",
            "descriptionEn": "Main board 1: user-selected industry, owner-imported market-cap TOP100",
            "endpoint": "/api/bangbang/leaderboards/report?board=global_top100",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "domestic-top100-board", "name": "国内Top100", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "国内Top100",
            "titleEn": "Domestic Top100",
            "descriptionZh": "主榜之二：中国内地全产业链，用户选择行业并导入带来源的市值估值取前 100",
            "descriptionEn": "Main board 2: China mainland full-chain, user-selected industry market-cap TOP100",
            "endpoint": "/api/bangbang/leaderboards/report?board=domestic_top100",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "news-top100-board", "name": "资讯Top100", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "资讯Top100",
            "titleEn": "News Top100",
            "descriptionZh": "主榜之三：用户选择行业并自选信源类型与时间窗，按影响分排序，URL 仅留痕不外联",
            "descriptionEn": "Main board 3: user-selected industry, source type and window; URL inert",
            "endpoint": "/api/bangbang/leaderboards/report?board=news_top100",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "reserve-1-board", "name": "备用榜 1 · 预留", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "备用榜 1 · 预留（建议：热点风向榜）",
            "titleEn": "Reserve Slot 1 · Pre-allocated (Suggested: Hotspot Pulse)",
            "descriptionZh": "用户明示启用并命名前不采集、不排序、不写入",
            "descriptionEn": "Inert until owner explicitly activates and names it",
            "endpoint": "/api/bangbang/leaderboards/report?board=reserve_1",
            "span": 1, "zone": "reserve",
        },
    },
    {
        "id": "reserve-2-board", "name": "备用榜 2 · 预留", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "备用榜 2 · 预留（建议：细分赛道榜）",
            "titleEn": "Reserve Slot 2 · Pre-allocated (Suggested: Niche Segment)",
            "descriptionZh": "用户明示启用并命名前不采集、不排序、不写入",
            "descriptionEn": "Inert until owner explicitly activates and names it",
            "endpoint": "/api/bangbang/leaderboards/report?board=reserve_2",
            "span": 1, "zone": "reserve",
        },
    },
    {
        "id": "reserve-3-board", "name": "备用榜 3 · 预留", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "备用榜 3 · 预留（建议：自定义主题榜）",
            "titleEn": "Reserve Slot 3 · Pre-allocated (Suggested: Custom Theme)",
            "descriptionZh": "用户明示启用并命名前不采集、不排序、不写入",
            "descriptionEn": "Inert until owner explicitly activates and names it",
            "endpoint": "/api/bangbang/leaderboards/report?board=reserve_3",
            "span": 1, "zone": "reserve",
        },
    },
    {
        "id": "vendor-channels-board", "name": "官网后台/厂商 T0 多通道只读观看", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "官网后台 · 厂商 T0 数据看板多通道（网址 / 二维码 / 预留）",
            "titleEn": "Official Backend · Vendor T0 Board Multi-Channel (URL / QR / Reserved)",
            "descriptionZh": "本机只读网址与离线二维码，官网后台/局域网/公网/API 通道预留且不放宽门禁",
            "descriptionEn": "Loopback read-only URL and offline QR; backend/LAN/public/API channels reserved without relaxing gates",
            "endpoint": "/api/bangbang/vendor-channels/report",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "ai-vendor-revenue-board", "name": "AI 大模型厂商意外创收通道", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "AI 大模型厂商 · 自主创收通道与收入账本",
            "titleEn": "AI Model Vendors · Owner-Configured Revenue Channels",
            "descriptionZh": "6 类合规增值通道、仅用户明示确认的收入账本、只读报告导出；不代收资金、不伪造收入",
            "descriptionEn": "6 compliant value-added channels, user-confirmed ledger and read-only export; no fund custody or fabricated revenue",
            "endpoint": "/api/bangbang/revenue/report",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "quality-audit-board", "name": "全链质量体检", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "全链质量体检",
            "titleEn": "Quality Audit",
            "descriptionZh": "只读检查全链完整性、数据质量分、门禁一致性与离线静态卫生；质量分不解锁门禁",
            "descriptionEn": "Read-only chain integrity, data quality score, gate consistency and static hygiene",
            "endpoint": "/api/bangbang/quality/audit",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "release-grade-board", "name": "海外发行级本地交付体检", "version": "1.7.0",
        "builtin": True, "card": {
            "titleZh": "海外发行级本地交付体检",
            "titleEn": "Overseas Release-Grade Audit",
            "descriptionZh": "安全响应头、同源防护、可复现清单、双语无障碍与公开发布阻塞项；发行证据不解锁门禁",
            "descriptionEn": "Security headers, same-origin guard, reproducible manifest, bilingual accessibility and public-release blockers",
            "endpoint": "/api/bangbang/release/report",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "market-insights-board", "name": "全球插件市场 Top100 洞察与信任信号", "version": "1.8.0",
        "builtin": True, "card": {
            "titleZh": "全球插件市场 Top100 洞察与信任信号",
            "titleEn": "Global Plugin Market Top100 Insights & Trust Signals",
            "descriptionZh": "可核验公开榜单快照只读分析、最小权限审计与四维信任信号；研究快照不是用户榜、不作排序键、不解锁门禁",
            "descriptionEn": "Read-only analysis of verifiable public leaderboards, least-privilege audit and four trust dimensions; research snapshot is not user data, not a ranking key and unlocks no gate",
            "endpoint": "/api/bangbang/market/analysis",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "full-data-audit-board", "name": "全盘数据分析与一致性体检", "version": "1.9.0",
        "builtin": True, "card": {
            "titleZh": "全盘数据分析与一致性体检",
            "titleEn": "Full-Data Audit & Consistency Matrix",
            "descriptionZh": "账本、11 条哈希链、端点、门禁、研究质量、CSP 哈希锁定与原子写全盘盘点；事实/推断/待验证分列，审计不解锁门禁",
            "descriptionEn": "Full inventory of ledgers, 11 hash chains, endpoints, gates, research quality, hash-locked CSP and atomic writes; facts/inferences/to-verify separated, audit unlocks no gate",
            "endpoint": "/api/bangbang/data/audit",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "release-engineering-board", "name": "海外发行级工程完备性", "version": "2.8.0",
        "builtin": True, "card": {
            "titleZh": "海外发行级工程完备性（A+）",
            "titleEn": "Overseas Release-Grade Engineering Completeness (A+)",
            "descriptionZh": "A+ 工程评级、STRIDE 威胁模型、属性/恢复演练、脱敏可观测、OpenAPI 3.1、CycloneDX SBOM、确定性溯源与离线 CI；仅本机离线交付质量，不解锁门禁",
            "descriptionEn": "A+ engineering grade, STRIDE threat model, property/recovery drills, redacted observability, OpenAPI 3.1, CycloneDX SBOM, deterministic provenance and offline CI; local offline quality only, unlocks no gate",
            "endpoint": "/api/bangbang/release/provenance",
            "span": 2, "zone": "main",
        },
    },
    {
        "id": "boundary-board", "name": "门禁与诚实边界", "version": "1.0.0",
        "builtin": True, "card": {
            "titleZh": "门禁、来源与诚实边界",
            "titleEn": "Gates, Lineage & Honest Boundary",
            "descriptionZh": "全部门禁字段与来源血缘只读展示",
            "descriptionEn": "Read-only gates and source lineage",
            "endpoint": "/api/bangbang/status",
            "span": 1, "zone": "main",
        },
    },
]


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _load(path, default):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _save(path, obj):
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(obj) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    import durable_io as DURABLE
    DURABLE.fsync_dir(os.path.dirname(os.path.abspath(path)))


def validate_manifest(doc):
    """Minimal declarative plugin contract; deny any privilege escalation."""
    if not isinstance(doc, dict):
        raise ValueError("plugin manifest must be a JSON object")
    pid = doc.get("id")
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        raise ValueError("plugin id must match ^[a-z0-9][a-z0-9_-]{1,63}$")
    if not isinstance(doc.get("name"), str) or not doc["name"].strip():
        raise ValueError("plugin name is required")
    if not isinstance(doc.get("version"), str) or not doc["version"].strip():
        raise ValueError("plugin version is required")
    card = doc.get("card")
    if not isinstance(card, dict) or not isinstance(card.get("titleZh"), str):
        raise ValueError("plugin card.titleZh is required")
    endpoint = card.get("endpoint")
    if endpoint is not None:
        if not isinstance(endpoint, str) or not endpoint.startswith("/api/bangbang/"):
            raise ValueError("card.endpoint must be a local /api/bangbang/* loopback path")
    if card.get("html") is not None:
        raise ValueError("remote/raw HTML injection is not permitted")
    perms = doc.get("permissions", {})
    if not isinstance(perms, dict):
        raise ValueError("permissions must be an object")
    for k in DENY_GATES:
        if perms.get(k):
            raise ValueError("privileged permission denied by host: %s" % k)
    gates = doc.get("honestBoundary", {}).get("gates", {})
    if isinstance(gates, dict):
        if gates.get("productionCollectionEnabled") is True or gates.get("publicLaunchAllowed") is True:
            raise ValueError("plugin cannot relax production/launch gates")
        if gates.get("externalNetworkRequests", 0) not in (0, None, False):
            raise ValueError("plugin cannot declare external network requests")
    return {
        "id": pid,
        "name": doc["name"].strip()[:100],
        "version": doc["version"].strip()[:32],
        "builtin": False,
        "card": {
            "titleZh": str(card["titleZh"])[:100],
            "titleEn": str(card.get("titleEn") or card["titleZh"])[:100],
            "descriptionZh": str(card.get("descriptionZh") or "")[:240],
            "descriptionEn": str(card.get("descriptionEn") or "")[:240],
            "endpoint": endpoint,
            "span": card.get("span") if card.get("span") in (1, 2) else 1,
            "zone": card.get("zone") if card.get("zone") in ("main", "side") else "main",
        },
        "permissions": {k: False for k in DENY_GATES},
        "manifestRootSha256": "",
    }


class PluginHost:
    def __init__(self):
        self._lock = threading.RLock()
        self._added = _load(PLUGINS_FILE, [])
        self._layout = _load(LAYOUT_FILE, {"order": [], "placements": {}, "hidden": []})
        self._enabled = {}

    def cards(self):
        with self._lock:
            all_cards = [dict(c) for c in BUILTIN_CARDS] + [dict(c) for c in self._added]
            for c in all_cards:
                c["enabled"] = self._enabled.get(c["id"], True)
            order = self._layout.get("order") or []
            rank = {pid: i for i, pid in enumerate(order)}
            all_cards.sort(key=lambda c: (rank.get(c["id"], 10 ** 6), c["id"]))
            for c in all_cards:
                placement = self._layout.get("placements", {}).get(c["id"], {})
                c["span"] = placement.get("span", c["card"]["span"])
                c["zone"] = placement.get("zone", c["card"]["zone"])
                c["hidden"] = c["id"] in self._layout.get("hidden", [])
            return all_cards

    def register(self, doc):
        import market_analysis as MARKET
        import plugin_admission as ADMISSION
        admission = ADMISSION.inspect_manifest(doc)
        if not admission["ok"] or admission["risk"] == "denied":
            raise ValueError("static admission denied: %s" % ",".join(
                sorted({f["code"] for f in admission["findings"]})))
        if admission["risk"] == "elevated" and doc.get("userConsented") is not True:
            raise ValueError("explicit userConsented=true required for elevated-risk plugin")
        pa_raw = MARKET.permission_audit(doc)
        if not pa_raw["ok"]:
            raise ValueError("least-privilege audit rejected: %s" % ",".join(pa_raw["violations"]))
        rec = validate_manifest(doc)
        pa = MARKET.permission_audit(rec)
        if not pa["ok"]:
            raise ValueError("least-privilege audit rejected: %s" % ",".join(pa["violations"]))
        with self._lock:
            rec["manifestRootSha256"] = hashlib.sha256(jdump(rec).encode("utf-8")).hexdigest()
            if any(c["id"] == rec["id"] for c in BUILTIN_CARDS):
                raise ValueError("builtin plugin id is reserved: %s" % rec["id"])
            self._added = [c for c in self._added if c["id"] != rec["id"]]
            self._added.append(rec)
            _save(PLUGINS_FILE, self._added)
            self._enabled[rec["id"]] = True
            return {"ok": True, "plugin": rec, "permissionAudit": pa,
                    "admission": admission, "totalPlugins": len(self.cards())}

    def unregister(self, pid):
        with self._lock:
            if any(c["id"] == pid for c in BUILTIN_CARDS):
                raise ValueError("builtin plugin cannot be unregistered (may be hidden)")
            before = len(self._added)
            self._added = [c for c in self._added if c["id"] != pid]
            if len(self._added) == before:
                raise ValueError("plugin not found: %s" % pid)
            _save(PLUGINS_FILE, self._added)
            return {"ok": True, "unregistered": pid}

    def set_enabled(self, pid, enabled):
        with self._lock:
            if not any(c["id"] == pid for c in self.cards()):
                raise ValueError("plugin not found: %s" % pid)
            if type(enabled) is not bool:
                raise ValueError("enabled must be boolean")
            self._enabled[pid] = enabled
            return {"ok": True, "id": pid, "enabled": enabled}

    def update_layout(self, body):
        """Persist the user's drag-and-drop order, spans, zones and visibility."""
        if not isinstance(body, dict) or body.get("userDragged") is not True:
            raise ValueError("userDragged must be true: layout belongs to the user")
        known = {c["id"] for c in self.cards()}
        order = body.get("order", [])
        if not isinstance(order, list) or any(not isinstance(x, str) or x not in known for x in order):
            raise ValueError("invalid order list")
        placements = body.get("placements", {})
        if not isinstance(placements, dict):
            raise ValueError("placements must be an object")
        for pid, pl in placements.items():
            if pid not in known or not isinstance(pl, dict):
                raise ValueError("invalid placement for %s" % pid)
            if pl.get("span") not in (None, 1, 2) or pl.get("zone") not in (None, "main", "side"):
                raise ValueError("invalid span/zone for %s" % pid)
        hidden = body.get("hidden", [])
        if not isinstance(hidden, list) or any(x not in known for x in hidden):
            raise ValueError("invalid hidden list")
        with self._lock:
            self._layout = {"order": order, "placements": placements, "hidden": hidden}
            _save(LAYOUT_FILE, self._layout)
            return {"ok": True, "layout": self._layout}

    def report(self):
        with self._lock:
            return {
                "schema": "redpacket-bangbang/plugin-host/1",
                "totalPlugins": len(self.cards()),
                "builtinCount": len(BUILTIN_CARDS),
                "userAddedCount": len(self._added),
                "cards": self.cards(),
                "layout": self._layout,
                "gates": {
                    "userCanAddAnyConformingPlugin": True,
                    "userDragAndDropLayout": True,
                    "thirdPartyCodeExecution": False,
                    "externalNetwork": False,
                    "fundHandling": False,
                    "relaxesHonestBoundary": False,
                    "productionCollectionEnabled": False,
                    "productionReadinessGate": "blocked",
                    "publicLaunchAllowed": False,
                },
            }


HOST = PluginHost()
