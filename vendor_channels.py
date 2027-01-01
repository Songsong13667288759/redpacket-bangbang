#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Multi-channel vendor read-only T0 board access (reserved, user-authorized).

Directive (2026-12-29 13:50 +08:00):
  "程序官网后台留多通道给厂商观看T0数据看板（网址/二维码/等合理意见）"

Design invariants:
  * Every channel is a READ-ONLY viewer channel for the T0 board snapshot.
  * Only loopback URL + offline QR code are servable today (127.0.0.1 only).
  * Official-backend embed, LAN, public link, vendor read-only API and console
    sync are RESERVED placeholders. They cannot be activated while
    productionReadinessGate=blocked or publicLaunchAllowed=false, and require
    explicit owner authorization plus separate gate signoff.
  * URLs / QR payloads contain no plaintext PII, salt, QR originals, rank bytes
    or payout claims; only a loopback read-only address and channel/view tags.
  * Every channel configuration change is appended to a SHA-256 hash chain in
    vendor_channels.json so that who enabled what and when is auditable.
  * QR generation is pure Python standard library (ISO/IEC 18004, byte mode,
    EC level M, versions 1..15), zero third-party packages or external calls.
"""
import datetime
import hashlib
import html
import json
import os
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
CHANNELS_FILE = os.path.join(HERE, "vendor_channels.json")
TZ8 = datetime.timezone(datetime.timedelta(hours=8))

VIEWER_PATH = "/vendor/t0-board"
REPORT_ENDPOINT = "/api/bangbang/vendor-channels/report"
CONFIGURE_ENDPOINT = "/api/bangbang/vendor-channels/configure"
QR_ENDPOINT = "/api/bangbang/vendor-channels/qr.svg"

FORBIDDEN_FIELDS = (
    "salt", "saltHex", "saltBytes", "account", "accountText", "qrImage",
    "qrBase64", "qrData", "qrFile", "screenshot", "rankByte", "rankBytes",
    "signalByte", "payoutReceipt", "vendorPayoutReceipt", "plaintextPii",
)

CHANNELS = [
    {
        "id": "loopback_url", "kind": "loopback", "scope": "本机回环",
        "labelZh": "本机 T0 观看网址", "labelEn": "Local T0 Viewer URL",
        "defaultState": "available_loopback",
        "noteZh": "仅 127.0.0.1 可访问，只读快照，不含写入表单与明文 PII。",
        "noteEn": "127.0.0.1 only, read-only snapshot, no write forms or plaintext PII.",
    },
    {
        "id": "qr_code", "kind": "loopback", "scope": "本机回环",
        "labelZh": "本机观看二维码（离线 SVG）", "labelEn": "Local Viewer QR (offline SVG)",
        "defaultState": "available_loopback",
        "noteZh": "二维码仅编码本机只读网址；不含厂商密钥、账号、盐或到账信息。",
        "noteEn": "QR encodes only the local read-only URL; no vendor secret, account, salt or payout data.",
    },
    {
        "id": "official_backend_embed", "kind": "reserved", "scope": "官网后台分栏",
        "labelZh": "官网后台分栏嵌入位", "labelEn": "Official Backend Split-Pane Embed",
        "defaultState": "reserved_pending_gate",
        "noteZh": "预留 iframe/分栏挂载位；门禁放行前仅展示占位与契约，不建立外联。",
        "noteEn": "Reserved iframe/split-pane slot; placeholder only until gates are released, no external link.",
    },
    {
        "id": "lan_readonly", "kind": "reserved", "scope": "局域网只读",
        "labelZh": "局域网厂商只读观看", "labelEn": "LAN Vendor Read-Only View",
        "defaultState": "reserved_pending_gate",
        "noteZh": "需用户明示授权、IP 白名单、限时令牌与门禁放行后另行开启；当前程序强制仅回环绑定。",
        "noteEn": "Requires explicit owner authorization, IP allowlist, expiring token and gate release; loopback-only is enforced.",
    },
    {
        "id": "public_readonly", "kind": "reserved", "scope": "公网只读",
        "labelZh": "公网只读观看链接", "labelEn": "Public Read-Only Viewer Link",
        "defaultState": "reserved_pending_gate",
        "noteZh": "公开上线未放行，当前绝不生成公网可访问链接或二维码。",
        "noteEn": "Public launch not allowed; no public URL or QR is generated.",
    },
    {
        "id": "vendor_api_readonly", "kind": "reserved", "scope": "厂商只读 API",
        "labelZh": "厂商只读 API 拉取通道", "labelEn": "Vendor Read-Only API Channel",
        "defaultState": "reserved_pending_gate",
        "noteZh": "预留只读聚合字段契约；不含明文 PII、盐、二维码原图或排行字节。",
        "noteEn": "Reserved read-only aggregate contract; no plaintext PII, salt, QR originals or rank bytes.",
    },
    {
        "id": "t0buddy_console_sync", "kind": "reserved", "scope": "操作台/官网后台同步",
        "labelZh": "T0Buddy 操作台与官网后台分栏同步", "labelEn": "T0Buddy Console & Backend Sync",
        "defaultState": "reserved_pending_gate",
        "noteZh": "预留与 T0Buddy 操作台看板/官网后台分栏对齐的只读镜像契约；不并发写入主程序。",
        "noteEn": "Reserved read-only mirror contract aligned to T0Buddy console/backend; never writes to the main program.",
    },
]

RECOMMENDATIONS = [
    {
        "id": "read_only_by_default",
        "zh": "厂商通道一律只读：仅开放 T0 快照与聚合统计，不开放报名、提交、导入、拖拽与配置写入。",
        "en": "Read-only by default: T0 snapshot and aggregate statistics only; no enrollment, submission, import, drag or config writes.",
    },
    {
        "id": "no_public_before_gate",
        "zh": "门禁未放行前不生成公网网址或可扫公网二维码；官网后台先留「嵌入位/占位分栏」，等 blocked 解除再切换。",
        "en": "No public URL or scannable public QR before gate release; reserve a backend embed placeholder until blocked is lifted.",
    },
    {
        "id": "expiring_token_allowlist",
        "zh": "正式发给厂商时采用限时只读令牌 + 厂商 IP 白名单 + 单通道独立令牌，便于吊销与追溯。",
        "en": "Issue expiring read-only tokens per vendor with IP allowlist for revocation and traceability.",
    },
    {
        "id": "qr_lifecycle",
        "zh": "二维码只编码只读观看地址，设置有效期与重签机制；二维码泄露不影响资金与账户安全。",
        "en": "QR encodes only the viewer address with expiry and re-signing; leakage cannot affect funds or accounts.",
    },
    {
        "id": "watermark_and_audit",
        "zh": "厂商观看视图加「T0 只读快照 · 非到账证明」水印与查看审计链；不展示明文 PII、盐或二维码原图。",
        "en": "Watermark vendor views with 'T0 read-only snapshot, not settlement proof' and keep an access audit chain; no PII, salt or QR originals.",
    },
    {
        "id": "backend_split_panes",
        "zh": "官网后台按分栏隔离展示：三通道互证、字节统计、门禁边界、自选行业 TOP100 各自独立，不共享排序键。",
        "en": "Separate backend panes for tri-channel attestation, byte statistics, gates/boundary and user-selected TOP100; no shared ranking key.",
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
        "artifact": "redpacket_bangbang_vendor_channels",
        "schema": "redpacket-bangbang/vendor-channels/1",
        "channels": {"loopback_url": True, "qr_code": True},
        "overrides": {},
        "events": [],
        "head": "0" * 64,
    }


def load_store():
    if not os.path.exists(CHANNELS_FILE):
        return _empty_store()
    with open(CHANNELS_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_store(store):
    tmp = CHANNELS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_jdump(store) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, CHANNELS_FILE)


def viewer_url(port=8770, channel="loopback_url", token=None):
    url = "http://127.0.0.1:%d%s?channel=%s&view=readonly" % (port, VIEWER_PATH, channel)
    if token:
        url += "&token=" + str(token)
    return url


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
        raise ValueError("unknown channel id")
    if body.get("ownerAuthorized") is not True:
        raise ValueError("ownerAuthorized must be true")
    spec = specs[cid]
    requested = body.get("enabled", True)
    if not isinstance(requested, bool):
        raise ValueError("enabled must be boolean")
    gates = gates or {}
    if spec["kind"] == "loopback":
        state = "available_loopback" if requested else "disabled_by_owner"
        effective = requested
        gate_reason = None
    else:
        # Reserved channels can never become externally reachable while gates hold.
        state = "reserved_pending_gate" if requested else "disabled_by_owner"
        effective = False
        gate_reason = ("productionReadinessGate=blocked, publicLaunchAllowed=false; "
                       "external/LAN/public channel activation withheld pending owner signoff and gate release")
    override = {
        "enabled": requested,
        "effective": effective,
        "state": state,
        "gateReason": gate_reason,
        "labelZh": str(body.get("labelZh") or spec["labelZh"])[:80],
        "labelEn": str(body.get("labelEn") or spec["labelEn"])[:120],
        "displayUrl": str(body.get("displayUrl") or "")[:300],
        "configuredAt": _now(),
        "ownerAuthorized": True,
    }
    with _LOCK:
        store = load_store()
        store["overrides"][cid] = override
        event = {
            "seq": len(store["events"]) + 1,
            "at": _now(),
            "channelId": cid,
            "requestedEnabled": requested,
            "effective": effective,
            "state": state,
            "ownerAuthorized": True,
            "gateReason": gate_reason,
        }
        event["prev"] = store["head"]
        event["hash"] = _sha(_jdump({k: v for k, v in event.items() if k != "hash"}).encode("utf-8"))
        store["events"].append(event)
        store["head"] = event["hash"]
        save_store(store)
    return dict(override, ok=True)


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


def report(port=8770, gates=None):
    store = load_store()
    overrides = store.get("overrides", {})
    channels = []
    for spec in CHANNELS:
        cid = spec["id"]
        ov = overrides.get(cid)
        if ov:
            state = ov["state"]
            effective = ov["effective"]
            label_zh, label_en = ov["labelZh"], ov["labelEn"]
            display_url = ov["displayUrl"]
            note = ("%s %s" % (spec["noteZh"], ov.get("gateReason") or "")).strip()
            note_en = ("%s %s" % (spec["noteEn"], ov.get("gateReason") or "")).strip()
        else:
            if spec["kind"] == "loopback":
                default_on = store.get("channels", {}).get(cid, True)
                state = "available_loopback" if default_on else "disabled_by_owner"
                effective = bool(default_on)
            else:
                state = spec["defaultState"]
                effective = False
            label_zh, label_en = spec["labelZh"], spec["labelEn"]
            display_url = ""
            note, note_en = spec["noteZh"], spec["noteEn"]
        url = viewer_url(port, cid) if spec["kind"] == "loopback" else (display_url or None)
        channels.append(dict(spec, state=state, effective=effective,
                             labelZh=label_zh, labelEn=label_en,
                             displayUrl=display_url, previewUrl=url,
                             noteZh=note, noteEn=note_en,
                             readOnly=True, requiresOwnerAuthorization=True))
    active = [c for c in channels if c["effective"] and c["id"] == "loopback_url"]
    qr_url = viewer_url(port, "qr_code")
    qr = make_qr_svg(qr_url) if any(c["id"] == "qr_code" and c["effective"] for c in channels) else None
    qr_svg = qr["svg"] if qr else None
    return {
        "artifact": "redpacket_bangbang_vendor_channels",
        "schema": "redpacket-bangbang/vendor-channels/1",
        "viewerPath": VIEWER_PATH,
        "endpoints": {"report": REPORT_ENDPOINT, "configure": CONFIGURE_ENDPOINT, "qr": QR_ENDPOINT},
        "channels": channels,
        "activeLoopbackUrl": viewer_url(port, "loopback_url") if active else None,
        "qrPayload": qr_url if qr_svg else None,
        "qrSvg": qr_svg,
        "qrMeta": ({k: v for k, v in qr.items() if k != "svg"} if qr else None),
        "readOnly": True,
        "externalChannelsActivated": 0,
        "auditChain": {
            "length": len(store.get("events", [])),
            "integrityVerified": verify_chain(store),
            "head": store.get("head"),
            "recent": store.get("events", [])[-8:],
        },
        "recommendations": RECOMMENDATIONS,
        "gates": {
            "vendorChannelsReserved": True,
            "vendorViewerReadOnly": True,
            "vendorPublicChannelsEnabled": False,
            "vendorAutoExternalPublish": False,
            "vendorQrContainsPlaintextPii": False,
            "vendorQrContainsRankBytes": False,
            "productionReadinessGate": (gates or {}).get("productionReadinessGate", "blocked"),
            "publicLaunchAllowed": (gates or {}).get("publicLaunchAllowed", False),
        },
    }


# ---------------------------------------------------------------------------
# Pure-stdlib QR Code generator (ISO/IEC 18004, byte mode, EC level M, V1..15)
# ---------------------------------------------------------------------------
GF_EXP = [0] * 512
GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    GF_EXP[_i] = _x
    GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    GF_EXP[_i] = GF_EXP[_i - 255]

TOTAL_CODEWORDS = {
    1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242,
    9: 292, 10: 346, 11: 404, 12: 466, 13: 532, 14: 581, 15: 655,
}
ECC_PER_BLOCK_M = {
    1: 10, 2: 16, 3: 26, 4: 18, 5: 24, 6: 16, 7: 18, 8: 22,
    9: 22, 10: 26, 11: 30, 12: 22, 13: 22, 14: 24, 15: 24,
}
NUM_BLOCKS_M = {
    1: 1, 2: 1, 3: 1, 4: 2, 5: 2, 6: 4, 7: 4, 8: 4,
    9: 4, 10: 6, 11: 3, 12: 5, 13: 4, 14: 11, 15: 5,
}
ALIGNMENT_POS = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
    10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62],
    14: [6, 26, 46, 66], 15: [6, 26, 48, 70],
}


def _gf_mul(a, b):
    return GF_EXP[GF_LOG[a] + GF_LOG[b]] if a and b else 0


def _rs_gen(degree):
    poly = [1]
    for i in range(degree):
        out = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            out[j] ^= c
            out[j + 1] ^= _gf_mul(c, GF_EXP[i])
        poly = out
    return poly


def _rs_encode(data, ec_len):
    gen = _rs_gen(ec_len)
    res = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = res[i]
        if coef:
            for j, gc in enumerate(gen):
                res[i + j] ^= _gf_mul(gc, coef)
    return res[len(data):]


def _rs_syndromes(block, ec_len):
    syn = []
    for i in range(ec_len):
        root = GF_EXP[i]
        val = 0
        for b in block:
            val = _gf_mul(val, root) ^ b
        syn.append(val)
    return syn


def _data_codewords(version):
    total = TOTAL_CODEWORDS[version]
    ec_total = ECC_PER_BLOCK_M[version] * NUM_BLOCKS_M[version]
    data_total = total - ec_total
    n = NUM_BLOCKS_M[version]
    short_len = data_total // n
    long_blocks = data_total % n
    return short_len, long_blocks, ECC_PER_BLOCK_M[version], n


def _byte_capacity(version):
    short_len, long_blocks, _, n = _data_codewords(version)
    data_bits = (short_len * (n - long_blocks) + (short_len + 1) * long_blocks) * 8
    count_bits = 8 if version <= 9 else 16
    return (data_bits - 4 - count_bits) // 8


def _select_version(payload_bytes):
    for v in range(1, 16):
        if len(payload_bytes) <= _byte_capacity(v):
            return v
    raise ValueError("QR payload too long for version 15")


def _build_codewords(payload_bytes, version):
    short_len, long_blocks, ec_len, n = _data_codewords(version)
    count_bits = 8 if version <= 9 else 16
    bits = []
    def append_bits(val, length):
        for i in range(length - 1, -1, -1):
            bits.append((val >> i) & 1)
    append_bits(0b0100, 4)  # byte mode
    append_bits(len(payload_bytes), count_bits)
    for b in payload_bytes:
        append_bits(b, 8)
    cap_bits = (short_len * (n - long_blocks) + (short_len + 1) * long_blocks) * 8
    append_bits(0, min(4, cap_bits - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    data = [int("".join(str(x) for x in bits[i:i + 8]), 2) for i in range(0, len(bits), 8)]
    pads = [0xEC, 0x11]
    pi = 0
    while len(data) < short_len * (n - long_blocks) + (short_len + 1) * long_blocks:
        data.append(pads[pi % 2])
        pi += 1
    # Split into n blocks: short_len for first (n - long_blocks), short_len+1 for rest.
    d_blocks, e_blocks = [], []
    pos = 0
    for bi in range(n):
        blen = short_len + (1 if bi >= n - long_blocks else 0)
        chunk = data[pos:pos + blen]
        pos += blen
        d_blocks.append(chunk)
        e_blocks.append(_rs_encode(chunk, ec_len))
    result = []
    for i in range(max(len(b) for b in d_blocks)):
        for b in d_blocks:
            if i < len(b):
                result.append(b[i])
    for i in range(ec_len):
        for eb in e_blocks:
            result.append(eb[i])
    return result, d_blocks, e_blocks, ec_len


def _format_bits(mask, ec_bits=0b00):
    data = (ec_bits << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version):
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


def _mask_fn(mask, x, y):
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _penalty(mods):
    size = len(mods)
    score = 0
    # Rule 1: runs of 5+
    for line in [row for row in mods] + [[mods[y][x] for y in range(size)] for x in range(size)]:
        run = 1
        for i in range(1, size):
            if line[i] == line[i - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks
    for y in range(size - 1):
        for x in range(size - 1):
            c = mods[y][x]
            if c == mods[y][x + 1] == mods[y + 1][x] == mods[y + 1][x + 1]:
                score += 3
    # Rule 3: finder-like patterns
    pattern1 = [True, False, True, True, True, False, True, False, False, False, False]
    pattern2 = [False, False, False, False, True, False, True, True, True, False, True]
    for y in range(size):
        for x in range(size - 10):
            row = mods[y][x:x + 11]
            if row == pattern1 or row == pattern2:
                score += 40
    for x in range(size):
        for y in range(size - 10):
            col = [mods[y + i][x] for i in range(11)]
            if col == pattern1 or col == pattern2:
                score += 40
    # Rule 4: dark ratio deviation from 50%
    dark = sum(1 for row in mods for c in row if c)
    ratio = dark * 100 // (size * size)
    score += abs(ratio - 50) // 5 * 10
    return score


def make_qr_matrix(text):
    payload = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    version = _select_version(payload)
    codewords, _, _, _ = _build_codewords(payload, version)
    size = 17 + 4 * version
    mods = [[None] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_mod(x, y, dark):
        if 0 <= x < size and 0 <= y < size:
            mods[y][x] = bool(dark)
            func[y][x] = True

    def finder(cx, cy):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                d = max(abs(dx), abs(dy))
                set_mod(cx + dx, cy + dy, d != 2 and d != 4)

    finder(3, 3)
    finder(size - 4, 3)
    finder(3, size - 4)
    for i in range(8, size - 8):
        set_mod(6, i, i % 2 == 0)
        set_mod(i, 6, i % 2 == 0)
    for i in ALIGNMENT_POS[version]:
        for j in ALIGNMENT_POS[version]:
            if (i == 6 and j == 6) or (i == 6 and j == size - 7) or (i == size - 7 and j == 6):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_mod(i + dx, j + dy, max(abs(dx), abs(dy)) != 1)
    # Reserve format info areas with placeholder bits.
    for i in range(9):
        if i != 6:
            set_mod(8, i, False)
            set_mod(i, 8, False)
    for i in range(8):
        set_mod(size - 1 - i, 8, False)
        set_mod(8, size - 1 - i, False)
    set_mod(8, size - 8, True)
    if version >= 7:
        for i in range(18):
            a = size - 11 + i % 3
            b = i // 3
            set_mod(a, b, False)
            set_mod(b, a, False)
    # Place data bits in zigzag order.
    bit_idx = 0
    up = True
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            y = size - 1 - vert if up else vert
            for dx in range(2):
                x = right - dx
                if not func[y][x]:
                    dark = False
                    if bit_idx < len(codewords) * 8:
                        dark = bool((codewords[bit_idx // 8] >> (7 - bit_idx % 8)) & 1)
                        bit_idx += 1
                    mods[y][x] = dark
        up = not up
        right -= 2
    # Choose best mask, then write format / version bits.
    best_mask, best_score, best_mods = 0, None, None
    for mask in range(8):
        cand = [[mods[y][x] ^ (_mask_fn(mask, x, y) if not func[y][x] else False)
                 for x in range(size)] for y in range(size)]
        fmt = _format_bits(mask)
        for i in range(6):
            cand[i][8] = bool((fmt >> i) & 1)
        cand[7][8] = bool((fmt >> 6) & 1)
        cand[8][8] = bool((fmt >> 7) & 1)
        cand[8][7] = bool((fmt >> 8) & 1)
        for i in range(9, 15):
            cand[8][14 - i] = bool((fmt >> i) & 1)
        for i in range(8):
            cand[8][size - 1 - i] = bool((fmt >> i) & 1)
        for i in range(8, 15):
            cand[size - 15 + i][8] = bool((fmt >> i) & 1)
        cand[size - 8][8] = True
        if version >= 7:
            vb = _version_bits(version)
            for i in range(18):
                a = size - 11 + i % 3
                b = i // 3
                bit = bool((vb >> i) & 1)
                cand[b][a] = bit
                cand[a][b] = bit
        score = _penalty(cand)
        if best_score is None or score < best_score:
            best_mask, best_score, best_mods = mask, score, cand
    return version, best_mask, best_mods


def make_qr_svg(text):
    version, mask, mods = make_qr_matrix(text)
    size = len(mods)
    quiet = 4
    total = size + quiet * 2
    path = []
    for y, row in enumerate(mods):
        for x, dark in enumerate(row):
            if dark:
                path.append("M%d %dh1v1h-1z" % (x + quiet, y + quiet))
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" '
           'shape-rendering="crispEdges" role="img" aria-label="T0 viewer QR code">'
           '<rect width="%d" height="%d" fill="#ffffff"/>'
           '<path d="%s" fill="#111827"/></svg>') % (total, total, total, total, "".join(path))
    return {"svg": svg, "version": version, "mask": mask, "modules": size,
            "payload": text if isinstance(text, str) else text.decode("utf-8"),
            "ecLevel": "M", "mode": "byte"}


def verify_qr(text):
    """Independent structural check: format BCH, de-interleave, RS syndromes, payload."""
    version, mask, mods = make_qr_matrix(text)
    size = len(mods)
    # Read format bits from top-left copy.
    fmt = 0
    for i in range(6):
        fmt |= int(mods[i][8]) << i
    fmt |= int(mods[7][8]) << 6
    fmt |= int(mods[8][8]) << 7
    fmt |= int(mods[8][7]) << 8
    for i in range(9, 15):
        fmt |= int(mods[8][14 - i]) << i
    fmt ^= 0x5412
    ec_bits = (fmt >> 13) & 0b11
    decoded_mask = (fmt >> 10) & 0b111
    if ec_bits != 0b00 or decoded_mask != mask or fmt >> 15 != 0:
        return {"ok": False, "reason": "format_bch_mismatch", "ecBits": ec_bits,
                "decodedMask": decoded_mask, "expectedMask": mask}
    # Rebuild function map identically to collect data bits back in zigzag order.
    func = [[False] * size for _ in range(size)]
    def mark(x, y):
        if 0 <= x < size and 0 <= y < size:
            func[y][x] = True
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                mark(cx + dx, cy + dy)
    for i in range(size):
        mark(6, i)
        mark(i, 6)
    for i in ALIGNMENT_POS[version]:
        for j in ALIGNMENT_POS[version]:
            if (i == 6 and j == 6) or (i == 6 and j == size - 7) or (i == size - 7 and j == 6):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    mark(i + dx, j + dy)
    for i in range(9):
        if i != 6:
            mark(8, i)
            mark(i, 8)
    for i in range(8):
        mark(size - 1 - i, 8)
        mark(8, size - 1 - i)
    mark(8, size - 8)
    if version >= 7:
        for i in range(18):
            a = size - 11 + i % 3
            b = i // 3
            mark(a, b)
            mark(b, a)
    bits = []
    up = True
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            y = size - 1 - vert if up else vert
            for dx in range(2):
                x = right - dx
                if not func[y][x]:
                    bits.append(int(mods[y][x]) ^ int(_mask_fn(mask, x, y)))
        up = not up
        right -= 2
    codewords = [int("".join(str(b) for b in bits[i:i + 8]), 2)
                 for i in range(0, (len(bits) // 8) * 8, 8)]
    short_len, long_blocks, ec_len, n = _data_codewords(version)
    d_lens = [short_len + (1 if bi >= n - long_blocks else 0) for bi in range(n)]
    max_d = max(d_lens)
    d_blocks = [[] for _ in range(n)]
    e_blocks = [[] for _ in range(n)]
    pos = 0
    for i in range(max_d):
        for bi in range(n):
            if i < d_lens[bi]:
                d_blocks[bi].append(codewords[pos])
                pos += 1
    for i in range(ec_len):
        for bi in range(n):
            e_blocks[bi].append(codewords[pos])
            pos += 1
    syndromes_ok = all(not any(_rs_syndromes(d_blocks[bi] + e_blocks[bi], ec_len))
                       for bi in range(n))
    raw_bits = "".join(format(b, "08b") for db in d_blocks for b in db)
    if raw_bits[:4] != "0100":
        return {"ok": False, "reason": "mode_mismatch"}
    count_bits = 8 if version <= 9 else 16
    length = int(raw_bits[4:4 + count_bits], 2)
    decoded = bytes(int(raw_bits[4 + count_bits + 8 * i: 4 + count_bits + 8 * (i + 1)], 2)
                    for i in range(length))
    expected = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    return {"ok": syndromes_ok and decoded == expected,
            "version": version, "mask": mask, "ecLevel": "M",
            "blocks": n, "ecPerBlock": ec_len,
            "rsSyndromesZero": syndromes_ok, "payloadMatches": decoded == expected}


VENDOR_I18N = {
    "title": ("T0 数据看板 · 厂商只读观看", "T0 Data Board · Vendor Read-Only Viewer"),
    "tag": ("T0 只读快照 · VIEW ONLY", "T0 READ-ONLY SNAPSHOT · VIEW ONLY"),
    "h1": ("厂商 T0 数据看板（只读观看通道）", "Vendor T0 Data Board (Read-Only Viewer Channels)"),
    "intro": ("本页为官网后台多通道预留的本机只读视图；不提供报名、提交、导入、配置或资金操作。生产门禁 ",
              "This is the local read-only view reserved for official-backend multi-channel access; no enrollment, submission, import, configuration or fund operations. Production gate "),
    "intro2": ("，公开上线 ", ", public launch "),
    "intro3": ("，真实厂商红包到账回执 ", ", verified real vendor payout receipts "),
    "boundary": ("诚实边界（不放宽）：", "Honest boundary (never relaxed): "),
    "h2_att": ("三通道盲化互证（仅同一性）", "Three-Channel Blinded Attestation (Same-Identity Only)"),
    "submitted": ("提交数 / 三方一致", "Submissions / Tri-Consistent"),
    "wait": ("等待 / 冲突", "Awaiting / Conflicts"),
    "chain": ("哈希链完整", "Hash Chain Intact"),
    "yes": ("是", "Yes"),
    "no": ("否", "No"),
    "att_note": ("互证只表示 A/B/C 指向同一用户自管二维码素材，不发 0x31/0x32/0x33，不是支付有效或到账证明。",
                 "Attestation proves only that A/B/C point to the same user-managed QR material; no 0x31/0x32/0x33 is emitted, and it is neither account validity nor payout proof."),
    "h2_sig": ("1/2/3 单字节显示排行统计信号", "1/2/3 Single-Byte Display-Rank Statistics Signal"),
    "sig_note1": ("累计 ", "Total "),
    "sig_note2": (" 次 · 活跃小时槽 ", " events · Active hourly slots "),
    "sig_note3": (" · 链完整 ", " · Chain intact "),
    "sig_note4": ("；仅为统计触发信号，不是到账证明或排序键。",
                  "; statistics trigger only, not payout proof or a ranking key."),
    "h2_ch": ("官网后台 / 厂商观看多通道预留", "Official Backend / Vendor Viewer Multi-Channel Reservations"),
    "local_url": ("本机网址：", "Local URL: "),
    "th_channel": ("通道", "Channel"),
    "th_scope": ("范围", "Scope"),
    "th_state": ("状态", "State"),
    "th_access": ("访问性质", "Access"),
    "readonly": ("只读", "Read-only"),
    "ch_note1": ("审计哈希链长度 ", "Audit hash chain length "),
    "ch_note2": (" · 完整性 ", " · Integrity "),
    "ch_note3": (" · 外部通道激活数 0", " · External channels activated: 0"),
    "pass": ("通过", "PASS"),
    "fail": ("失败", "FAIL"),
    "watermark": ("T0 只读快照 · 非到账证明 · 非排序依据", "T0 READ-ONLY SNAPSHOT · NOT PAYOUT PROOF · NOT A RANKING KEY"),
    "langLabel": ("语言", "Language"),
    "status": ("已切换至中文", "Switched to English"),
    "scopeLoopback": ("本机回环", "Local loopback"),
}


def render_vendor_board_html(core):
    """Bilingual, accessible read-only T0 vendor viewer (no write forms, no gate unlock)."""
    att = core.TriAttestationStore().report()
    sig = core.RankSignalStore().dashboard()
    gates = core.HONEST_GATES
    ch = report(port=8770, gates=gates)
    esc = html.escape
    ov = att["overview"]
    boundary = core.build_contract()["honestBoundary"]

    def T(key):
        zh, en = VENDOR_I18N[key]
        return ('<span data-i18n="%s">%s</span>' % (key, esc(zh))), json.dumps(
            {"zh": zh, "en": en}, ensure_ascii=False)

    dictionary = {}
    def t(key):
        node, pair = T(key)
        dictionary[key] = json.loads(pair)
        return node

    channel_rows = []
    for c in ch["channels"]:
        dictionary["scope_" + c["id"]] = {"zh": c["scope"], "en": c["scope"]}
        dictionary["state_" + c["id"]] = {"zh": c["state"], "en": c["state"]}
        dictionary["label_" + c["id"]] = {"zh": c["labelZh"], "en": c.get("labelEn", c["labelZh"])}
        channel_rows.append(
            '<tr><td data-i18n="label_%s">%s</td><td data-i18n="scope_%s">%s</td>'
            '<td data-i18n="state_%s">%s</td><td data-i18n="readonly">%s</td></tr>' % (
                esc(c["id"]), esc(c["labelZh"]),
                esc(c["id"]), esc(c["scope"]),
                esc(c["id"]), esc(c["state"]),
                esc(VENDOR_I18N["readonly"][0])))
    dictionary["readonly"] = {"zh": VENDOR_I18N["readonly"][0], "en": VENDOR_I18N["readonly"][1]}
    dictionary["boundary"] = {"zh": boundary["zh"], "en": boundary["en"]}
    dictionary["boundaryLabel"] = {"zh": VENDOR_I18N["boundary"][0], "en": VENDOR_I18N["boundary"][1]}
    dictionary["yes"] = {"zh": VENDOR_I18N["yes"][0], "en": VENDOR_I18N["yes"][1]}
    dictionary["no"] = {"zh": VENDOR_I18N["no"][0], "en": VENDOR_I18N["no"][1]}
    dictionary["pass"] = {"zh": VENDOR_I18N["pass"][0], "en": VENDOR_I18N["pass"][1]}
    dictionary["fail"] = {"zh": VENDOR_I18N["fail"][0], "en": VENDOR_I18N["fail"][1]}
    dictionary["status"] = {"zh": VENDOR_I18N["status"][0], "en": VENDOR_I18N["status"][1]}

    script = """
(function(){
  var D=__DICT__, cur='zh';
  function setLang(l){
    cur=(l==='en')?'en':'zh';
    document.documentElement.lang=(cur==='zh')?'zh-CN':'en';
    var nodes=document.querySelectorAll('[data-i18n]');
    for(var i=0;i<nodes.length;i++){
      var k=nodes[i].getAttribute('data-i18n');
      if(D[k]&&D[k][cur])nodes[i].textContent=D[k][cur];
    }
    var b=document.getElementById('lang-en');
    if(b)b.setAttribute('aria-pressed',cur==='en'?'true':'false');
    var a=document.getElementById('a11y-status');
    if(a)a.textContent=D.status[cur];
  }
  var ze=document.getElementById('lang-zh'),ee=document.getElementById('lang-en');
  if(ze)ze.addEventListener('click',function(){setLang('zh');});
  if(ee)ee.addEventListener('click',function(){setLang('en');});
})();
""".replace("__DICT__", json.dumps(dictionary, ensure_ascii=False))

    page = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="__CSP__">
<meta name="referrer" content="no-referrer">
<title>__TITLE__</title>
<style>
body{margin:0;background:#f6f7f9;color:#1b2230;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:24px 20px 48px}
.card{background:#fff;border:1px solid #e4e7ec;border-radius:12px;padding:16px;margin-bottom:14px}
h1{font-size:21px;margin:0 0 6px}h2{font-size:15px;margin:0 0 8px}
.muted{color:#667085;font-size:12px}
.tag{display:inline-block;font-size:11px;padding:2px 8px;border-radius:999px;background:#eef2ff;color:#1d4ed8;margin-right:6px}
.banner{background:#fffbeb;border:1px solid #fde68a;color:#78350f;border-radius:10px;padding:11px 14px;margin:12px 0}
.kpi{font-size:24px;font-weight:650;font-variant-numeric:tabular-nums}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.mini{background:#fafbfc;border:1px solid #e4e7ec;border-radius:9px;padding:11px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:6px 7px;border-bottom:1px solid #e4e7ec}
.watermark{position:fixed;right:14px;bottom:10px;color:#94a3b8;font-size:11px;pointer-events:none}
code{background:#f2f4f7;padding:1px 5px;border-radius:4px;font-size:11px}
.langbar{display:flex;gap:6px;align-items:center;justify-content:flex-end;margin-bottom:8px}
button{font:inherit;font-size:12px;padding:4px 10px;border:1px solid #d0d5dd;border-radius:7px;background:#fff;color:#344054;cursor:pointer}
button[aria-pressed="true"]{background:#eef2ff;border-color:#1d4ed8;color:#1d4ed8}
button:focus-visible,a:focus-visible{outline:2px solid #1d4ed8;outline-offset:2px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
@media(max-width:760px){.grid{grid-template-columns:1fr}}
</style></head><body><div class="wrap">
<div class="langbar" role="group" aria-label="Language / 语言">
  <span class="muted" data-i18n="langLabel">__LANGLABEL__</span>
  <button id="lang-zh" type="button" aria-pressed="true">中文</button>
  <button id="lang-en" type="button" aria-pressed="false">English</button>
</div>
<div id="a11y-status" class="sr" role="status" aria-live="polite"></div>
<div class="card"><span class="tag" data-i18n="tag">__TAG__</span><h1 data-i18n="h1">__H1__</h1>
<p class="muted">__INTRO__<code>__GATE__</code>__INTRO2__<code>__PUBLIC__</code>__INTRO3__<code>__RECEIPTS__</code>。</p></div>
<div class="banner"><strong data-i18n="boundaryLabel">__BOUNDARY_LABEL__</strong><span data-i18n="boundary">__BOUNDARY__</span></div>
<div class="card"><h2 data-i18n="h2_att">__H2_ATT__</h2><div class="grid">
<div class="mini"><div class="muted" data-i18n="submitted">__SUBMITTED__</div><div class="kpi">__SUB__ / __TRI__</div></div>
<div class="mini"><div class="muted" data-i18n="wait">__WAIT__</div><div class="kpi">__AWAIT__ / __CONFLICT__</div></div>
<div class="mini"><div class="muted" data-i18n="chain">__CHAIN__</div><div class="kpi" data-i18n="__ATT_CHAIN_KEY__">__ATT_CHAIN__</div></div>
</div><p class="muted" data-i18n="att_note">__ATT_NOTE__</p></div>
<div class="card"><h2 data-i18n="h2_sig">__H2_SIG__</h2><div class="grid">
<div class="mini"><div class="muted">0x31</div><div class="kpi">__S1__</div></div>
<div class="mini"><div class="muted">0x32</div><div class="kpi">__S2__</div></div>
<div class="mini"><div class="muted">0x33</div><div class="kpi">__S3__</div></div>
</div><p class="muted"><span data-i18n="sig_note1">__SIG_NOTE1__</span>__TOTAL__<span data-i18n="sig_note2">__SIG_NOTE2__</span>__ACTIVE__ / __SLOTS__<span data-i18n="sig_note3">__SIG_NOTE3__</span><span data-i18n="__SIG_CHAIN_KEY__">__SIG_CHAIN__</span><span data-i18n="sig_note4">__SIG_NOTE4__</span></p></div>
<div class="card"><h2 data-i18n="h2_ch">__H2_CH__</h2>
<p class="muted"><span data-i18n="local_url">__LOCAL_URL__</span><code>__VIEWER_URL__</code></p>
<table><thead><tr><th data-i18n="th_channel">__TH_CHANNEL__</th><th data-i18n="th_scope">__TH_SCOPE__</th><th data-i18n="th_state">__TH_STATE__</th><th data-i18n="th_access">__TH_ACCESS__</th></tr></thead><tbody>__CHANNEL_ROWS__</tbody></table>
<p class="muted"><span data-i18n="ch_note1">__CH_NOTE1__</span>__CHAIN_LEN__<span data-i18n="ch_note2">__CH_NOTE2__</span><span data-i18n="__CH_OK_KEY__">__CH_OK__</span><span data-i18n="ch_note3">__CH_NOTE3__</span></p></div>
<div class="watermark" data-i18n="watermark">__WATERMARK__</div>
</div><script>__SCRIPT__</script></body></html>"""
    att_chain_key = "yes" if ov["chainIntegrityVerified"] else "no"
    sig_chain_key = "yes" if sig["chainIntegrityVerified"] else "no"
    ch_ok_key = "pass" if ch["auditChain"]["integrityVerified"] else "fail"
    replacements = {
        "__TITLE__": esc(VENDOR_I18N["title"][0]),
        "__LANGLABEL__": esc(VENDOR_I18N["langLabel"][0]),
        "__TAG__": esc(VENDOR_I18N["tag"][0]),
        "__H1__": esc(VENDOR_I18N["h1"][0]),
        "__INTRO__": esc(VENDOR_I18N["intro"][0]),
        "__GATE__": esc(gates["productionReadinessGate"]),
        "__INTRO2__": esc(VENDOR_I18N["intro2"][0]),
        "__PUBLIC__": "false" if not gates["publicLaunchAllowed"] else "true",
        "__INTRO3__": esc(VENDOR_I18N["intro3"][0]),
        "__RECEIPTS__": str(gates["realVendorPayoutReceiptsNow"]),
        "__BOUNDARY_LABEL__": esc(VENDOR_I18N["boundary"][0]),
        "__BOUNDARY__": esc(boundary["zh"]),
        "__H2_ATT__": esc(VENDOR_I18N["h2_att"][0]),
        "__SUBMITTED__": esc(VENDOR_I18N["submitted"][0]),
        "__WAIT__": esc(VENDOR_I18N["wait"][0]),
        "__CHAIN__": esc(VENDOR_I18N["chain"][0]),
        "__SUB__": str(ov["submissions"]),
        "__TRI__": str(ov["triPairedConsistent"]),
        "__AWAIT__": str(ov["awaitingCounterpart"]),
        "__CONFLICT__": str(ov["conflicts"]),
        "__ATT_CHAIN_KEY__": att_chain_key,
        "__ATT_CHAIN__": esc(VENDOR_I18N[att_chain_key][0]),
        "__ATT_NOTE__": esc(VENDOR_I18N["att_note"][0]),
        "__H2_SIG__": esc(VENDOR_I18N["h2_sig"][0]),
        "__S1__": str(sig["signalCounts"]["1"]),
        "__S2__": str(sig["signalCounts"]["2"]),
        "__S3__": str(sig["signalCounts"]["3"]),
        "__SIG_NOTE1__": esc(VENDOR_I18N["sig_note1"][0]),
        "__TOTAL__": str(sig["totalSignals"]),
        "__SIG_NOTE2__": esc(VENDOR_I18N["sig_note2"][0]),
        "__ACTIVE__": str(sig["activeHourlySlots"]),
        "__SLOTS__": str(sig["hourlySlots"]),
        "__SIG_NOTE3__": esc(VENDOR_I18N["sig_note3"][0]),
        "__SIG_CHAIN_KEY__": sig_chain_key,
        "__SIG_CHAIN__": esc(VENDOR_I18N[sig_chain_key][0]),
        "__SIG_NOTE4__": esc(VENDOR_I18N["sig_note4"][0]),
        "__H2_CH__": esc(VENDOR_I18N["h2_ch"][0]),
        "__LOCAL_URL__": esc(VENDOR_I18N["local_url"][0]),
        "__VIEWER_URL__": esc(viewer_url(8770, "loopback_url")),
        "__TH_CHANNEL__": esc(VENDOR_I18N["th_channel"][0]),
        "__TH_SCOPE__": esc(VENDOR_I18N["th_scope"][0]),
        "__TH_STATE__": esc(VENDOR_I18N["th_state"][0]),
        "__TH_ACCESS__": esc(VENDOR_I18N["th_access"][0]),
        "__CHANNEL_ROWS__": "".join(channel_rows),
        "__CH_NOTE1__": esc(VENDOR_I18N["ch_note1"][0]),
        "__CHAIN_LEN__": str(ch["auditChain"]["length"]),
        "__CH_NOTE2__": esc(VENDOR_I18N["ch_note2"][0]),
        "__CH_OK_KEY__": ch_ok_key,
        "__CH_OK__": esc(VENDOR_I18N[ch_ok_key][0]),
        "__CH_NOTE3__": esc(VENDOR_I18N["ch_note3"][0]),
        "__WATERMARK__": esc(VENDOR_I18N["watermark"][0]),
        "__SCRIPT__": script,
    }
    for key, val in replacements.items():
        page = page.replace(key, val)
    csp = core.csp_for_html(page) if hasattr(core, "csp_for_html") else (
        "default-src 'none'; script-src 'none'; style-src 'none'; connect-src 'self'")
    return page.replace("__CSP__", csp)
