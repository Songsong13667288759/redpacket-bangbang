#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Redpacket Bangbang - standalone, zero-dependency local program.

Extracted from T0Buddy's "红包霸榜" business line into an independent program:
  * A/B/C three-channel blinded QR attestation (rev60 protocol, same-identity only)
  * 1/2/3 single-byte display-rank statistics signal (rev57 protocol, 8760 hourly slots)
  * Split-board dashboard: attestation board, byte-statistics board, lineage/boundary board

Design invariants (unchanged from the source lineage, never relaxed):
  * Python standard library only; loopback 127.0.0.1 only; zero external network calls.
  * No QR originals, no plaintext PII, no local salt, no account text is accepted or stored.
  * 1/2/3 bytes are display-rank statistics triggers ONLY: not settlement proof,
    not a ranking key, not a gate unlock, and never emitted by attestation.
  * Three-way blinded attestation proves only that A/B/C point to the SAME
    user-managed QR material; it is NOT payment-account validity or payout proof.
  * Objective TOP100 is untouched; vendor decides redpacket grants at its own
    discretion within 365 days; assistant performs zero external actions.
  * productionCollectionEnabled=false, productionReadinessGate=blocked,
    publicLaunchAllowed=false, realVendorPayoutReceiptsNow=0.

Usage:
  python3 redpacket_bangbang.py --serve [--port 8770]
  python3 redpacket_bangbang.py --verify
  python3 redpacket_bangbang.py --status
  python3 redpacket_bangbang.py --render-dashboard
"""
import argparse
import collections
import datetime
import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import industry_top100 as IND  # noqa: E402
import plugin_host as HOSTMOD  # noqa: E402
import vendor_channels as VENDOR  # noqa: E402
import ai_vendor_revenue as REVENUE  # noqa: E402
import three_leaderboards as LB  # noqa: E402
import user_safety as USER_SAFETY  # noqa: E402
import quality_audit as AUDIT  # noqa: E402
CONTRACT = os.path.join(HERE, "contract.json")
ACCEPTANCE = os.path.join(HERE, "acceptance.json")
DASHBOARD = os.path.join(HERE, "dashboard.html")

SCHEMA = "redpacket-bangbang/1"
AT = "2026-12-29T13:33:00+08:00"
TZ8 = datetime.timezone(datetime.timedelta(hours=8))
EPOCH = datetime.date(2026, 1, 1)
DAYS, HOURS = 365, 24
SLOTS = DAYS * HOURS
GENESIS = "0" * 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ATT_ID = re.compile(r"^ATT-[0-9A-F]{12}$")
SOURCES3 = ("local_user_client", "official_enrollment", "redpacket_rank_display")
SOURCE_LABELS = {
    "local_user_client": ("A · 本地用户端收款码", "A · Local user client QR"),
    "official_enrollment": ("B · 官网自助报名 P02", "B · Official site enrollment P02"),
    "redpacket_rank_display": ("C · 红包霸榜本地展示页", "C · Local rank display"),
}
CHANNELS = ("wechat_pay", "alipay")
MATERIALS = ("name", "phone", "workScreenshot", "deployScreenshot")
LOCAL_C_KEY = "T0BUDDY_REDPACKET_PAYEE_C_V1"
RANK_TO_BYTE = {1: b"1", 2: b"2", 3: b"3"}
BYTE_TO_RANK = {b"1": 1, b"2": 2, b"3": 3}
RANK_TO_HEX = {1: "0x31", 2: "0x32", 3: "0x33"}
FORBIDDEN = (
    "qrImage", "qrBase64", "qrData", "qrFile", "screenshot", "screenshotBase64",
    "image", "account", "accountText", "nameText", "phoneText", "namePlain",
    "phonePlain", "salt", "saltHex", "saltBytes", "rankBytes", "rankByte",
    "signalByte", "byte1", "byte2", "byte3",
)
DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Route namespace is independent of T0Buddy's /api/v5/* so both can coexist on loopback.
ATTEST_ENDPOINT = "/api/bangbang/attestation"
ATTEST_COUNTERPART = ATTEST_ENDPOINT + "/counterpart"
ATTEST_REPORT = ATTEST_ENDPOINT + "/report"
SIGNAL_ENDPOINT = "/api/bangbang/rank-signal"
SIGNAL_DASHBOARD = SIGNAL_ENDPOINT + "/dashboard"
BOARDS_ENDPOINT = "/api/bangbang/boards"
STATUS_ENDPOINT = "/api/bangbang/status"
IND_BASE = "/api/bangbang/industry-top100"
IND_CATALOG = IND_BASE + "/catalog"
IND_SELECTION = IND_BASE + "/selection"
IND_IMPORT = IND_BASE + "/import"
IND_REPORT = IND_BASE + "/report"
HOST_BASE = "/api/bangbang/plugin-host"
HOST_REPORT = HOST_BASE + "/report"
HOST_REGISTER = HOST_BASE + "/register"
HOST_UNREGISTER = HOST_BASE + "/unregister"
HOST_ENABLED = HOST_BASE + "/enabled"
HOST_LAYOUT = HOST_BASE + "/layout"
VENDOR_BASE = "/api/bangbang/vendor-channels"
VENDOR_REPORT = VENDOR_BASE + "/report"
VENDOR_CONFIGURE = VENDOR_BASE + "/configure"
VENDOR_QR = VENDOR_BASE + "/qr.svg"
VENDOR_VIEW = "/vendor/t0-board"
REVENUE_BASE = "/api/bangbang/revenue"
REVENUE_REPORT = REVENUE_BASE + "/report"
REVENUE_CONFIGURE = REVENUE_BASE + "/configure"
REVENUE_RECORD = REVENUE_BASE + "/record"
REVENUE_EXPORT = REVENUE_BASE + "/export"
LB_BASE = "/api/bangbang/leaderboards"
LB_CATALOG = LB_BASE + "/catalog"
LB_REPORT = LB_BASE + "/report"
LB_SELECTION = LB_BASE + "/selection"
LB_IMPORT = LB_BASE + "/import"
LB_RESERVE_CONFIGURE = LB_BASE + "/reserve/configure"
QUALITY_BASE = "/api/bangbang/quality"
QUALITY_AUDIT = QUALITY_BASE + "/audit"
RELEASE_BASE = "/api/bangbang/release"
RELEASE_REPORT = RELEASE_BASE + "/report"
RELEASE_MANIFEST = RELEASE_BASE + "/manifest"
RELEASE_HEALTH = RELEASE_BASE + "/health"
RELEASE_BUNDLE = RELEASE_BASE + "/bundle"
RELEASE_API_SPEC = RELEASE_BASE + "/api-spec"
RELEASE_PROVENANCE = RELEASE_BASE + "/provenance"
RELEASE_OBSERVABILITY = RELEASE_BASE + "/observability"
RELEASE_OWNER_BACKUP = RELEASE_BASE + "/owner-backup-policy"
MARKET_BASE = "/api/bangbang/market"
MARKET_RESEARCH = MARKET_BASE + "/research"
MARKET_ANALYSIS = MARKET_BASE + "/analysis"
MARKET_PERMISSIONS = MARKET_BASE + "/permissions"
MARKET_TRUST = MARKET_BASE + "/trust"
DATA_BASE = "/api/bangbang/data"
DATA_AUDIT = DATA_BASE + "/audit"
USER_SAFETY_BASE = "/api/bangbang/user-safety"
USER_SAFETY_POSTURE = USER_SAFETY_BASE + "/posture"
USER_SAFETY_PREFLIGHT = USER_SAFETY_BASE + "/preflight"
USER_SAFETY_ERASE = USER_SAFETY_BASE + "/erase"
USER_SAFETY_LIFECYCLE = USER_SAFETY_BASE + "/lifecycle"
USER_SAFETY_LIFECYCLE_DRILL = USER_SAFETY_BASE + "/lifecycle/drill"
ADMISSION_BASE = "/api/bangbang/plugin-admission"
ADMISSION_REPORT = ADMISSION_BASE + "/report"
ADMISSION_PREFLIGHT = ADMISSION_BASE + "/preflight"
ADMISSION_AUTHORIZE = ADMISSION_BASE + "/authorize"
GLOBAL_STANDARDS_BASE = "/api/bangbang/global-standards"
GLOBAL_STANDARDS_REPORT = GLOBAL_STANDARDS_BASE + "/report"
RUNTIME_GUARD_BASE = "/api/bangbang/runtime-guard"
RUNTIME_GUARD_POSTURE = RUNTIME_GUARD_BASE + "/posture"
RUNTIME_GUARD_REPLAY = RUNTIME_GUARD_BASE + "/replay"
DATA_RETENTION_BASE = "/api/bangbang/data-retention"
DATA_RETENTION_POSTURE = DATA_RETENTION_BASE + "/posture"
DATA_RETENTION_PREVIEW = DATA_RETENTION_BASE + "/preview"
CONSENT_BASE = "/api/bangbang/consent-governance"
CONSENT_POSTURE = CONSENT_BASE + "/posture"
CONSENT_EVALUATE = CONSENT_BASE + "/evaluate"
CONSENT_REPLAY = CONSENT_BASE + "/replay"
CAPABILITY_BASE = "/api/bangbang/capability-sandbox"
CAPABILITY_POSTURE = CAPABILITY_BASE + "/posture"
CAPABILITY_EVALUATE = CAPABILITY_BASE + "/evaluate"
CAPABILITY_REPLAY = CAPABILITY_BASE + "/replay"
LEDGER_INTEGRITY_BASE = "/api/bangbang/ledger-integrity"
LEDGER_INTEGRITY_POSTURE = LEDGER_INTEGRITY_BASE + "/posture"
LEDGER_INTEGRITY_INVENTORY = LEDGER_INTEGRITY_BASE + "/inventory"
LEDGER_INTEGRITY_DRILL = LEDGER_INTEGRITY_BASE + "/drill"
IMPORT_SCANNER_BASE = "/api/bangbang/import-scanner"
IMPORT_SCANNER_POSTURE = IMPORT_SCANNER_BASE + "/posture"
IMPORT_SCANNER_SCAN = IMPORT_SCANNER_BASE + "/scan"
CHAIN_MERKLE_BASE = "/api/bangbang/chain-merkle"
CHAIN_MERKLE_POSTURE = CHAIN_MERKLE_BASE + "/posture"
CHAIN_MERKLE_PROOF = CHAIN_MERKLE_BASE + "/proof"
CHAIN_MERKLE_VERIFY = CHAIN_MERKLE_BASE + "/verify"
RELEASE_ATTESTATION_BASE = RELEASE_BASE + "/attestation"
RELEASE_ATTESTATION_POSTURE = RELEASE_ATTESTATION_BASE + "/posture"
RELEASE_ATTESTATION_PROOF = RELEASE_ATTESTATION_BASE + "/proof"
RELEASE_ATTESTATION_VERIFY = RELEASE_ATTESTATION_BASE + "/verify"

# Overseas release-grade browser hardening: strictly loopback, no third-party
# origin, no framing, no external fetches, no persistent storage of PII.
# CSP is hash-locked per HTML document (no 'unsafe-inline'); non-HTML responses
# default to script-src 'none'; style-src 'none'.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'none'; style-src 'none'; "
        "img-src 'self' data: blob:; connect-src 'self'; font-src 'none'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cache-Control": "no-store",
}
MAX_PATH_LEN = 512
MAX_QUERY_LEN = 512
MAX_BODY_BYTES = 65536
# User-safety input hardening: bounded JSON structure prevents parser exhaustion,
# duplicate-key parameter pollution and non-finite numeric smuggling (SEC-19).
JSON_INPUT_LIMITS = {
    "maxDepth": 24,
    "maxObjectKeys": 512,
    "maxArrayItems": 2048,
    "maxStringChars": 16384,
    "maxNodes": 8192,
}
SOCKET_READ_TIMEOUT = 5.0
MAX_REQUESTS_PER_WINDOW = 1200
RATE_WINDOW_SECONDS = 60
OBSERVABILITY_POLICY = {
    "persistentLogs": False,
    "recordsHeaders": False,
    "recordsQueryStrings": False,
    "recordsRequestBodies": False,
    "recordsPii": False,
    "recordsSalt": False,
    "recordsQrOriginals": False,
    "countersOnlyInMemory": True,
    "unlocksNoGate": True,
}
ALLOWED_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")
ALLOWED_METHODS = "GET, POST"

HONEST_GATES = {
    "threeWayBlindedAttestationWired": True,
    "rankToByteWired": True,
    "userSelectedIndustryTop100": True,
    "industryTop100NotRedpacketRankingKey": True,
    "userDragAndDropLayout": True,
    "vendorChannelsReserved": True,
    "vendorViewerReadOnly": True,
    "vendorPublicChannelsEnabled": False,
    "vendorAutoExternalPublish": False,
    "vendorQrContainsPlaintextPii": False,
    "vendorQrContainsRankBytes": False,
    "aiVendorRevenueChannelsReserved": True,
    "revenueClaimsUserConfirmedOnly": True,
    "assistantRevenueGenerated": 0,
    "paymentCollectionDelegated": False,
    "revenueAffectsRedpacketRanking": False,
    "externalRevenueActions": 0,
    "threeMainLeaderboardsSeparated": True,
    "threeReserveLeaderboardSlotsPreallocated": True,
    "reserveLeaderboardsOwnerActivationOnly": True,
    "threeLeaderboardsUrlsNeverFetched": True,
    "threeLeaderboardsNotRedpacketRankingKey": True,
    "thirdPartyCodeExecution": False,
    "loopbackOnly": True,
    "externalNetworkRequests": 0,
    "assistantExternalCommunications": 0,
    "plaintextPiiStored": False,
    "qrOriginalsStored": False,
    "saltUploaded": False,
    "commitmentStored": False,
    "rankBytesEmittedByAttestation": 0,
    "isPaymentValidityProof": False,
    "isSettlementProof": False,
    "isRankingKey": False,
    "signalIsSettlementProof": False,
    "signalIsRankingKey": False,
    "signalIsGateUnlock": False,
    "objectiveRankingMutable": False,
    "frozenProductCopyAndVisualChanged": False,
    "p01DedicatedQrProvisioned": False,
    "vendorApprovalReceipts": 0,
    "realVendorPayoutReceiptsNow": 0,
    "productionCollectionEnabled": False,
    "productionReadinessGate": "blocked",
    "publicLaunchAllowed": False,
    "ownerSignoffSlotsApplicable": False,
    "qualityScoreIsGate": False,
    "releaseEvidenceIsGate": False,
    "marketResearchIsRankingKey": False,
    "marketResearchExternalFetch": 0,
    "leastPrivilegePluginManifest": True,
    "trustSignalsUnlockNoGate": False,
    "cspHashLocked": True,
    "atomicLedgerWrites": True,
    "jsonInputHardening": True,
    "userSafetyEraseUnlocksNoGate": True,
    "userSafetyRedLinesNeverRelaxed": True,
    "pluginAdmissionStaticGuard": True,
    "pluginAdmissionUnlocksNoGate": True,
    "localLifecycleDrillUnlocksNoGate": True,
    "runtimeGuardEnforced": True,
    "runtimeGuardReplayUnlocksNoGate": True,
    "dataRetentionPolicyUnlocksNoGate": True,
    "consentGovernanceEnforced": True,
    "consentNeverUnlocksBlockedGate": True,
    "consentGovernanceUnlocksNoGate": True,
    "capabilitySandboxEnforced": True,
    "capabilityDenyByDefault": True,
    "capabilitySandboxUnlocksNoGate": True,
    "durableAtomicLedgerWrites": True,
    "ledgerIntegrityUnlocksNoGate": True,
    "importScannerEnforced": True,
    "importScannerExecutesNoUserCode": True,
    "importScannerUnlocksNoGate": True,
    "chainMerklePersistsNoPii": True,
    "chainMerkleUnlocksNoGate": True,
    "releaseAttestationCrossReportVerifiable": True,
    "releaseAttestationDetectsDrift": True,
    "releaseAttestationUnlocksNoGate": True,
    "cliHttpAuditChainParity": True,
    "fullDataAuditIsGate": False,
    "releaseEngineeringIsGate": False,
}


def now():
    return datetime.datetime.now(TZ8).isoformat(timespec="seconds")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _json_max_depth(text):
    """Linear, non-recursive bracket depth scan (ignores brackets inside strings)."""
    depth = 0
    deepest = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
        elif ch in "]}":
            depth = max(0, depth - 1)
    return deepest


def parse_safe_json(text):
    """Strict JSON parser with bounded depth/size, no duplicate keys and no NaN/Inf."""
    limits = JSON_INPUT_LIMITS
    if isinstance(text, (bytes, bytearray)):
        text = text.decode("utf-8")
    if not isinstance(text, str):
        raise ValueError("invalid_json_text")
    if _json_max_depth(text) > limits["maxDepth"]:
        raise ValueError("json_depth_exceeded")

    def _pairs(pairs):
        if len(pairs) > limits["maxObjectKeys"]:
            raise ValueError("json_object_too_large")
        seen = set()
        out = {}
        for key, value in pairs:
            if key in seen:
                raise ValueError("duplicate_json_key")
            seen.add(key)
            out[key] = value
        return out

    def _constant(_value):
        raise ValueError("non_finite_json_number")

    obj = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
    nodes = [0]

    def _walk(value, depth):
        nodes[0] += 1
        if nodes[0] > limits["maxNodes"]:
            raise ValueError("json_node_limit_exceeded")
        if depth > limits["maxDepth"]:
            raise ValueError("json_depth_exceeded")
        if isinstance(value, str):
            if len(value) > limits["maxStringChars"]:
                raise ValueError("json_string_too_long")
        elif isinstance(value, dict):
            if len(value) > limits["maxObjectKeys"]:
                raise ValueError("json_object_too_large")
            for key, child in value.items():
                if len(key) > limits["maxStringChars"]:
                    raise ValueError("json_string_too_long")
                _walk(child, depth + 1)
        elif isinstance(value, list):
            if len(value) > limits["maxArrayItems"]:
                raise ValueError("json_array_too_large")
            for child in value:
                _walk(child, depth + 1)

    _walk(obj, 1)
    return obj


def root_hash(obj):
    body = {k: v for k, v in obj.items() if k not in ("rootSha256", "generatedAt")}
    return hashlib.sha256(jdump(body).encode("utf-8")).hexdigest()


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def csp_for_html(body):
    """Hash-lock every inline <script>/<style> block; never allow unsafe-inline."""
    text = body.decode("utf-8") if isinstance(body, (bytes, bytearray)) else str(body)

    def _sources(tag):
        out = []
        for m in re.finditer(r"<%s\b[^>]*>([\s\S]*?)</%s>" % (tag, tag), text, re.I):
            digest = base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode("ascii")
            out.append("'sha256-%s'" % digest)
        return " ".join(sorted(set(out))) if out else "'none'"

    return ("default-src 'none'; script-src %s; style-src %s; "
            "img-src 'self' data: blob:; connect-src 'self'; font-src 'none'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            % (_sources("script"), _sources("style")))


def atomic_write_text(path, text):
    """Durably write reports/ledgers via fsync + os.replace + directory fsync.

    Semantically identical JSON regenerations keep the existing bytes so
    timestamp-only refreshes never cause false self-hash drift in offline CI;
    full-document self-hash verification still covers every stored byte.
    """
    import durable_io as DURABLE
    ok = DURABLE.atomic_write_text(path, text)
    return DURABLE.fsync_dir(os.path.dirname(os.path.abspath(path))) and ok


def _check_salt(salt_hex):
    if not isinstance(salt_hex, str) or not re.fullmatch(r"[0-9a-f]{32}(?:[0-9a-f]{32})?", salt_hex.lower()):
        raise ValueError("salt must be 16 or 32 bytes in hex")
    return salt_hex.lower()


def account_digest(salt_hex, account):
    s = _check_salt(salt_hex)
    if not isinstance(account, str) or not account.strip():
        raise ValueError("account must be a non-empty string")
    return sha_hex(s + "|" + account.strip())


def commitment(salt_hex, channel, qr_image_sha256, account):
    s = _check_salt(salt_hex)
    if channel not in CHANNELS:
        raise ValueError("channel must be wechat_pay or alipay")
    if not isinstance(qr_image_sha256, str) or not HEX64.fullmatch(qr_image_sha256.lower()):
        raise ValueError("qrImageSha256 must be 64 hex chars")
    msg = "|".join((channel, qr_image_sha256.lower(),
                    account_digest(s, account))).encode("utf-8")
    return hmac.new(bytes.fromhex(s), msg, hashlib.sha256).hexdigest()


def attestation_id(salt_hex, channel, qr_image_sha256, account):
    s = _check_salt(salt_hex)
    c = commitment(s, channel, qr_image_sha256, account)
    return "ATT-" + sha_hex(c + "|" + s).upper()[:12]


def validate_submission(body):
    if not isinstance(body, dict):
        raise ValueError("payload must be a JSON object")
    for k in FORBIDDEN:
        if k in body:
            raise ValueError("raw personal data / media / salt / rank bytes forbidden: %s" % k)
    source = body.get("source")
    if source not in SOURCES3:
        raise ValueError("source must be one of %s" % (", ".join(SOURCES3),))
    channel = body.get("channel")
    if channel not in CHANNELS:
        raise ValueError("channel must be wechat_pay or alipay")
    for k in ("qrSha256", "accountDigest", "commitment"):
        v = body.get(k)
        if not isinstance(v, str) or not HEX64.fullmatch(v.lower()):
            raise ValueError("%s must be 64 hex chars" % k)
    aid = body.get("attestationId")
    if not isinstance(aid, str) or not ATT_ID.fullmatch(aid):
        raise ValueError("attestationId must be ATT- plus 12 uppercase hex chars")
    expected = body.get("expectedCommitment")
    if expected is not None:
        if not isinstance(expected, str) or not HEX64.fullmatch(expected.lower()):
            raise ValueError("expectedCommitment must be 64 hex chars")
    nonce = body.get("nonce", "")
    if not isinstance(nonce, str) or len(nonce) > 128:
        raise ValueError("nonce must be a short string")
    rec = {
        "source": source, "channel": channel,
        "qrSha256": body["qrSha256"].lower(),
        "accountDigest": body["accountDigest"].lower(),
        "commitment": body["commitment"].lower(),
        "attestationId": aid,
        "expectedCommitment": expected.lower() if expected else None,
    }
    if source == "official_enrollment":
        if body.get("path") != "P02":
            raise ValueError("attestation applies to P02 user-managed QR path only")
        mats = body.get("materials")
        if not isinstance(mats, dict):
            raise ValueError("materials must be an object for official_enrollment")
        for k in MATERIALS:
            if type(mats.get(k)) is not bool:
                raise ValueError("material flag %s must be boolean" % k)
        rec["path"] = "P02"
        rec["materials"] = {k: bool(mats[k]) for k in MATERIALS}
        rec["materialsComplete"] = all(mats[k] for k in MATERIALS)
    elif source == "redpacket_rank_display":
        if body.get("path") != "local_rank_display":
            raise ValueError("rank display attestation path must be local_rank_display")
        if body.get("emitsRankBytes") is not False:
            raise ValueError("rank display attestation must never emit 0x31/0x32/0x33")
        if body.get("localStorageKey") != LOCAL_C_KEY:
            raise ValueError("rank display attestation localStorageKey mismatch")
        rec["path"] = "local_rank_display"
        rec["materials"] = None
        rec["materialsComplete"] = None
        rec["emitsRankBytes"] = False
    else:
        rec["path"] = "local_user_client"
        rec["materials"] = None
        rec["materialsComplete"] = None
    return rec


class TriAttestationStore:
    """Thread-safe A/B/C blinded same-identity attestation with SHA-256 chain."""

    def __init__(self):
        self._lock = threading.RLock()
        self._pending = {}
        self.records = []
        self.head = GENESIS

    def submit(self, body):
        rec = validate_submission(body)
        at = now()
        with self._lock:
            seq = len(self.records) + 1
            aid = rec["attestationId"]
            pending = self._pending.get(aid)
            state = "awaiting_counterpart"
            pair_seq = None
            paired = False
            sources_confirmed = 1
            reason = "等待其余通道提交相同盲化承诺（三通道互证）"
            if rec["expectedCommitment"] is not None and rec["expectedCommitment"] != rec["commitment"]:
                state = "conflict"
                reason = "本地预期承诺与本次提交承诺不一致"
            elif pending is None:
                self._pending[aid] = {
                    "commitment": rec["commitment"],
                    "channel": rec["channel"],
                    "sources": {rec["source"]: at},
                }
            elif rec["source"] in pending["sources"]:
                state = "conflict"
                reason = "同一通道重复提交，未形成三通道互证"
            elif pending["commitment"] != rec["commitment"] or pending["channel"] != rec["channel"]:
                state = "conflict"
                reason = "通道盲化承诺或支付渠道不一致"
            else:
                pending["sources"][rec["source"]] = at
                sources_confirmed = len(pending["sources"])
                if sources_confirmed == len(SOURCES3):
                    del self._pending[aid]
                    state = "tri_paired_consistent"
                    paired = True
                    pair_seq = seq
                    reason = "三通道在本机盲化承诺上三方一致（不等于支付渠道有效性或到账证明）"
            entry = {
                "seq": seq, "at": at, "attestationId": aid,
                "source": rec["source"], "channel": rec["channel"],
                "path": rec["path"], "state": state, "pairSeq": pair_seq,
                "sourcesConfirmed": sources_confirmed,
                "materialsComplete": rec["materialsComplete"],
                "emitsRankBytes": rec.get("emitsRankBytes", False),
                "commitmentStored": False, "qrOriginalStored": False,
                "plaintextPiiStored": False, "saltUploaded": False,
                "reason": reason, "prevSha256": self.head,
            }
            entry["sha256"] = sha_hex(jdump({k: v for k, v in entry.items() if k != "sha256"}))
            self.records.append(entry)
            self.head = entry["sha256"]
            return {
                "ok": True, "seq": seq, "attestationId": aid, "state": state,
                "pairSeq": pair_seq, "pairedConsistent": paired,
                "sourcesConfirmed": sources_confirmed, "sourcesRequired": len(SOURCES3),
                "reason": reason, "chainHead": self.head,
                "isPaymentValidityProof": False, "isSettlementProof": False,
                "isRankingKey": False,
            }

    def verify_counterpart(self, body):
        if not isinstance(body, dict):
            raise ValueError("payload must be a JSON object")
        for k in FORBIDDEN:
            if k in body:
                raise ValueError("forbidden field: %s" % k)
        aid = body.get("attestationId")
        expected_pair_seq = body.get("pairSeq")
        if not isinstance(aid, str) or not ATT_ID.fullmatch(aid):
            raise ValueError("invalid attestationId")
        if expected_pair_seq is not None and type(expected_pair_seq) is not int:
            raise ValueError("pairSeq must be an integer when provided")
        with self._lock:
            matches = [r for r in self.records
                       if r["attestationId"] == aid and r["state"] == "tri_paired_consistent"]
            if not matches:
                return {"ok": True, "counterpartConfirmed": False,
                        "sourcesConfirmed": 0, "sourcesRequired": len(SOURCES3),
                        "reason": "未找到已三方互证回执", "isSettlementProof": False}
            paired = matches[-1]
            confirmed = (expected_pair_seq is None or expected_pair_seq == paired["seq"])
            return {
                "ok": True, "counterpartConfirmed": confirmed,
                "attestationId": aid, "pairSeq": paired["seq"],
                "channel": paired["channel"],
                "sourcesConfirmed": len(SOURCES3) if confirmed else 0,
                "sourcesRequired": len(SOURCES3),
                "reason": ("本机编号与后台三方互证回执一致（不等于支付渠道有效性或到账证明）"
                           if confirmed else "pairSeq 与后台三方互证回执不一致"),
                "isSettlementProof": False,
            }

    def verify_chain(self):
        with self._lock:
            prev = GENESIS
            for rec in self.records:
                body = {k: v for k, v in rec.items() if k != "sha256"}
                if body["prevSha256"] != prev:
                    return False
                if sha_hex(jdump(body)) != rec["sha256"]:
                    return False
                prev = rec["sha256"]
            return prev == self.head

    def report(self):
        with self._lock:
            states = ("awaiting_counterpart", "tri_paired_consistent", "conflict")
            counts = {s: 0 for s in states}
            per_source = {s: {"submissions": 0, "paired": 0, "awaiting": 0, "conflicts": 0}
                          for s in SOURCES3}
            for r in self.records:
                counts[r["state"]] += 1
                st = per_source.get(r["source"])
                if st:
                    st["submissions"] += 1
                    if r["state"] == "tri_paired_consistent":
                        st["paired"] += 1
                    elif r["state"] == "awaiting_counterpart":
                        st["awaiting"] += 1
                    else:
                        st["conflicts"] += 1
            channels = []
            for s in SOURCES3:
                zh, en = SOURCE_LABELS[s]
                channels.append({
                    "source": s, "labelZh": zh, "labelEn": en,
                    "submissions": per_source[s]["submissions"],
                    "paired": per_source[s]["paired"],
                    "awaiting": per_source[s]["awaiting"],
                    "conflicts": per_source[s]["conflicts"],
                })
            return {
                "schema": SCHEMA + "/attestation-report",
                "sourcesRequired": len(SOURCES3),
                "channels": channels,
                "overview": {
                    "submissions": len(self.records),
                    "triPairedConsistent": counts["tri_paired_consistent"],
                    "awaitingCounterpart": counts["awaiting_counterpart"],
                    "conflicts": counts["conflict"],
                    "pendingInMemory": len(self._pending),
                    "chainLength": len(self.records),
                    "chainHead": self.head,
                    "chainIntegrityVerified": self.verify_chain(),
                },
                "recentEvents": [
                    {k: r[k] for k in ("seq", "attestationId", "source", "channel",
                                       "state", "pairSeq", "sourcesConfirmed")}
                    for r in reversed(self.records[-30:])
                ],
                "gates": {
                    "threeWayBlindedAttestationWired": True,
                    "rankBytesEmittedByAttestation": 0,
                    "isPaymentValidityProof": False,
                    "isSettlementProof": False,
                    "isRankingKey": False,
                    "qrOriginalsStored": False,
                    "plaintextPiiStored": False,
                    "saltUploaded": False,
                    "realVendorPayoutReceiptsNow": 0,
                    "productionCollectionEnabled": False,
                    "productionReadinessGate": "blocked",
                    "publicLaunchAllowed": False,
                },
            }


def rank_for_frame(frame):
    if isinstance(frame, str):
        raise ValueError("frame must be raw bytes, not text")
    if not isinstance(frame, (bytes, bytearray)) or len(frame) != 1:
        raise ValueError("frame must be exactly 1 byte")
    if bytes(frame) not in BYTE_TO_RANK:
        raise ValueError("frame byte must be 0x31, 0x32 or 0x33")
    return BYTE_TO_RANK[bytes(frame)]


def frame_for_rank(rank):
    if isinstance(rank, bool) or not isinstance(rank, int) or rank not in RANK_TO_BYTE:
        raise ValueError("rank must be an integer 1, 2 or 3")
    return RANK_TO_BYTE[rank]


class RankSignalStore:
    """Thread-safe 8760-hourly-slot statistics store with 1-byte hash chain."""

    def __init__(self):
        self._lock = threading.RLock()
        self.slots = [[0] * HOURS for _ in range(DAYS)]
        self.slot_breakdown = {}
        self.counts = {"1": 0, "2": 0, "3": 0}
        self.events = []
        self.head = GENESIS

    def ingest(self, frame):
        rank = rank_for_frame(frame)
        ts = datetime.datetime.now(TZ8)
        day_index = (ts.date() - EPOCH).days % DAYS
        hour = ts.hour
        slot_index = day_index * HOURS + hour
        with self._lock:
            seq = len(self.events) + 1
            body = {
                "seq": seq, "at": ts.isoformat(timespec="seconds"), "rank": rank,
                "byteHex": RANK_TO_HEX[rank], "dayIndex": day_index, "hour": hour,
                "slotIndex": slot_index, "prevSha256": self.head,
            }
            digest = hashlib.sha256(jdump(body).encode("utf-8")).hexdigest()
            body["sha256"] = digest
            self.events.append(body)
            self.head = digest
            self.slots[day_index][hour] += 1
            self.counts[str(rank)] += 1
            slot_key = "%d:%02d" % (day_index, hour)
            bd = self.slot_breakdown.setdefault(slot_key, {"1": 0, "2": 0, "3": 0})
            bd[str(rank)] += 1
            return {
                "ok": True, "receivedBytes": 1, "rank": rank,
                "byteHex": RANK_TO_HEX[rank], "dayIndex": day_index, "hour": hour,
                "slotIndex": slot_index, "seq": seq, "chainHead": digest,
            }

    def verify_chain(self):
        with self._lock:
            prev = GENESIS
            for ev in self.events:
                body = {k: v for k, v in ev.items() if k != "sha256"}
                if body["prevSha256"] != prev:
                    return False
                if hashlib.sha256(jdump(body).encode("utf-8")).hexdigest() != ev["sha256"]:
                    return False
                prev = ev["sha256"]
            return prev == self.head

    def dashboard(self):
        with self._lock:
            active = []
            for (slot_key, bd), total in sorted(
                    ((kv, sum(kv[1].values())) for kv in self.slot_breakdown.items()),
                    key=lambda x: x[0]):
                day_index, hour = (int(x) for x in slot_key.split(":"))
                active.append({"dayIndex": day_index, "hour": hour,
                               "slotIndex": day_index * HOURS + hour,
                               "total": total, "counts": dict(bd)})
            return {
                "schema": SCHEMA + "/rank-signal-dashboard",
                "windowDays": DAYS, "hoursPerDay": HOURS, "hourlySlots": SLOTS,
                "activeHourlySlots": len(active), "activeSlots": active,
                "signalCounts": dict(self.counts),
                "totalSignals": sum(self.counts.values()),
                "chainLength": len(self.events), "chainHead": self.head,
                "chainIntegrityVerified": self.verify_chain(),
                "recentEvents": list(self.events[-20:]),
                "mapping": {
                    "1": {"rank": 1, "byteHex": "0x31", "display": "本地显示排行 1 → 统计字节 1"},
                    "2": {"rank": 2, "byteHex": "0x32", "display": "本地显示排行 2 → 统计字节 2"},
                    "3": {"rank": 3, "byteHex": "0x33", "display": "本地显示排行 3 → 统计字节 3"},
                },
                "gates": {
                    "payloadBytes": 1,
                    "carriesPiiOrAmountOrQrOrReceipt": False,
                    "signalIsSettlementProof": False,
                    "signalIsRankingKey": False,
                    "signalIsGateUnlock": False,
                    "objectiveTop100Coupling": False,
                    "loopbackOnly": True,
                    "externalNetworkRequests": 0,
                    "productionCollectionEnabled": False,
                    "productionReadinessGate": "blocked",
                    "publicLaunchAllowed": False,
                    "realVendorPayoutReceiptsNow": 0,
                },
            }


class _Handler(http.server.BaseHTTPRequestHandler):
    attestation = None
    signals = None

    def setup(self):
        super().setup()
        self.connection.settimeout(SOCKET_READ_TIMEOUT)

    def log_message(self, *args):
        return

    def _metric(self, key):
        with self.server.metrics_lock:
            self.server.metrics[key] = self.server.metrics.get(key, 0) + 1

    def _rate_limit(self):
        now = time.monotonic()
        with self.server.rate_lock:
            times = self.server.rate_times
            while times and now - times[0] >= RATE_WINDOW_SECONDS:
                times.popleft()
            if len(times) >= MAX_REQUESTS_PER_WINDOW:
                return True
            times.append(now)
            return False

    def _respond(self, code, content_type, body, extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self._metric("status_%d" % code)
        headers = dict(SECURITY_HEADERS)
        if content_type.startswith("text/html"):
            headers["Content-Security-Policy"] = csp_for_html(body)
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers.items():
            self.send_header(key, value)
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        return self._respond(code, "application/json; charset=utf-8",
                             jdump(obj).encode("utf-8"), extra=extra)

    def _guard(self):
        """Reject cross-origin, DNS-rebinding, malformed-path and unsafe requests."""
        import runtime_guard as GUARD
        decision = GUARD.evaluate(
            self.command, self.path or "", self.headers,
            self.server.server_address[1],
            chain=getattr(self.server, "guard_chain", None))
        if decision["decision"] == "deny":
            return (decision["status"], decision["code"])
        return None

    def _body(self):
        if (self.headers.get("Transfer-Encoding") or "").strip():
            self._metric("payload_rejected")
            raise ValueError("chunked_transfer_not_allowed")
        length = self.headers.get("Content-Length")
        if length is None:
            self._metric("payload_rejected")
            raise ValueError("content_length_required")
        if not length.isdigit():
            self._metric("payload_rejected")
            raise ValueError("invalid_content_length")
        n = int(length)
        if n > MAX_BODY_BYTES:
            self._metric("payload_rejected")
            raise ValueError("invalid payload size")
        return self.rfile.read(n)

    def _json_body(self):
        raw = self._body()
        obj = parse_safe_json(raw)
        if not isinstance(obj, dict):
            raise ValueError("payload must be a JSON object")
        return obj

    def do_GET(self):
        if self._rate_limit():
            self._metric("rate_limited")
            return self._json(429, {"ok": False, "error": "rate_limit_exceeded"})
        err = self._guard()
        if err:
            self._metric("rejected")
            return self._json(err[0], {"ok": False, "error": err[1]})
        self._metric("requests")
        self._metric("get")
        try:
            return self._handle_get()
        except TimeoutError:
            self._metric("timeouts")
            return self._json(408, {"ok": False, "error": "request_timeout"})
        except Exception:
            self._metric("errors")
            return self._json(500, {"ok": False, "error": "internal_error"})

    def do_POST(self):
        if self._rate_limit():
            self._metric("rate_limited")
            return self._json(429, {"ok": False, "error": "rate_limit_exceeded"})
        err = self._guard()
        if err:
            self._metric("rejected")
            return self._json(err[0], {"ok": False, "error": err[1]})
        self._metric("requests")
        self._metric("post")
        try:
            return self._handle_post()
        except TimeoutError:
            self._metric("timeouts")
            return self._json(408, {"ok": False, "error": "request_timeout"})
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError,
                RecursionError) as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
        except Exception:
            self._metric("errors")
            return self._json(500, {"ok": False, "error": "internal_error"})

    def _unsupported(self):
        self._metric("rejected")
        return self._json(405, {"ok": False, "error": "method_not_allowed"},
                          extra={"Allow": ALLOWED_METHODS})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _unsupported

    def _handle_get_capability_ledger(self, p):
        """v2.13.0 read-only capability sandbox and ledger integrity endpoints."""
        if p == CAPABILITY_POSTURE:
            import capability_sandbox as CAPABILITY
            doc = CAPABILITY.build_report(write=False)
            chain = getattr(self.server, "capability_chain", None)
            doc["runtimeChain"] = chain.verify() if chain is not None else {"ok": True, "events": 0}
            return self._json(200, doc)
        if p == LEDGER_INTEGRITY_POSTURE:
            import ledger_integrity as LEDGER
            return self._json(200, LEDGER.build_report(write=False))
        return self._json(200, __import__("ledger_integrity").live_inventory())

    def _handle_get_import_merkle(self, p):
        """v2.13.0 read-only import-scan and cross-chain Merkle posture endpoints."""
        if p == IMPORT_SCANNER_POSTURE:
            import import_scanner as IMPORT_SCANNER
            doc = IMPORT_SCANNER.build_report(write=False)
            chain = getattr(self.server, "import_chain", None)
            doc["runtimeChain"] = chain.verify() if chain is not None else {"ok": True, "events": 0}
            return self._json(200, doc)
        import chain_merkle as MERKLE
        return self._json(200, MERKLE.build_report(write=False, core=__import__("sys").modules[__name__]))

    def _handle_get_release_attestation(self):
        """v2.14.0 read-only offline evidence attestation posture endpoint."""
        import release_attestation as ATTESTATION
        return self._json(200, ATTESTATION.build_report(write=False))

    def _handle_get(self):
        p = self.path.split("?", 1)[0]
        if p in ("/", "/index.html"):
            if not os.path.exists(DASHBOARD):
                return self._json(404, {"ok": False, "error": "dashboard_not_rendered"})
            with open(DASHBOARD, "rb") as fh:
                body = fh.read()
            return self._respond(200, "text/html; charset=utf-8", body)
        if p == ATTEST_REPORT:
            return self._json(200, self.attestation.report())
        if p == SIGNAL_DASHBOARD:
            return self._json(200, self.signals.dashboard())
        if p == BOARDS_ENDPOINT:
            return self._json(200, {
                "schema": SCHEMA + "/split-boards",
                "boards": {
                    "attestation": self.attestation.report(),
                    "rankSignal": self.signals.dashboard(),
                    "lineageAndBoundary": load_contract()["honestBoundary"],
                },
                "isolation": {
                    "attestationSharesByteChannelWithRankSignal": False,
                    "attestationEmitsRankBytes": 0,
                    "rankSignalAffectsObjectiveTop100": False,
                    "boardsAreStrictlySeparated": True,
                },
            })
        if p == IND_CATALOG:
            return self._json(200, IND.catalog())
        if p == IND_SELECTION:
            return self._json(200, {"selection": IND.STORE.selection})
        if p == IND_REPORT:
            return self._json(200, IND.STORE.report())
        if p == HOST_REPORT:
            return self._json(200, HOSTMOD.HOST.report())
        if p == HOST_LAYOUT:
            return self._json(200, HOSTMOD.HOST.report()["layout"])
        if p == VENDOR_REPORT:
            return self._json(200, VENDOR.report(port=self.server.server_address[1], gates=HONEST_GATES))
        if p == VENDOR_QR:
            rep = VENDOR.report(port=self.server.server_address[1], gates=HONEST_GATES)
            svg = rep.get("qrSvg")
            if not svg:
                return self._json(409, {"ok": False, "error": "qr_channel_disabled"})
            body = svg.encode("utf-8")
            return self._respond(200, "image/svg+xml; charset=utf-8", body)
        if p == VENDOR_VIEW:
            body = VENDOR.render_vendor_board_html(sys.modules[__name__])
            return self._respond(200, "text/html; charset=utf-8", body)
        if p == REVENUE_REPORT:
            return self._json(200, REVENUE.report(gates=HONEST_GATES))
        if p == REVENUE_EXPORT:
            return self._json(200, REVENUE.export_report(sys.modules[__name__]))
        if p == LB_CATALOG:
            return self._json(200, LB.catalog())
        if p == LB_REPORT:
            qs = self.path.split("?", 1)
            board_id = None
            if len(qs) > 1:
                for part in qs[1].split("&"):
                    if part.startswith("board="):
                        board_id = part[6:]
            try:
                return self._json(200, LB.report(board_id))
            except ValueError as exc:
                return self._json(400, {"ok": False, "error": str(exc)})
        if p == QUALITY_AUDIT:
            return self._json(200, AUDIT.audit(
                core=sys.modules[__name__],
                attestation=self.attestation,
                signals=self.signals,
                write_report=False))
        if p == RELEASE_REPORT:
            import release_grade as REL
            if os.path.isfile(REL.REPORT_FILE):
                with open(REL.REPORT_FILE, "r", encoding="utf-8") as fh:
                    return self._json(200, json.load(fh))
            return self._json(200, REL.audit_release(core=None))
        if p == RELEASE_MANIFEST:
            import release_grade as REL
            return self._json(200, REL.load_manifest())
        if p == RELEASE_HEALTH:
            return self._json(200, {
                "ok": True, "status": "serving", "bind": "127.0.0.1",
                "port": self.server.server_address[1],
                "metrics": dict(self.server.metrics),
                "securityHeaders": SECURITY_HEADERS,
                "gates": HONEST_GATES,
            })
        if p == RELEASE_BUNDLE:
            import release_grade as REL
            return self._json(200, REL.build_bundle(sys.modules[__name__]))
        if p == RELEASE_API_SPEC:
            return self._json(200, build_api_spec())
        if p == RELEASE_PROVENANCE:
            import release_pack as PACK
            return self._json(200, PACK.build_provenance())
        if p == RELEASE_OWNER_BACKUP:
            import release_grade as REL
            import owner_backup as BACKUP
            return self._json(200, {
                "schema": "redpacket-bangbang/owner-backup-policy/1",
                "version": REL.VERSION,
                "allowlist": list(REL.USER_LEDGER_FILES) + ["leaderboard_<slug>.json"],
                "whitelistOnly": True,
                "noNetwork": True,
                "autoUpload": False,
                "deterministic": True,
                "verifyBeforeRestore": True,
                "atomicRestore": True,
                "neverDeletesExisting": True,
                "backupUnlocksNoGate": True,
                "reproducibilityUnlocksNoGate": True,
                "publicLaunchAllowed": False,
                "productionCollectionEnabled": False,
                "publicReleaseBlockers": 7,
                "cli": ["--backup", "--verify", "--restore", "--write-drill-report"],
                "drillReport": "owner_backup_drill.json",
                "reproduceCommand": "python3 release_pack.py --reproduce",
                "preparationDocs": ["distribution_readiness.json",
                                    "receipt_appeal_spec.json", "OWNER_RUNBOOK.md"],
                "ownerLedgersPresent": BACKUP.owner_files(HERE),
            })
        if p == RELEASE_OBSERVABILITY:
            with self.server.metrics_lock:
                counters = dict(self.server.metrics)
            with self.server.rate_lock:
                window_depth = len(self.server.rate_times)
            return self._json(200, {
                "schema": "redpacket-bangbang/observability/1",
                "counters": counters,
                "rateLimit": {
                    "maxRequests": MAX_REQUESTS_PER_WINDOW,
                    "windowSeconds": RATE_WINDOW_SECONDS,
                    "currentWindowDepth": window_depth,
                },
                "socketReadTimeoutSeconds": SOCKET_READ_TIMEOUT,
                "maxBodyBytes": MAX_BODY_BYTES,
                "policy": OBSERVABILITY_POLICY,
                "unlocksNoGate": True,
            })
        if p == MARKET_RESEARCH:
            import market_analysis as MARKET
            return self._json(200, MARKET.load_research())
        if p == MARKET_ANALYSIS:
            import market_analysis as MARKET
            return self._json(200, MARKET.analyze())
        if p == MARKET_PERMISSIONS:
            import market_analysis as MARKET
            return self._json(200, MARKET.audit_all_plugins())
        if p == MARKET_TRUST:
            import market_analysis as MARKET
            return self._json(200, MARKET.trust_signals(
                core=sys.modules[__name__], perm_report=MARKET.audit_all_plugins()))
        if p == DATA_AUDIT:
            import full_data_audit as FULL
            doc = FULL._load("full_data_audit.json")
            if doc is None or doc.get("rootSha256") != FULL.root_hash(doc):
                doc = FULL.analyze(with_live=False)
            return self._json(200, doc)
        if p == USER_SAFETY_POSTURE:
            return self._json(200, USER_SAFETY.posture(write=False))
        if p == USER_SAFETY_LIFECYCLE:
            import local_lifecycle as LIFE
            return self._json(200, LIFE.build_report(write=False))
        if p == ADMISSION_REPORT:
            import plugin_admission as ADMISSION
            return self._json(200, ADMISSION.report())
        if p == GLOBAL_STANDARDS_REPORT:
            import global_standards as GSTD
            return self._json(200, GSTD.verify())
        if p == RUNTIME_GUARD_POSTURE:
            import runtime_guard as GUARD
            doc = GUARD.build_report(write=False)
            chain = getattr(self.server, "guard_chain", None)
            doc["runtimeChain"] = chain.verify() if chain is not None else {"ok": True, "events": 0}
            return self._json(200, doc)
        if p == DATA_RETENTION_POSTURE:
            import data_retention as RETENTION
            return self._json(200, RETENTION.build_report(write=False))
        if p == CONSENT_POSTURE:
            import consent_governance as CONSENT
            doc = CONSENT.build_report(write=False)
            chain = getattr(self.server, "consent_chain", None)
            doc["runtimeChain"] = chain.verify() if chain is not None else {"ok": True, "events": 0}
            return self._json(200, doc)
        if p in (CAPABILITY_POSTURE, LEDGER_INTEGRITY_POSTURE, LEDGER_INTEGRITY_INVENTORY):
            return self._handle_get_capability_ledger(p)
        if p in (IMPORT_SCANNER_POSTURE, CHAIN_MERKLE_POSTURE):
            return self._handle_get_import_merkle(p)
        if p == RELEASE_ATTESTATION_POSTURE:
            return self._handle_get_release_attestation()
        if p == STATUS_ENDPOINT:
            return self._json(200, {
                "program": "redpacket-bangbang", "schema": SCHEMA,
                "loopbackOnly": True, "gates": HONEST_GATES,
                "attestationChainLength": len(self.attestation.records),
                "signalChainLength": len(self.signals.events),
            })
        return self._json(404, {"ok": False, "error": "not_found"})

    def _capability_gate(self, body, capability, fn, *args):
        """Enforce the deny-by-default runtime capability envelope on plugin ops."""
        import capability_sandbox as CAPABILITY
        payload = body if isinstance(body, dict) else {}
        pid = payload.get("id")
        if not isinstance(pid, str):
            pid = "host_operation"
        decision = CAPABILITY.authorize(
            pid, capability, declared=CAPABILITY.declared_capabilities(payload),
            chain=getattr(self.server, "capability_chain", None))
        if decision["decision"] != "allow":
            raise PermissionError(decision["code"])
        return fn(*args)

    def _import_gate(self, body):
        """AST-scan attached local plugin source before manifest admission."""
        import import_scanner as IMPORT_SCANNER
        payload = body if isinstance(body, dict) else {}
        if "source" not in payload:
            return payload
        decision = IMPORT_SCANNER.scan_source(payload.get("source"))
        chain = getattr(self.server, "import_chain", None)
        if chain is not None:
            chain.record(decision["decision"], decision["sourceSha256"],
                         decision["ruleCount"], decision["findingsSha256"])
        if decision["decision"] != "allow":
            raise PermissionError("import_ast_rejected")
        return {k: v for k, v in payload.items() if k != "source"}

    def _runtime_chains(self):
        """Project live redacted chains into the Merkle aggregation input."""
        import chain_merkle as MERKLE
        names = (("guard", "guard_chain"), ("consent", "consent_chain"),
                 ("capability", "capability_chain"), ("import_scanner", "import_chain"))
        return {name: [MERKLE.project_leaf(e) for e in
                       getattr(getattr(self.server, attr, None), "events", [])]
                for name, attr in names}

    def _handle_post(self):
        p = self.path.split("?", 1)[0]
        try:
            if p == SIGNAL_ENDPOINT:
                return self._json(200, self.signals.ingest(self._body()))
            body = self._json_body()
            if p == ATTEST_ENDPOINT:
                return self._json(200, self.attestation.submit(body))
            if p == ATTEST_COUNTERPART:
                return self._json(200, self.attestation.verify_counterpart(body))
            if p == IND_SELECTION:
                return self._json(200, IND.STORE.select_industry(body))
            if p == IND_IMPORT:
                return self._json(200, IND.STORE.import_ranking(body))
            if p == HOST_REGISTER:
                clean = self._import_gate(body)
                return self._json(200, self._capability_gate(
                    clean, "plugin.register", HOSTMOD.HOST.register, clean))
            if p == HOST_UNREGISTER:
                return self._json(200, self._capability_gate(
                    body, "plugin.unregister", HOSTMOD.HOST.unregister, body.get("id")))
            if p == HOST_ENABLED:
                return self._json(200, self._capability_gate(
                    body, "plugin.enable", HOSTMOD.HOST.set_enabled,
                    body.get("id"), body.get("enabled")))
            if p == HOST_LAYOUT:
                return self._json(200, self._capability_gate(
                    body, "layout.reorder", HOSTMOD.HOST.update_layout, body))
            if p == VENDOR_CONFIGURE:
                return self._json(200, VENDOR.configure(body, gates=HONEST_GATES))
            if p == REVENUE_CONFIGURE:
                return self._json(200, REVENUE.configure(body, gates=HONEST_GATES))
            if p == REVENUE_RECORD:
                return self._json(200, REVENUE.record_revenue(body))
            if p == LB_SELECTION:
                return self._json(200, LB.select(body))
            if p == LB_IMPORT:
                return self._json(200, LB.import_rows(body))
            if p == LB_RESERVE_CONFIGURE:
                return self._json(200, LB.configure_reserve(body))
            if p == USER_SAFETY_PREFLIGHT:
                return self._json(200, USER_SAFETY.preflight(body, source="loopback"))
            if p == USER_SAFETY_ERASE:
                return self._json(200, USER_SAFETY.erase(
                    confirm_phrase=body.get("confirmPhrase"),
                    user_confirmed=body.get("userConfirmed") is True,
                    scope=body.get("scope", "user_data")))
            if p == USER_SAFETY_LIFECYCLE_DRILL:
                import local_lifecycle as LIFE
                return self._json(200, LIFE.drill())
            if p in (ADMISSION_PREFLIGHT, ADMISSION_AUTHORIZE):
                import plugin_admission as ADMISSION
                manifest = body.get("manifest")
                if not isinstance(manifest, dict):
                    raise ValueError("manifest object is required")
                if p == ADMISSION_PREFLIGHT:
                    return self._json(200, ADMISSION.preflight(manifest))
                return self._json(200, ADMISSION.authorize(
                    manifest, user_consented=body.get("userConsented") is True))
            if p == RUNTIME_GUARD_REPLAY:
                import runtime_guard as GUARD
                vectors = body.get("vectors")
                if not isinstance(vectors, list):
                    raise ValueError("vectors array is required")
                return self._json(200, GUARD.replay(vectors, self.server.server_address[1]))
            if p == DATA_RETENTION_PREVIEW:
                import data_retention as RETENTION
                return self._json(200, RETENTION.preview_erase())
            if p == CONSENT_EVALUATE:
                import consent_governance as CONSENT
                scope = body.get("scope")
                action = body.get("action", "grant")
                if not isinstance(scope, str) or action not in ("grant", "withdraw", "deny"):
                    raise ValueError("valid scope and action are required")
                decision = CONSENT.evaluate(scope, body.get("consented") is True,
                                            action=action,
                                            chain=getattr(self.server, "consent_chain", None))
                decision["persistentGrant"] = False
                return self._json(200, decision)
            if p == CONSENT_REPLAY:
                import consent_governance as CONSENT
                events = body.get("events")
                if not isinstance(events, list):
                    raise ValueError("events array is required")
                return self._json(200, CONSENT.replay(events))
            if p == CAPABILITY_EVALUATE:
                import capability_sandbox as CAPABILITY
                declared = body.get("declared")
                if declared is not None and not isinstance(declared, list):
                    raise ValueError("declared must be an array of capability names")
                decision = CAPABILITY.evaluate(
                    body.get("pluginId"), body.get("capability"),
                    declared=declared,
                    chain=getattr(self.server, "capability_chain", None))
                decision["persistentGrant"] = False
                return self._json(200, decision)
            if p == CAPABILITY_REPLAY:
                import capability_sandbox as CAPABILITY
                events = body.get("events")
                if not isinstance(events, list):
                    raise ValueError("events array is required")
                return self._json(200, CAPABILITY.replay(events))
            if p == LEDGER_INTEGRITY_DRILL:
                import ledger_integrity as LEDGER
                return self._json(200, LEDGER.drill())
            if p == IMPORT_SCANNER_SCAN:
                import import_scanner as IMPORT_SCANNER
                decision = IMPORT_SCANNER.scan_source(body.get("source"))
                chain = getattr(self.server, "import_chain", None)
                if chain is not None:
                    chain.record(decision["decision"], decision["sourceSha256"],
                                 decision["ruleCount"], decision["findingsSha256"])
                return self._json(200, decision)
            if p == CHAIN_MERKLE_PROOF:
                import chain_merkle as MERKLE
                chains = self._runtime_chains()
                doc = MERKLE.aggregate(chains)
                name = body.get("chain", "guard")
                if name not in MERKLE.CHAIN_NAMES:
                    raise ValueError("unknown chain name")
                idx = body.get("index")
                if idx is None:
                    doc["chainProofs"] = {
                        k: MERKLE.inclusion_proof(v, 0) for k, v in chains.items() if v}
                else:
                    if not isinstance(idx, int) or not (0 <= idx < len(chains[name])):
                        raise ValueError("proof index out of range")
                    doc["inclusionProof"] = MERKLE.inclusion_proof(chains[name], idx)
                return self._json(200, doc)
            if p == CHAIN_MERKLE_VERIFY:
                import chain_merkle as MERKLE
                return self._json(200, MERKLE.verify_proof(
                    body.get("leaf"), body.get("index"), body.get("count"),
                    body.get("proof"), body.get("root")))
            if p == RELEASE_ATTESTATION_PROOF:
                import release_attestation as ATTESTATION
                name = body.get("evidence")
                if not isinstance(name, str) or not name.endswith(".json"):
                    raise ValueError("evidence file name is required")
                return self._json(200, ATTESTATION.proof_for(name))
            if p == RELEASE_ATTESTATION_VERIFY:
                import release_attestation as ATTESTATION
                return self._json(200, ATTESTATION.verify_proof(
                    body.get("leaf"), body.get("index"), body.get("count"),
                    body.get("proof"), body.get("root")))
        except PermissionError as exc:
            return self._json(403, {"ok": False, "error": str(exc)})
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError,
                RecursionError) as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
        return self._json(404, {"ok": False, "error": "not_found"})


def serve(bind="127.0.0.1", port=8770):
    if bind not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("only loopback bind is permitted")
    srv = http.server.ThreadingHTTPServer((bind, port), _Handler)
    srv.metrics = {"requests": 0, "get": 0, "post": 0, "rejected": 0, "errors": 0,
                   "rate_limited": 0, "payload_rejected": 0, "timeouts": 0}
    srv.metrics_lock = threading.Lock()
    srv.rate_lock = threading.Lock()
    srv.rate_times = collections.deque()
    srv.attestation = TriAttestationStore()
    srv.signals = RankSignalStore()
    import runtime_guard as GUARD
    import consent_governance as CONSENT
    import capability_sandbox as CAPABILITY
    import import_scanner as IMPORT_SCANNER
    srv.guard_chain = GUARD.AuditChain()
    srv.consent_chain = CONSENT.ConsentChain()
    srv.capability_chain = CAPABILITY.CapabilityChain()
    srv.import_chain = IMPORT_SCANNER.ScanChain()
    _Handler.attestation = srv.attestation
    _Handler.signals = srv.signals
    return srv


def _post(base, path, obj):
    data = (obj if isinstance(obj, bytes) else jdump(obj).encode("utf-8"))
    req = urllib.request.Request(
        base + path, data=data, method="POST",
        headers={"Content-Type": "application/json" if not isinstance(obj, bytes)
                 else "application/octet-stream"})
    with DIRECT_OPENER.open(req, timeout=8.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get(base, path):
    req = urllib.request.Request(base + path, method="GET")
    with DIRECT_OPENER.open(req, timeout=8.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def load_contract():
    with open(CONTRACT, "r", encoding="utf-8") as fh:
        return json.load(fh)


HONEST_BOUNDARY_ZH = ("本程序仅提供本机盲化三方同一性互证、1/2/3 单字节显示排行统计信号、"
       "用户自选行业全球全产业链厂商市值估值 TOP100 接入、本地插件自由拖拽看板，"
       "以及官网后台/厂商观看 T0 数据看板的多通道预留（本机只读网址、离线二维码、"
       "官网后台嵌入位、局域网/公网只读、厂商只读 API 与操作台同步）。"
       "行业选择、产业链范围与估值数据来源均由用户自主决定并明示导入，助手不代抓、"
       "不伪造任何公司或市值数据，行业 TOP100 与红包霸榜严格隔离、互不作排序键。"
       "厂商通道一律只读且仅本机回环当前可用；外联、局域网与公网通道在门禁放行前"
       "仅保留占位，不自动发布、不生成公网二维码，二维码不含明文 PII 或排行字节。"
       "面向 AI 大模型厂商用户的意外创收通道（赞助展示位、T0 聚合洞察导出、声明式插件卡片、"
       "分级观看授权、自选行业 TOP100 报告、AI 大模型选型对照）均由用户自主明示配置，"
       "程序不代收代付资金、不承诺收益、不伪造收入数字、不产生排行字节、不放宽门禁。"
       "3 主榜 + 3 备用榜（主榜：全球Top100、国内Top100、资讯Top100，三榜均由用户选择行业；"
       "另有 3 个备用榜槽位默认预留、不采集不排序，仅由用户明示启用并命名）"
       "为独立账本、独立哈希链的用户自选榜位，数据必须由用户明示导入并带来源与时点，"
       "URL 字段只作留痕文本永不外联，助手不代抓、不伪造任何公司、资讯或分值；"
       "全球与国内榜分地域分账本不混算，全部榜位与红包霸榜及客观 TOP100 严格隔离，不入排行字节、不解锁门禁。"
       "只读质量体检覆盖全链完整性、数据质量分、门禁一致性与离线静态卫生，质量分仅用于用户自查、不解锁任何门禁、不是排序键。"
       "三通道互证只表示 A/B/C 指向同一用户自管二维码素材，不等于支付渠道有效、"
       "实名一致、可收款、支付成功或到账证明；1/2/3 字节只是统计触发信号，"
       "不是到账证明、不是排序键、不解锁任何门禁。真实厂商红包到账回执匿名汇总"
       "当前为 0，是未来唯一合法排序键；厂商 365 天内自由决策发放。生产采集关闭、"
       "生产门禁 blocked、公开上线未放行。海外发行级本地交付加固（安全响应头、同源/路径/方法防护、"
       "可复现构建清单、双语无障碍与只读发行体检）仅表示本机离线交付质量达标，不解锁任何门禁、"
       "不等于公开发布许可；发行证据不是门禁（releaseEvidenceIsGate=false）。"
       "全球插件市场 Top100 公开榜单研究快照（带来源与时点，Chrome Top100 + Shopify Top100 及五生态样本）"
       "与最小权限声明式插件审计、四维信任信号均为只读参考，不是用户导入业务数据、不自动并入用户榜、"
       "不是红包霸榜排序键、不解锁任何门禁（marketResearchIsRankingKey=false，trustSignalsUnlockNoGate=false）。"
       "全盘只读数据分析引擎覆盖账本、11 条哈希链、端点、门禁、研究质量与静态卫生，事实/推断/待验证分列；"
       "CSP 逐块 SHA-256 哈希锁定、账本与报告原子写、CLI 与 HTTP 审计链口径一致；"
       "上述审计与发行证据均不是排序键、不解锁任何门禁（fullDataAuditIsGate=false）。"
       "看板静态外壳已实现中英 100% 双语与 WCAG 2.2 无障碍要素（跳转链接、地标、减弱动效、ARIA 状态）；"
       "确定性构建溯源 provenance.json 与零第三方依赖离线 CI 工作流仅证明本机离线可复现性，"
       "不是代码签名、公证、公开发布许可或任何门禁解锁（provenanceUnlocksNoGate=true）。"
       "v2.3.0 新增所有者账本确定性备份/验签/原子恢复、归档逐字节复现验证与 B05/B06 分发签名及回执申诉准备件（均未执行、不解锁门禁）；v2.2.0 新增请求分帧/超时/限流与脱敏内存可观测端点、STRIDE 威胁模型、字段级数据字典、"
       "隐私合规准备件与确定性属性/恢复演练；A+ 工程评级仅衡量本机离线交付质量，"
       "不是合规认证、渗透测试结论、代码签名或公开上线许可（gradeUnlocksNoGate=true，7 项公开发布阻塞全部保留）。")
HONEST_BOUNDARY_EN = ("This standalone plugin provides local blinded three-way same-identity "
       "attestation, 1/2/3 single-byte display-rank statistics signals, a "
       "user-selected global full-chain industry market-cap TOP100 adapter, and a "
       "local drag-and-drop plugin board, and reserved multi-channel vendor viewer "
       "access to the T0 data board (local read-only URL, offline QR, official backend "
       "embed slot, LAN/public read-only, vendor read-only API and console sync). "
       "Vendor channels are read-only and only loopback is servable today; external "
       "channels remain placeholders until gates are released, with no auto-publish "
       "and no plaintext PII or rank bytes in any QR payload. Optional revenue channels "
       "for AI model vendors are owner-configured only: no fund custody, no earnings "
       "promise, no fabricated revenue, no rank bytes and no gate relaxation. Three main "
       "leaderboards (Global Top100, Domestic Top100, News Top100; all require "
       "user-selected industry) plus three pre-allocated reserve slots (inert until "
       "explicitly activated and named by the owner) use separate local ledgers and "
       "hash chains; all rows are user-imported "
       "with source/asOf, URLs are inert text and never fetched, no data is crawled or "
       "fabricated, and no board feeds redpacket ranking. Industry choice, chain "
       "scope and valuation data source are determined and explicitly imported by the user; the "
       "assistant neither fetches nor fabricates any company or market-cap data, "
       "and the industry TOP100 is strictly isolated from redpacket ranking. "
       "A read-only quality audit covers hash-chain integrity, data-quality scoring, "
       "gate consistency and offline static hygiene; the quality score is informational "
       "only, unlocks no gate and is not a ranking key. "
       "Tri-channel consistency is not payment-account validity, real-name match, "
       "payment success or settlement proof. 1/2/3 bytes are statistics triggers, "
       "not settlement proof, not a ranking key, and unlock no gate. Verified "
       "anonymised vendor payout receipts are currently 0 and remain the sole "
       "future lawful ranking key. productionCollectionEnabled=false, "
       "productionReadinessGate=blocked, publicLaunchAllowed=false. "
       "Overseas release-grade local delivery hardening (security headers, "
       "same-origin/path/method guards, reproducible build manifest, bilingual "
       "accessibility and read-only release audit) indicates local offline "
       "delivery quality only; it unlocks no gate, is not a public launch "
       "permit and releaseEvidenceIsGate=false. A read-only global plugin-market Top100 research snapshot "
       "(with sources and as-of dates; Chrome Top100 + Shopify Top100 plus five ecosystem samples), "
       "least-privilege declarative plugin audit and four trust-signal dimensions are informational only: "
       "not user-imported business data, never merged into user boards, not a redpacket ranking key and "
       "unlock no gate (marketResearchIsRankingKey=false, trustSignalsUnlockNoGate=false). "
       "A read-only full-data audit engine inventories ledgers, 11 hash chains, endpoints, gates, "
       "research quality and static hygiene, separating facts, inferences and items to verify; "
       "CSP is hash-locked per inline block, ledgers and reports are written atomically, and CLI/HTTP "
       "chain coverage is identical. These audits and release evidence are neither a ranking key nor "
       "a gate unlock (fullDataAuditIsGate=false). The dashboard chrome is 100% bilingual "
       "with WCAG 2.2 accessibility features (skip link, landmarks, reduced motion, ARIA status); "
       "deterministic build provenance (provenance.json) and the zero-third-party-dependency "
       "offline CI workflow prove local offline reproducibility only, not code signing, "
       "notarization, public launch permission or any gate unlock (provenanceUnlocksNoGate=true). "
       "v2.3.0 adds owner-controlled deterministic ledger backup/verify/atomic restore, byte-exact archive reproducibility proof and B05/B06 signing & receipt/appeal preparation kits (none executed, no gate unlock); v2.2.0 adds explicit body framing, socket timeout, sliding-window rate limiting, "
       "redacted in-memory observability, a STRIDE threat model, field-level data dictionary, "
       "privacy compliance readiness kit and deterministic property/recovery drills. An A+ "
       "engineering grade measures local offline delivery quality only: not a compliance "
       "certification, pentest report, code signature or public launch permit "
       "(gradeUnlocksNoGate=true; all 7 public-release blockers remain open).")

def build_contract():
    contract = {
        "artifact": "redpacket_bangbang_contract",
        "schema": SCHEMA,
        "brand": "Redpacket Bangbang / 红包霸榜（独立程序）",
        "at": AT,
        "standalone": True,
        "sourceLineage": [
            {"rev": "rev53", "artifact": "redpacket_enrollment_flow_rev53.json",
             "role": "官网自助报名与用户自管收款码口径"},
            {"rev": "rev54", "artifact": "redpacket_dual_path_rev54.json",
             "role": "P01/P02 双路径并存的厂商自由决策口径"},
            {"rev": "rev54", "artifact": "redpacket_trigger_spec_rev54.json",
             "role": "本地演示排行触发链与真实到账排序隔离"},
            {"rev": "rev55", "artifact": "redpacket_receipt_data_rev55.json",
             "role": "到账回执数据边界（真实回执 0）"},
            {"rev": "rev57", "artifact": "redpacket_rank_signal_rev57.json",
             "role": "1/2/3 单字节显示排行统计信号协议"},
            {"rev": "rev60", "artifact": "qr_three_channel_attestation_rev60.json",
             "role": "A/B/C 三通道盲化同一性互证协议"},
        ],
        "endpoints": {
            "attestation": ATTEST_ENDPOINT,
            "attestationCounterpart": ATTEST_COUNTERPART,
            "attestationReport": ATTEST_REPORT,
            "rankSignal": SIGNAL_ENDPOINT,
            "rankSignalDashboard": SIGNAL_DASHBOARD,
            "splitBoards": BOARDS_ENDPOINT,
            "status": STATUS_ENDPOINT,
            "industryCatalog": IND_CATALOG,
            "industrySelection": IND_SELECTION,
            "industryImport": IND_IMPORT,
            "industryReport": IND_REPORT,
            "pluginHostReport": HOST_REPORT,
            "pluginHostRegister": HOST_REGISTER,
            "pluginHostUnregister": HOST_UNREGISTER,
            "pluginHostEnabled": HOST_ENABLED,
            "pluginHostLayout": HOST_LAYOUT,
            "vendorChannelsReport": VENDOR_REPORT,
            "vendorChannelsConfigure": VENDOR_CONFIGURE,
            "vendorChannelsQr": VENDOR_QR,
            "vendorT0BoardView": VENDOR_VIEW,
            "revenueReport": REVENUE_REPORT,
            "revenueConfigure": REVENUE_CONFIGURE,
            "revenueRecord": REVENUE_RECORD,
            "revenueExport": REVENUE_EXPORT,
            "leaderboardsCatalog": LB_CATALOG,
            "leaderboardsReport": LB_REPORT,
            "leaderboardsSelection": LB_SELECTION,
            "leaderboardsImport": LB_IMPORT,
            "leaderboardsReserveConfigure": LB_RESERVE_CONFIGURE,
            "qualityAudit": QUALITY_AUDIT,
            "releaseReport": RELEASE_REPORT,
            "releaseManifest": RELEASE_MANIFEST,
            "releaseHealth": RELEASE_HEALTH,
            "releaseBundle": RELEASE_BUNDLE,
            "releaseApiSpec": RELEASE_API_SPEC,
            "releaseProvenance": RELEASE_PROVENANCE,
            "releaseObservability": RELEASE_OBSERVABILITY,
            "releaseOwnerBackupPolicy": RELEASE_OWNER_BACKUP,
            "marketResearch": MARKET_RESEARCH,
            "marketAnalysis": MARKET_ANALYSIS,
            "marketPermissions": MARKET_PERMISSIONS,
            "marketTrust": MARKET_TRUST,
            "dataAudit": DATA_AUDIT,
            "userSafetyPosture": USER_SAFETY_POSTURE,
            "userSafetyPreflight": USER_SAFETY_PREFLIGHT,
            "userSafetyErase": USER_SAFETY_ERASE,
            "userSafetyLifecycle": USER_SAFETY_LIFECYCLE,
            "userSafetyLifecycleDrill": USER_SAFETY_LIFECYCLE_DRILL,
            "admissionReport": ADMISSION_REPORT,
            "admissionPreflight": ADMISSION_PREFLIGHT,
            "admissionAuthorize": ADMISSION_AUTHORIZE,
            "globalStandardsReport": GLOBAL_STANDARDS_REPORT,
            "runtimeGuardPosture": RUNTIME_GUARD_POSTURE,
            "runtimeGuardReplay": RUNTIME_GUARD_REPLAY,
            "dataRetentionPosture": DATA_RETENTION_POSTURE,
            "dataRetentionPreview": DATA_RETENTION_PREVIEW,
            "consentPosture": CONSENT_POSTURE,
            "consentEvaluate": CONSENT_EVALUATE,
            "consentReplay": CONSENT_REPLAY,
            "capabilityPosture": CAPABILITY_POSTURE,
            "capabilityEvaluate": CAPABILITY_EVALUATE,
            "capabilityReplay": CAPABILITY_REPLAY,
            "ledgerIntegrityPosture": LEDGER_INTEGRITY_POSTURE,
            "ledgerIntegrityInventory": LEDGER_INTEGRITY_INVENTORY,
            "ledgerIntegrityDrill": LEDGER_INTEGRITY_DRILL,
            "importScannerPosture": IMPORT_SCANNER_POSTURE,
            "importScannerScan": IMPORT_SCANNER_SCAN,
            "chainMerklePosture": CHAIN_MERKLE_POSTURE,
            "chainMerkleProof": CHAIN_MERKLE_PROOF,
            "chainMerkleVerify": CHAIN_MERKLE_VERIFY,
            "releaseAttestationPosture": RELEASE_ATTESTATION_POSTURE,
            "releaseAttestationProof": RELEASE_ATTESTATION_PROOF,
            "releaseAttestationVerify": RELEASE_ATTESTATION_VERIFY,
        },
        "attestationProtocol": {
            "sources": list(SOURCES3),
            "channels": list(CHANNELS),
            "qrImageSha256": "SHA-256(二维码图片原始字节)",
            "accountDigest": "SHA-256(saltHex|收款账号)",
            "commitment": "HMAC-SHA256(saltBytes, channel|qrImageSha256|accountDigest)",
            "attestationId": "ATT- + SHA-256(commitment|saltHex)[:12].upper()",
            "saltLeavesDevice": False,
            "commitmentStored": False,
        },
        "rankSignalProtocol": {
            "mapping": {"1": "0x31", "2": "0x32", "3": "0x33"},
            "payloadBytes": 1,
            "hourlySlots": SLOTS,
            "hashChain": "SHA-256",
        },
        "honestBoundary": {
            "zh": HONEST_BOUNDARY_ZH,
            "en": HONEST_BOUNDARY_EN,
            "gates": HONEST_GATES,
        },
        "releaseGrade": {
            "version": "2.14.0",
            "localDeliveryStatus": "ready_for_local_offline_use",
            "publicReleaseStatus": "blocked",
            "publicLaunchAllowed": False,
            "releaseEvidenceIsGate": False,
            "manifest": "release_manifest.json",
            "audit": "release_grade.json",
            "notes": "release_notes.json",
            "securityPolicy": "security_policy.json",
            "gradeReport": "grade_report.json",
            "gradeRubric": "grade_rubric.py",
            "gradeUnlocksNoGate": True,
            "externalDependencies": [],
            "bind": "127.0.0.1",
        },
        "releaseEngineering": {
            "version": "2.14.0",
            "apiSpec": "api_spec.json",
            "apiSpecEndpoint": RELEASE_API_SPEC,
            "sbom": "sbom.json",
            "archiveBuilder": "release_pack.py",
            "checksums": "checksums.sha256",
            "unitTests": "test_suite.py",
            "docs": ["README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
                     "CHANGELOG.md", "CONTRIBUTING.md"],
            "provenance": "provenance.json",
            "provenanceEndpoint": RELEASE_PROVENANCE,
            "observabilityEndpoint": RELEASE_OBSERVABILITY,
            "ownerBackupPolicyEndpoint": RELEASE_OWNER_BACKUP,
            "ownerBackup": "owner_backup.py",
            "ownerPrepKit": ["distribution_readiness.json", "receipt_appeal_spec.json", "OWNER_RUNBOOK.md"],
            "reproduceReport": "reproduce_report.json",
            "releaseAttestation": "release_attestation.py",
            "releaseAttestationReport": "release_attestation.json",
            "ci": ".github/workflows/verify.yml",
            "blockerResolution": {
                "signingEngine": "release_signing.py",
                "technicalEvidence": ["privacy_controls_report.json",
                                      "signature_report.json",
                                      "compatibility_matrix.json"],
                "ownerEvidence": "owner_evidence.py",
                "unlocksNoGate": True,
            },
            "releaseEngineeringIsGate": False,
        },
        "marketResearch": {
            "version": "1.8.0",
            "assistantResearchSnapshot": True,
            "connectedToRedpacketRanking": False,
            "isRankingKey": False,
            "unlocksAnyGate": False,
            "externalFetchByProgram": 0,
            "primaryDatasets": ["chrome_web_store_top100", "shopify_shoplist_100"],
            "trustSignalDimensions": ["evidenceDensity", "maintenanceFreshness",
                                      "privacyTransparency", "leastPrivilege"],
        },
        "fullDataAudit": {
            "version": "1.9.0",
            "endpoint": DATA_AUDIT,
            "report": "full_data_audit.json",
            "isRankingKey": False,
            "auditIsGate": False,
            "cspHashLocked": True,
            "atomicLedgerWrites": True,
            "chainsChecked": 11,
        },
        "rootSha256": "",
    }
    contract["rootSha256"] = root_hash(contract)
    return contract


API_SPEC_VERSION = "2.14.0"
API_GET_PATHS = frozenset((
    ATTEST_REPORT, SIGNAL_DASHBOARD, BOARDS_ENDPOINT, IND_CATALOG, IND_SELECTION,
    IND_REPORT, HOST_REPORT, HOST_LAYOUT, VENDOR_REPORT, VENDOR_QR, VENDOR_VIEW,
    REVENUE_REPORT, REVENUE_EXPORT, LB_CATALOG, LB_REPORT, QUALITY_AUDIT,
    RELEASE_REPORT, RELEASE_MANIFEST, RELEASE_HEALTH, RELEASE_BUNDLE,
    RELEASE_API_SPEC, RELEASE_PROVENANCE, RELEASE_OBSERVABILITY, RELEASE_OWNER_BACKUP,
    MARKET_RESEARCH, MARKET_ANALYSIS, MARKET_PERMISSIONS,
    MARKET_TRUST, DATA_AUDIT, STATUS_ENDPOINT, USER_SAFETY_POSTURE,
    GLOBAL_STANDARDS_REPORT, USER_SAFETY_LIFECYCLE, ADMISSION_REPORT,
    RUNTIME_GUARD_POSTURE, DATA_RETENTION_POSTURE, CONSENT_POSTURE,
    CAPABILITY_POSTURE, LEDGER_INTEGRITY_POSTURE, LEDGER_INTEGRITY_INVENTORY,
    IMPORT_SCANNER_POSTURE, CHAIN_MERKLE_POSTURE, RELEASE_ATTESTATION_POSTURE,
))
API_POST_PATHS = frozenset((
    ATTEST_ENDPOINT, ATTEST_COUNTERPART, SIGNAL_ENDPOINT, IND_SELECTION,
    IND_IMPORT, HOST_REGISTER, HOST_UNREGISTER, HOST_ENABLED, HOST_LAYOUT,
    VENDOR_CONFIGURE, REVENUE_CONFIGURE, REVENUE_RECORD, LB_SELECTION,
    LB_IMPORT, LB_RESERVE_CONFIGURE, USER_SAFETY_PREFLIGHT, USER_SAFETY_ERASE,
    USER_SAFETY_LIFECYCLE_DRILL, ADMISSION_PREFLIGHT, ADMISSION_AUTHORIZE,
    RUNTIME_GUARD_REPLAY, DATA_RETENTION_PREVIEW,
    CONSENT_EVALUATE, CONSENT_REPLAY,
    CAPABILITY_EVALUATE, CAPABILITY_REPLAY, LEDGER_INTEGRITY_DRILL,
    IMPORT_SCANNER_SCAN, CHAIN_MERKLE_PROOF, CHAIN_MERKLE_VERIFY,
    RELEASE_ATTESTATION_PROOF, RELEASE_ATTESTATION_VERIFY,
))


def build_api_spec():
    """Deterministic OpenAPI 3.1 machine-readable API specification (offline)."""
    contract = build_contract()
    endpoints = contract["endpoints"]
    uncovered = set(endpoints.values()) - (API_GET_PATHS | API_POST_PATHS)
    if uncovered:
        raise RuntimeError("api spec missing endpoints: %s" % sorted(uncovered))
    paths = {}
    for key, path in sorted(endpoints.items(), key=lambda kv: kv[1]):
        methods = {}
        if path in API_GET_PATHS:
            methods["get"] = {
                "operationId": "get_" + key,
                "summary": "只读查询 / Read-only query: " + key,
                "responses": {
                    "200": {"description": "JSON 响应 / JSON response",
                            "content": {"application/json": {"schema": {"type": "object"}}}},
                    "400": {"$ref": "#/components/responses/BadRequest"},
                    "403": {"$ref": "#/components/responses/Forbidden"},
                },
            }
        if path in API_POST_PATHS:
            methods["post"] = {
                "operationId": "post_" + key,
                "summary": "本机写入 / Local write: " + key,
                "requestBody": {
                    "required": True,
                    "content": {"application/json": {"schema": {"type": "object"}}},
                },
                "responses": {
                    "200": {"description": "JSON 响应 / JSON response",
                            "content": {"application/json": {"schema": {"type": "object"}}}},
                    "400": {"$ref": "#/components/responses/BadRequest"},
                    "403": {"$ref": "#/components/responses/Forbidden"},
                },
            }
        if path == VENDOR_VIEW:
            methods["get"]["responses"]["200"] = {
                "description": "双语只读 HTML / Bilingual read-only HTML",
                "content": {"text/html": {"schema": {"type": "string"}}},
            }
        if path == VENDOR_QR:
            methods["get"]["responses"]["200"] = {
                "description": "离线二维码 SVG / Offline QR SVG",
                "content": {"image/svg+xml": {"schema": {"type": "string"}}},
            }
        paths[path] = methods
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Redpacket Bangbang Standalone Plugin Local API / 红包霸榜独立插件本机 API",
            "version": API_SPEC_VERSION,
            "description": "Loopback-only local offline API. Passing audits does not unlock any production or public-launch gate.",
            "license": {"name": "MIT"},
        },
        "servers": [{"url": "http://127.0.0.1:8770", "description": "127.0.0.1 loopback only / 仅本机回环"}],
        "security": [{"LoopbackSameOrigin": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "LoopbackSameOrigin": {
                    "type": "apiKey", "in": "header", "name": "Host",
                    "description": "Host / Origin / Sec-Fetch-Site same-origin guard; loopback bind only.",
                }
            },
            "responses": {
                "BadRequest": {"description": "400: invalid payload, path traversal, method or content type"},
                "Forbidden": {"description": "403: cross-origin / cross-site write rejected"},
            },
            "schemas": {
                "ErrorResponse": {
                    "type": "object",
                    "properties": {"ok": {"const": False}, "error": {"type": "string"}},
                    "required": ["ok", "error"],
                }
            },
        },
        "x-honest-boundary": HONEST_GATES,
        "x-security-headers": list(SECURITY_HEADERS.keys()),
        "x-release-status": {"localDeliveryStatus": "ready_for_local_offline_use",
                             "publicReleaseStatus": "blocked", "publicReleaseBlockers": 7},
        "x-release-engineering": {
            "version": "2.14.0",
            "docs": ["README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
                     "CHANGELOG.md", "CONTRIBUTING.md", "sbom.json", "api_spec.json",
                     "test_suite.py", "release_pack.py", "checksums.sha256",
                     "provenance.json", ".github/workflows/verify.yml",
                     "owner_backup.py", "owner_prep_kit.py", "OWNER_RUNBOOK.md",
                     "distribution_readiness.json", "receipt_appeal_spec.json",
                     "threat_model.json", "THREAT_MODEL.md",
                     "data_dictionary.json", "privacy_readiness.json",
                     "grade_report.json", "property_fuzz.json",
                     "release_attestation.py", "release_attestation.json"],
            "sbom": "sbom.json", "unitTests": "test_suite.py",
            "archive": "dist/redpacket-bangbang-2.14.0.tar.gz",
            "checksums": "checksums.sha256",
            "releaseEngineeringIsGate": False,
        },
        "x-error-codes": [400, 403, 404, 405, 408, 415, 429, 500],
        "x-contract-root-sha256": contract["rootSha256"],
    }


def run_integration():
    srv = serve("127.0.0.1", 0)
    saved_channels_file = VENDOR.CHANNELS_FILE
    saved_revenue_file = REVENUE.REVENUE_FILE
    saved_lb_files = {bid: st.file for bid, st in LB.STORES.items()}
    saved_plugins_file = HOSTMOD.PLUGINS_FILE
    saved_layout_file = HOSTMOD.LAYOUT_FILE
    saved_host_added = list(HOSTMOD.HOST._added)
    saved_host_layout = HOSTMOD.HOST._layout
    saved_host_enabled = dict(HOSTMOD.HOST._enabled)
    test_channels_file = os.path.join(HERE, ".acceptance_vendor_channels.json")
    test_revenue_file = os.path.join(HERE, ".acceptance_ai_vendor_revenue.json")
    test_lb_files = {bid: os.path.join(HERE, ".acceptance_lb_%s.json" % bid) for bid in LB.STORES}
    test_plugins_file = os.path.join(HERE, ".acceptance_plugins.json")
    test_layout_file = os.path.join(HERE, ".acceptance_layout.json")
    all_tmp = [test_channels_file, test_revenue_file, test_plugins_file,
               test_layout_file] + list(test_lb_files.values())
    for tmp_path in all_tmp:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    VENDOR.CHANNELS_FILE = test_channels_file
    REVENUE.REVENUE_FILE = test_revenue_file
    HOSTMOD.PLUGINS_FILE = test_plugins_file
    HOSTMOD.LAYOUT_FILE = test_layout_file
    HOSTMOD.HOST._added = []
    for bid, st in LB.STORES.items():
        st.file = test_lb_files[bid]
    port = srv.server_address[1]
    base = "http://127.0.0.1:%d" % port
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    checks = []
    GRADE = MARKET = PLUGIN = REL = a = b = b_bundle = c = channel = cp = exc = fn = host_hdr = imp = mrep = name = qa = r = rep = resp = s = salt = status = status_after = test_card = None
    try:
        def _phase_01():
            nonlocal a, b, c, channel, checks, cp, rep, salt, status
            checks = []
            salt = "a" * 32
            qr_sha = sha_hex(b"user-owned-qr-material-sample")
            channel = "wechat_pay"
            c = commitment(salt, channel, qr_sha, "user-self-managed-account")
            aid = attestation_id(salt, channel, qr_sha, "user-self-managed-account")
            base_payload = {
                "source": None, "channel": channel, "qrSha256": qr_sha,
                "accountDigest": account_digest(salt, "user-self-managed-account"),
                "commitment": c, "attestationId": aid,
            }
            a = dict(base_payload, source="local_user_client")
            b = dict(base_payload, source="official_enrollment", path="P02",
                     materials={k: True for k in MATERIALS})
            cc = dict(base_payload, source="redpacket_rank_display", path="local_rank_display",
                      emitsRankBytes=False, localStorageKey=LOCAL_C_KEY)
            r1 = _post(base, ATTEST_ENDPOINT, a)
            r2 = _post(base, ATTEST_ENDPOINT, b)
            r3 = _post(base, ATTEST_ENDPOINT, cc)
            checks.append(("A/B/C 三路提交均为 awaiting/tri_paired",
                           r1["state"] == "awaiting_counterpart"
                           and r2["state"] == "awaiting_counterpart"
                           and r3["state"] == "tri_paired_consistent"
                           and r3["pairedConsistent"] is True))
            cp = _post(base, ATTEST_COUNTERPART, {"attestationId": aid, "pairSeq": r3["pairSeq"]})
            checks.append(("反向核对 pairSeq 一致", cp["counterpartConfirmed"] is True))
            rep = _get(base, ATTEST_REPORT)
            checks.append(("互证报告 3 通道 + 链完整",
                           len(rep["channels"]) == 3 and rep["overview"]["chainIntegrityVerified"]
                           and rep["overview"]["triPairedConsistent"] == 1))
            for frame in (b"1", b"2", b"3", b"1"):
                sig = _post(base, SIGNAL_ENDPOINT, frame)
                checks.append(("单字节帧 %s 严格 1 字节" % frame.hex(),
                               sig["ok"] and sig["receivedBytes"] == 1
                               and sig["byteHex"] == "0x" + frame.hex()))
            dash = _get(base, SIGNAL_DASHBOARD)
            checks.append(("8760 小时槽 + 统计计数 + 链完整",
                           dash["hourlySlots"] == SLOTS and dash["totalSignals"] == 4
                           and dash["chainIntegrityVerified"]))
            boards = _get(base, BOARDS_ENDPOINT)
            checks.append(("三栏严格分栏隔离",
                           boards["isolation"]["boardsAreStrictlySeparated"]
                           and boards["isolation"]["attestationEmitsRankBytes"] == 0
                           and set(boards["boards"].keys()) == {"attestation", "rankSignal", "lineageAndBoundary"}))
            status = _get(base, STATUS_ENDPOINT)
            checks.append(("诚实边界门禁未放宽",
                           status["gates"]["productionReadinessGate"] == "blocked"
                           and status["gates"]["productionCollectionEnabled"] is False
                           and status["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status["gates"]["loopbackOnly"] is True))
        _phase_01()
        def _phase_02():
            nonlocal exc, fn, name
            # Negative cases: forbidden fields, wrong byte, duplicate source
            negatives = [
                ("拒绝明文 PII/盐/二维码原图", lambda: _post(base, ATTEST_ENDPOINT, dict(a, salt=salt))),
                ("拒绝互证携带排行字节", lambda: _post(base, ATTEST_ENDPOINT, dict(a, rankByte="1"))),
                ("拒绝非 0x31/0x32/0x33 帧", lambda: _post(base, SIGNAL_ENDPOINT, b"4")),
                ("拒绝多字节帧", lambda: _post(base, SIGNAL_ENDPOINT, b"12")),
            ]
            for name, fn in negatives:
                try:
                    fn()
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))
            # Duplicate source within a pending trio must be flagged as conflict, never paired.
            salt2 = "b" * 32
            qr2 = sha_hex(b"another-user-owned-qr-material")
            c2 = commitment(salt2, channel, qr2, "user-self-managed-account-2")
            aid2 = attestation_id(salt2, channel, qr2, "user-self-managed-account-2")
            p2 = {
                "source": "local_user_client", "channel": channel, "qrSha256": qr2,
                "accountDigest": account_digest(salt2, "user-self-managed-account-2"),
                "commitment": c2, "attestationId": aid2,
            }
            d1 = _post(base, ATTEST_ENDPOINT, p2)
            d2 = _post(base, ATTEST_ENDPOINT, dict(p2, nonce="dup-a"))
            checks.append(("拒绝同一通道重复提交冒充互证",
                           d1["state"] == "awaiting_counterpart"
                           and d2["state"] == "conflict"
                           and d2["pairedConsistent"] is False))

        _phase_02()
        def _phase_03():
            nonlocal exc, fn, imp, name
            # User-selected industry global full-chain market-cap TOP100
            cat = _get(base, IND_CATALOG)
            checks.append(("360 行全产业链目录与自定义行业开放",
                           cat["industryCount"] >= 100 and cat["customIndustriesAllowed"]))
            sel = _post(base, IND_SELECTION, {
                "industryCode": "半导体设备", "chainSegment": "full_chain",
                "userSelected": True, "scope": "全球全产业链",
            })
            checks.append(("用户自主选择行业与产业链范围", sel["ok"] and sel["selection"]["userSelected"] is True))
            imp = _post(base, IND_IMPORT, {
                "userConfirmed": True, "source": "用户本机导入示例估值表",
                "asOf": "2026-12-29", "currency": "USD", "valuationBasis": "market_cap",
                "rows": [
                    {"company": "Alpha Equipment", "marketCap": 820, "region": "Global"},
                    {"company": "Beta Materials", "marketCap": 1450, "region": "Global"},
                    {"company": "Gamma Systems", "marketCap": 610, "region": "Global"},
                ],
            })
            ir = _get(base, IND_REPORT)
            checks.append(("行业 TOP100 按用户数据降序且来源可追溯",
                           imp["ok"] and ir["rowCount"] == 3
                           and [r["company"] for r in ir["ranking"]] == ["Beta Materials", "Alpha Equipment", "Gamma Systems"]
                           and ir["provenance"]["source"] == "用户本机导入示例估值表"
                           and ir["chainIntegrityVerified"]))
            checks.append(("行业 TOP100 与红包霸榜严格隔离",
                           ir["gates"]["redpacketCoupling"] is False
                           and ir["gates"]["isRedpacketRankingKey"] is False
                           and ir["gates"]["assistantGeneratedRows"] is False
                           and ir["gates"]["autoExternalNetworkRequests"] == 0))
            for name, fn in [
                ("行业选择必须 userSelected=true", lambda: _post(base, IND_SELECTION, {"industryCode": "钢铁"})),
                ("行业导入必须 userConfirmed=true", lambda: _post(base, IND_IMPORT, {"source": "x", "asOf": "x", "rows": []})),
                ("行业导入必须带来源", lambda: _post(base, IND_IMPORT, {"userConfirmed": True, "asOf": "x", "rows": []})),
                ("行业选择拒绝红包字段", lambda: _post(base, IND_SELECTION, {"industryCode": "钢铁", "userSelected": True, "rankBytes": "1"})),
            ]:
                try:
                    fn()
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))

        _phase_03()
        def _phase_04():
            nonlocal exc, test_card
            # Local plugin host + user drag-and-drop layout
            hr = _get(base, HOST_REPORT)
            checks.append(("内置插件卡片与门禁", hr["builtinCount"] == 17
                           and hr["gates"]["thirdPartyCodeExecution"] is False
                           and hr["gates"]["externalNetwork"] is False))
            test_card = {
                "id": "acceptance_test_card", "name": "验收测试卡片", "version": "1.0.0",
                "card": {"titleZh": "验收卡片", "endpoint": "/api/bangbang/status", "span": 1},
                "permissions": {"externalNetwork": False},
                "honestBoundary": {"gates": {"productionCollectionEnabled": False, "externalNetworkRequests": 0}},
            }
            reg = _post(base, HOST_REGISTER, test_card)
            checks.append(("允许接入任意符合最小清单的插件",
                           reg["ok"] and reg["totalPlugins"] == 18
                           and reg["permissionAudit"]["leastPrivilege"] is True))
            original_layout = _get(base, HOST_LAYOUT)
            lay = _post(base, HOST_LAYOUT, {
                "userDragged": True,
                "order": ["industry-top100-board", "attestation-board", "rank-signal-board", "boundary-board"],
                "placements": {"attestation-board": {"span": 1, "zone": "main"}},
                "hidden": [],
            })
            checks.append(("用户自由拖拽布局持久化", lay["ok"]
                           and _get(base, HOST_LAYOUT)["order"][0] == "industry-top100-board"))
            _post(base, HOST_LAYOUT, dict(original_layout, userDragged=True))
            try:
                _post(base, HOST_REGISTER, dict(test_card, id="bad_priv_card",
                                                permissions={"externalNetwork": True}))
                checks.append(("拒绝插件申请外联权限", False))
            except urllib.error.HTTPError as exc:
                checks.append(("拒绝插件申请外联权限", exc.code == 400))
            _post(base, HOST_UNREGISTER, {"id": "acceptance_test_card"})
            checks.append(("插件可卸载且恢复原状", _get(base, HOST_REPORT)["totalPlugins"] == 17))

        _phase_04()
        def _phase_05():
            nonlocal exc, fn, name, resp
            # Multi-channel vendor read-only T0 viewer + offline QR
            vr = _get(base, VENDOR_REPORT)
            checks.append(("官网后台/厂商多通道预留且只读",
                           len(vr["channels"]) == 7
                           and all(c["readOnly"] for c in vr["channels"])
                           and vr["externalChannelsActivated"] == 0
                           and vr["gates"]["vendorPublicChannelsEnabled"] is False
                           and vr["gates"]["vendorAutoExternalPublish"] is False))
            qr_ok = VENDOR.verify_qr(vr["qrPayload"])["ok"]
            checks.append(("二维码结构校验（格式 BCH + RS 纠错 + 载荷一致）",
                           qr_ok and vr["qrSvg"] and "<svg" in vr["qrSvg"]
                           and vr["gates"]["vendorQrContainsPlaintextPii"] is False
                           and vr["gates"]["vendorQrContainsRankBytes"] is False))
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + VENDOR_VIEW, timeout=3) as resp:
                vendor_html = resp.read().decode("utf-8")
            checks.append(("厂商 T0 只读观看页可用且不含写入操作",
                           resp.status == 200 and "T0 只读快照" in vendor_html
                           and "非到账证明" in vendor_html and "method=\"POST\"" not in vendor_html))
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + VENDOR_QR, timeout=3) as resp:
                svg_body = resp.read().decode("utf-8")
            checks.append(("二维码 SVG 端点可获取", resp.status == 200 and "<svg" in svg_body))
            cfg = _post(base, VENDOR_CONFIGURE, {
                "channelId": "public_readonly", "ownerAuthorized": True, "enabled": True,
                "displayUrl": "https://vendor.example.invalid/t0",
            })
            checks.append(("门禁未放行时公网通道保持预留、不生效",
                           cfg["effective"] is False
                           and cfg["state"] == "reserved_pending_gate"
                           and _get(base, VENDOR_REPORT)["externalChannelsActivated"] == 0))
            for name, fn in [
                ("厂商通道配置必须 ownerAuthorized=true",
                 lambda: _post(base, VENDOR_CONFIGURE, {"channelId": "loopback_url", "enabled": True})),
                ("厂商通道拒绝明文 PII/盐/二维码原图",
                 lambda: _post(base, VENDOR_CONFIGURE, {"channelId": "loopback_url", "ownerAuthorized": True, "salt": "a" * 32})),
                ("厂商通道拒绝排行字节字段",
                 lambda: _post(base, VENDOR_CONFIGURE, {"channelId": "loopback_url", "ownerAuthorized": True, "rankByte": "1"})),
            ]:
                try:
                    fn()
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))
            checks.append(("厂商通道配置审计哈希链完整",
                           _get(base, VENDOR_REPORT)["auditChain"]["integrityVerified"]))

        _phase_05()
        def _phase_06():
            nonlocal exc, fn, name
            # Owner-configured complementary revenue channels for AI model vendors
            cat_ai = _get(base, IND_CATALOG)
            checks.append(("行业目录含 AI 大模型细分且开放自定义",
                           "AI 大模型" in cat_ai["groups"][8]["industries"]
                           and cat_ai["customIndustriesAllowed"]))
            rr = _get(base, REVENUE_REPORT)
            checks.append(("AI 大模型厂商创收通道预留且默认零收入",
                           len(rr["channels"]) == 6
                           and rr["ledger"]["userConfirmedEntries"] == 0
                           and rr["ledger"]["assistantRevenueGenerated"] == 0
                           and rr["gates"]["paymentCollectionDelegated"] is False
                           and rr["gates"]["revenueAffectsRedpacketRanking"] is False))
            rev_cfg = _post(base, REVENUE_CONFIGURE, {
                "channelId": "sponsor_slot", "ownerAuthorized": True, "enabled": True,
                "labelZh": "示例 AI 大模型厂商赞助位", "source": "用户本机配置",
            })
            checks.append(("用户自主启用本机创收通道",
                           rev_cfg["effective"] is True and rev_cfg["state"] == "owner_enabled_local"))
            ext_rev = _post(base, REVENUE_CONFIGURE, {
                "channelId": "tiered_viewer_access", "ownerAuthorized": True, "enabled": True,
            })
            checks.append(("门禁未放行时外部创收通道保持预留",
                           ext_rev["effective"] is False
                           and ext_rev["state"] == "reserved_pending_gate"))
            rec = _post(base, REVENUE_RECORD, {
                "channelId": "sponsor_slot", "userConfirmed": True, "source": "用户自有合同台账",
                "asOf": "2026-12-29", "amount": 1234.5, "currency": "CNY", "note": "验收示例",
            })
            rr2 = _get(base, REVENUE_REPORT)
            checks.append(("收入仅由用户明示确认并记入哈希链",
                           rec["ok"] and rr2["ledger"]["userConfirmedEntries"] == 1
                           and rr2["ledger"]["userConfirmedTotal"] == 1234.5
                           and rr2["auditChain"]["integrityVerified"]))
            exp = _get(base, REVENUE_EXPORT)
            checks.append(("只读聚合导出带来源、时点与哈希",
                           exp["readOnly"] and exp["exportRootSha256"]
                           and exp["t0Snapshot"]["boundary"].startswith("T0 read-only")
                           and exp["industryTop100"]["isolatedFromRedpacket"] is True))
            for name, fn in [
                ("创收通道配置必须 ownerAuthorized=true",
                 lambda: _post(base, REVENUE_CONFIGURE, {"channelId": "sponsor_slot", "enabled": True})),
                ("创收记录必须 userConfirmed=true",
                 lambda: _post(base, REVENUE_RECORD, {"channelId": "sponsor_slot", "source": "x", "asOf": "x", "amount": 1})),
                ("创收通道拒绝资金代收/网关字段",
                 lambda: _post(base, REVENUE_CONFIGURE, {"channelId": "sponsor_slot", "ownerAuthorized": True, "collectPayment": True})),
                ("创收记录拒绝排行字节与到账回执冒充",
                 lambda: _post(base, REVENUE_RECORD, {"channelId": "sponsor_slot", "userConfirmed": True,
                                                     "source": "x", "asOf": "x", "amount": 1, "rankByte": "1"})),
            ]:
                try:
                    fn()
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))
            checks.append(("创收模块未放宽任何诚实边界门禁",
                           status["gates"]["productionReadinessGate"] == "blocked"
                           and status["gates"]["publicLaunchAllowed"] is False
                           and status["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status["gates"]["assistantRevenueGenerated"] == 0))

        _phase_06()
        def _phase_07():
            nonlocal exc, fn, imp, name, rep, s
            # 3 main TOP100 boards + 3 pre-allocated reserve slots
            lcat = _get(base, LB_CATALOG)
            checks.append(("精确命名的 3 主榜 + 3 备用榜规格目录",
                           lcat["slotCount"] == 6 and lcat["reserveSlotCount"] == 3
                           and lcat["mainBoardIds"] == ["global_top100", "domestic_top100", "news_top100"]
                           and lcat["reserveBoardIds"] == ["reserve_1", "reserve_2", "reserve_3"]
                           and [b["titleZh"] for b in lcat["boards"][:3]]
                           == ["全球Top100", "国内Top100", "资讯Top100"]
                           and [b["shortZh"] for b in lcat["boards"]]
                           == ["全球Top100", "国内Top100", "资讯Top100", "备用 1", "备用 2", "备用 3"]
                           and lcat["userSelectedIndustryForAllMainBoards"] is True
                           and all(b["dimensionKey"] == "industryCode" for b in lcat["boards"][:3])
                           and [g["recommendedZh"] for g in lcat["namingGuide"][:3]]
                           == ["全球Top100", "国内Top100", "资讯Top100"]
                           and len(lcat["namingGuide"]) == 6))
            lb_init = _get(base, LB_REPORT)
            checks.append(("3 主榜独立、3 备用榜预留且互不混算",
                           lb_init["isolation"]["threeMainBoardsStrictlySeparated"]
                           and lb_init["isolation"]["threeReserveSlotsPreallocated"]
                           and lb_init["isolation"]["reserveSlotsInertUntilOwnerActivation"]
                           and lb_init["isolation"]["urlFieldsNeverFetched"]
                           and lb_init["reserveSlotsAvailable"] == 3
                           and all(b["chainIntegrityVerified"] for b in lb_init["boards"].values())
                           and all(b["rowCount"] == 0 and b["state"] == "reserved_pending_owner"
                                   for b in lb_init["boards"].values() if b["reserved"])))
            for bid, sel_payload, rows_payload, expected_first in [
                ("global_top100",
                 {"boardId": "global_top100", "industryCode": "AI 大模型", "chainSegment": "full_chain", "userSelected": True},
                 [{"company": "示例算力公司", "marketCap": 900, "region": "Global"},
                  {"company": "示例模型公司", "marketCap": 1500, "region": "Global"}],
                 "示例模型公司"),
                ("domestic_top100",
                 {"boardId": "domestic_top100", "industryCode": "半导体设备", "chainSegment": "full_chain", "userSelected": True},
                 [{"company": "示例国内甲公司", "marketCap": 700, "region": "中国内地"},
                  {"company": "示例国内乙公司", "marketCap": 1200, "region": "中国内地"}],
                 "示例国内乙公司"),
                ("news_top100",
                 {"boardId": "news_top100", "industryCode": "AI 大模型", "chainSegment": "full_chain",
                  "sourceType": "官方公告", "timeWindow": "7d", "userSelected": True},
                 [{"title": "示例资讯甲", "impactScore": 71, "publisher": "用户自有台账", "industry": "AI 大模型"},
                  {"title": "示例资讯乙", "impactScore": 94, "publisher": "用户自有台账", "industry": "AI 大模型"}],
                 "示例资讯乙"),
            ]:
                s = _post(base, LB_SELECTION, sel_payload)
                imp = _post(base, LB_IMPORT, {
                    "boardId": bid, "userConfirmed": True,
                    "source": "用户本机导入示例", "asOf": "2026-12-29", "rows": rows_payload,
                })
                rep = _get(base, LB_REPORT + "?board=" + bid)
                title_field = rep["titleField"]
                checks.append(("%s 用户选择行业并导入后按独立排序键降序" % bid,
                               s["ok"] and imp["ok"] and rep["rowCount"] == 2
                               and rep["dimensionKey"] == "industryCode"
                               and rep["selection"]["industryCode"] == sel_payload["industryCode"]
                               and rep["provenance"]["dimension"] == sel_payload["industryCode"]
                               and rep["ranking"][0][title_field] == expected_first
                               and rep["provenance"]["source"] == "用户本机导入示例"
                               and rep["provenance"]["asOf"] == "2026-12-29"
                               and rep["chainIntegrityVerified"]
                               and rep["gates"]["assistantGeneratedRows"] is False
                               and rep["gates"]["emitsRankBytes"] == 0))
            lb_final = _get(base, LB_REPORT)
            checks.append(("3 主榜数据互不混算且哈希链完整",
                           all(lb_final["boards"][bid]["rowCount"] == 2
                               and lb_final["boards"][bid]["chainIntegrityVerified"]
                               for bid in ("global_top100", "domestic_top100", "news_top100"))))
            for name, fn in [
                ("主榜选择必须 userSelected=true",
                 lambda: _post(base, LB_SELECTION, {"boardId": "news_top100", "industryCode": "AI 大模型"})),
                ("主榜选择必须提供用户选择行业",
                 lambda: _post(base, LB_SELECTION, {"boardId": "news_top100", "category": "技术论文与发布", "userSelected": True})),
                ("主榜导入必须 userConfirmed=true",
                 lambda: _post(base, LB_IMPORT, {"boardId": "news_top100", "source": "x", "asOf": "x", "rows": []})),
                ("主榜导入必须带来源与时点",
                 lambda: _post(base, LB_IMPORT, {"boardId": "news_top100", "userConfirmed": True, "rows": []})),
                ("主榜拒绝排行字节与明文 PII/盐字段",
                 lambda: _post(base, LB_IMPORT, {"boardId": "domestic_top100", "userConfirmed": True,
                                                 "source": "x", "asOf": "x", "rankByte": "1"})),
                ("主榜拒绝自动抓取字段",
                 lambda: _post(base, LB_IMPORT, {"boardId": "news_top100", "userConfirmed": True,
                                                 "source": "x", "asOf": "x", "autoFetch": True})),
                ("未激活备用榜拒绝写入",
                 lambda: _post(base, LB_IMPORT, {"boardId": "reserve_1", "userConfirmed": True,
                                                 "source": "x", "asOf": "x", "rows": [{"title": "x", "heatScore": 1}]})),
                ("备用榜启用必须 ownerAuthorized=true",
                 lambda: _post(base, LB_RESERVE_CONFIGURE, {"boardId": "reserve_1", "titleZh": "未授权备用"})),
                ("备用榜启用必须带来源留痕",
                 lambda: _post(base, LB_RESERVE_CONFIGURE, {"boardId": "reserve_1", "ownerAuthorized": True, "titleZh": "无来源"})),
                ("备用榜排序键限白名单",
                 lambda: _post(base, LB_RESERVE_CONFIGURE, {"boardId": "reserve_1", "ownerAuthorized": True,
                                                            "source": "x", "titleZh": "非法键", "scoreField": "rankByte"})),
            ]:
                try:
                    fn()
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))
            rcfg = _post(base, LB_RESERVE_CONFIGURE, {
                "boardId": "reserve_1", "ownerAuthorized": True,
                "source": "用户本机配置", "titleZh": "热点风向 TOP100 · 自选时间窗",
                "scoreField": "heatScore", "titleField": "topic",
                "dimensionLabelZh": "热点分类",
            })
            rsel = _post(base, LB_SELECTION, {
                "boardId": "reserve_1", "userSelected": True, "category": "AI 与大模型", "timeWindow": "24h",
            })
            rimp = _post(base, LB_IMPORT, {
                "boardId": "reserve_1", "userConfirmed": True, "source": "用户本机导入示例", "asOf": "2026-12-29",
                "rows": [{"topic": "示例热点一", "heatScore": 88}, {"topic": "示例热点二", "heatScore": 96}],
            })
            rrep = _get(base, LB_REPORT + "?board=reserve_1")
            lb_after = _get(base, LB_REPORT)
            checks.append(("备用榜由用户明示启用、命名、导入后独立运行",
                           rcfg["ok"] and rcfg["state"] == "owner_activated_local"
                           and rsel["ok"] and rimp["ok"]
                           and rrep["titleZh"] == "热点风向 TOP100 · 自选时间窗"
                           and rrep["ranking"][0]["topic"] == "示例热点二"
                           and rrep["chainIntegrityVerified"]
                           and lb_after["reserveSlotsAvailable"] == 2
                           and all(lb_after["boards"][bid]["rowCount"] == 0
                                   for bid in ("reserve_2", "reserve_3"))))
            checks.append(("3 主榜 + 3 备用榜未放宽任何诚实边界门禁",
                           status["gates"]["productionReadinessGate"] == "blocked"
                           and status["gates"]["threeMainLeaderboardsSeparated"] is True
                           and status["gates"]["threeReserveLeaderboardSlotsPreallocated"] is True
                           and status["gates"]["reserveLeaderboardsOwnerActivationOnly"] is True
                           and status["gates"]["threeLeaderboardsUrlsNeverFetched"] is True
                           and status["gates"]["threeLeaderboardsNotRedpacketRankingKey"] is True))
        _phase_07()
        def _phase_08():
            nonlocal exc, qa, status_after
            qa = _get(base, QUALITY_AUDIT)
            status_after = _get(base, STATUS_ENDPOINT)
            checks.append(("只读质量体检全链通过且质量分不解锁门禁",
                           qa["summary"]["checksFailed"] == 0
                           and qa["qualityScoreIsGate"] is False
                           and qa["summary"]["chainsChecked"] == 11
                           and qa["summary"]["chainsIntact"] == qa["summary"]["chainsChecked"]
                           and qa["qualityScore"] is not None
                           and any(d.get("evidenceDensity") is not None
                                   for d in qa["dataQuality"] if d["boardId"] == "global_top100")
                           and qa["gates"] == status_after["gates"]))
            lb_store = LB.STORES["global_top100"]
            original_events = list(lb_store.events)
            tampered = [dict(ev) for ev in original_events]
            if tampered:
                tampered[0]["body"] = dict(tampered[0]["body"], source="TAMPERED")
            checks.append(("哈希链抗篡改检测有效",
                           len(original_events) > 0
                           and LB.verify_chain_events(original_events, lb_store.head)
                           and not LB.verify_chain_events(tampered, lb_store.head)))
            q_warnings = []
            q_sample = AUDIT._board_quality({
                "boardId": "quality_probe", "scoreField": "impactScore",
                "selection": {"industryCode": "AI 大模型"},
                "ranking": [{"title": "示例", "impactScore": 10, "source": "用户台账",
                             "asOf": "2026-12-29", "industry": "半导体"}],
            }, q_warnings)
            checks.append(("数据质量体检识别行业不一致且仅提示不改写",
                           q_sample["qualityScore"] < 100
                           and q_sample["industryMismatches"] == 1
                           and len(q_warnings) == 1 and q_warnings[0]["level"] == "info"))
            try:
                req = urllib.request.Request(
                    base + LB_IMPORT, data=b"x" * 70000,
                    headers={"Content-Type": "application/json"}, method="POST")
                DIRECT_OPENER.open(req, timeout=4)
                checks.append(("超限请求体被拒绝", False))
            except urllib.error.HTTPError as exc:
                checks.append(("超限请求体被拒绝", exc.code == 400))

        _phase_08()
        def _phase_09():
            nonlocal PLUGIN, REL, name
            # Overseas release-grade acceptance (v1.7.0)
            import release_grade as REL
            import plugin as PLUGIN
            rg_status, rg_headers, rg_health_body = REL._raw_request(
                sys.modules[__name__], base + RELEASE_HEALTH)
            rg_observed = {k.lower(): v for k, v in rg_headers.items()}
            checks.append(("发行级健康检查可用且含脱敏请求指标",
                           rg_status == 200
                           and json.loads(rg_health_body)["metrics"]["requests"] > 0
                           and json.loads(rg_health_body)["bind"] == "127.0.0.1"))
            checks.append(("全部 8 项安全响应头实测就位",
                           all(k.lower() in rg_observed for k in REL.REQUIRED_HEADERS)))
            checks.append(("CSP 严格禁止外部资源与嵌套",
                           all(tok in rg_observed.get("content-security-policy", "")
                               for tok in REL.CSP_REQUIRED)))
            checks.append(("Referrer / Frame / CORP / COOP / Permissions-Policy 加固",
                           rg_observed.get("referrer-policy") == "no-referrer"
                           and rg_observed.get("x-frame-options") == "DENY"
                           and rg_observed.get("cross-origin-resource-policy") == "same-origin"
                           and rg_observed.get("cross-origin-opener-policy") == "same-origin"
                           and "payment=()" in rg_observed.get("permissions-policy", "")))

            def _probe_code(headers=None, method="GET", data=None, path=RELEASE_HEALTH):
                code, _, _ = REL._raw_request(sys.modules[__name__], base + path,
                                              headers=headers or {}, method=method, data=data)
                return code

            for name, kwargs, expected in [
                ("拒绝跨站 Origin 的 POST 写入", {"headers": {"Origin": "https://evil.example"},
                                            "method": "POST", "data": b"{}",
                                            "path": LB_SELECTION}, 403),
                ("伪造 Host 阻断 DNS rebinding", {"headers": {"Host": "attacker.example"}}, 403),
                ("拒绝 Sec-Fetch-Site=cross-site", {"headers": {"Sec-Fetch-Site": "cross-site"}}, 403),
                ("拒绝编码路径穿越", {"path": "/api/bangbang/%2e%2e/%2e%2e/contract.json"}, 400),
                ("拒绝 ../ 路径穿越", {"path": "/api/bangbang/../contract.json"}, 400),
                ("拒绝非 GET/POST 方法", {"method": "PUT", "data": b"{}"}, 405),
                ("拒绝 OPTIONS 方法探测", {"method": "OPTIONS"}, 405),
                ("拒绝畸形 JSON 载荷", {"headers": {"Content-Type": "application/json"},
                                      "method": "POST", "data": b"{bad",
                                      "path": LB_SELECTION}, 400),
                ("拒绝非对象 JSON 载荷", {"headers": {"Content-Type": "application/json"},
                                       "method": "POST", "data": b"[1,2,3]",
                                       "path": LB_SELECTION}, 400),
                ("拒绝非白名单 Content-Type", {"headers": {"Content-Type": "text/plain"},
                                            "method": "POST", "data": b"{}",
                                            "path": LB_SELECTION}, 415),
            ]:
                checks.append((name, _probe_code(**kwargs) == expected))
            good_origin = _probe_code(
                headers={"Origin": base, "Content-Type": "application/json",
                         "Sec-Fetch-Site": "same-origin"},
                method="POST",
                data=jdump({"boardId": "news_top100", "industryCode": "AI 大模型",
                            "userSelected": True}).encode("utf-8"),
                path=LB_SELECTION)
            checks.append(("同源带 Origin 的正常请求放行", good_origin == 200))

        _phase_09()
        def _phase_10():
            nonlocal host_hdr, port
            # A+ resilience: explicit body framing, socket timeout, in-memory rate limit,
            # and privacy-preserving observability (v2.2.0).
            port = int(base.rsplit(":", 1)[1])
            host_hdr = "127.0.0.1:%d" % port

            def _raw_http(method, raw_headers, body=b""):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    conn.putrequest(method, LB_SELECTION)
                    for key, value in raw_headers:
                        conn.putheader(key, value)
                    conn.endheaders(body)
                    resp = conn.getresponse()
                    payload = resp.read().decode("utf-8", "replace")
                    return resp.status, payload
                finally:
                    conn.close()

            base_hdrs = [("Host", host_hdr), ("Content-Type", "application/json")]
            c_no_len, b_no_len = _raw_http("POST", base_hdrs, b"{}")
            c_chunked, b_chunked = _raw_http(
                "POST", base_hdrs + [("Transfer-Encoding", "chunked")], b"1\r\na\r\n0\r\n\r\n")
            c_bad_len, b_bad_len = _raw_http("POST", base_hdrs + [("Content-Length", "abc")], b"{}")
            checks.append(("缺少 Content-Length 的 POST 被拒绝",
                           c_no_len == 400 and "content_length_required" in b_no_len))
            checks.append(("Transfer-Encoding chunked 被拒绝",
                           c_chunked == 400 and "chunked_transfer_not_allowed" in b_chunked))
            checks.append(("非数字 Content-Length 被拒绝",
                           c_bad_len == 400 and "invalid_content_length" in b_bad_len))
            obs = _get(base, RELEASE_OBSERVABILITY)
            checks.append(("脱敏内存可观测端点可用且不落盘 PII",
                           obs["policy"] == OBSERVABILITY_POLICY
                           and obs["unlocksNoGate"] is True
                           and obs["counters"]["requests"] > 0
                           and obs["rateLimit"]["maxRequests"] == MAX_REQUESTS_PER_WINDOW
                           and obs["socketReadTimeoutSeconds"] == SOCKET_READ_TIMEOUT))
            saved_limit = MAX_REQUESTS_PER_WINDOW
            try:
                globals()["MAX_REQUESTS_PER_WINDOW"] = 2
                rsrv = serve("127.0.0.1", 0)
                rt = threading.Thread(target=rsrv.serve_forever, daemon=True)
                rt.start()
                rbase = "http://127.0.0.1:%d" % rsrv.server_address[1]
                try:
                    codes = [_get(rbase, RELEASE_HEALTH).get("bind") for _ in range(2)]
                    lim_code, _, lim_body = REL._raw_request(sys.modules[__name__],
                                                             rbase + RELEASE_HEALTH)
                    checks.append(("本机回环滑动窗口限流触发 429 且不解锁门禁",
                                   codes == ["127.0.0.1", "127.0.0.1"]
                                   and lim_code == 429
                                   and json.loads(lim_body)["error"] == "rate_limit_exceeded"))
                finally:
                    rsrv.shutdown()
                    rsrv.server_close()
                    rt.join(timeout=2)
            finally:
                globals()["MAX_REQUESTS_PER_WINDOW"] = saved_limit

        _phase_10()
        def _phase_11():
            nonlocal mrep
            mrep = REL.verify_manifest()
            m_endpoint = _get(base, RELEASE_MANIFEST)
            checks.append(("可复现构建清单逐文件 SHA-256 一致",
                           mrep["ok"] and mrep["fileCount"] >= 15
                           and m_endpoint["rootSha256"] == mrep["rootSha256"]))
            rg_rep = _get(base, RELEASE_REPORT)
            checks.append(("发行体检分层状态：本地可交付 ≠ 公开发布",
                           rg_rep["summary"]["checksFailed"] == 0
                           and rg_rep["localDeliveryStatus"] == "ready_for_local_offline_use"
                           and rg_rep["publicReleaseStatus"] == "blocked"
                           and rg_rep["publicLaunchAllowed"] is False
                           and rg_rep["releaseEvidenceIsGate"] is False))
            checks.append(("公开发布阻塞项明确列出且不少于 5 项",
                           len(rg_rep["publicReleaseBlockers"]) >= 5
                           and all(b["id"] and b["detail"] for b in rg_rep["publicReleaseBlockers"])))
            bundle = _get(base, RELEASE_BUNDLE)
            checks.append(("用户账本主权包只读、不上传、不含密钥与排行字节",
                           bundle["readOnly"] is True and bundle["uploaded"] is False
                           and bundle["containsPlaintextPii"] is False
                           and bundle["containsSalt"] is False
                           and bundle["containsQrOriginal"] is False
                           and bundle["emitsRankBytes"] == 0
                           and bundle["bundleRootSha256"]
                           and bundle["releaseManifestRootSha256"] == mrep["rootSha256"]))
            bundle_repro = json.loads(json.dumps(bundle))
            bundle_repro.pop("bundleRootSha256", None)
            checks.append(("用户账本包根哈希可复现",
                           sha_hex(jdump(bundle_repro)) == bundle["bundleRootSha256"]))
            notes = json.load(open(os.path.join(HERE, "release_notes.json"), "r", encoding="utf-8"))
            policy = json.load(open(os.path.join(HERE, "security_policy.json"), "r", encoding="utf-8"))
            checks.append(("发行说明 / 安全策略 / 插件清单版本对齐 1.7.0",
                           notes["version"] == REL.VERSION == PLUGIN.load_manifest()["version"]
                           and policy["appliesToVersion"] == REL.VERSION
                           and notes["publicLaunchAllowed"] is False
                           and policy["publicLaunchAllowed"] is False))
            checks.append(("契约 endpoints 覆盖全部发行、规格与全盘分析端点",
                           all(k in load_contract()["endpoints"]
                               for k in ("releaseReport", "releaseManifest",
                                         "releaseHealth", "releaseBundle", "releaseApiSpec", "dataAudit"))))
            checks.append(("插件清单主体验证通过且包含发行与市场能力",
                           PLUGIN.verify_manifest()["version"] == "2.14.0"
                           and "release.report" in PLUGIN.load_manifest()["hostIntegration"]["capabilities"]
                           and "release.apiSpec" in PLUGIN.load_manifest()["hostIntegration"]["capabilities"]
                           and "quality.audit" in PLUGIN.load_manifest()["hostIntegration"]["capabilities"]
                           and "market.analysis" in PLUGIN.load_manifest()["hostIntegration"]["capabilities"]
                           and "data.audit" in PLUGIN.load_manifest()["hostIntegration"]["capabilities"]))
            i18n = REL._i18n_a11y_static()
            checks.append(("双语覆盖与无障碍属性达标",
                           i18n["cspMetaTag"] and i18n["referrerMetaTag"]
                           and i18n["langAttributeSwitch"] and i18n["ariaLiveStatus"]
                           and i18n["ariaLabel"] and i18n["focusVisible"]
                           and i18n["keyboardReorder"] and i18n["skipLink"]
                           and i18n["reducedMotion"] and i18n["landmarks"]
                           and i18n["ariaPressedExpanded"] and i18n["chromeI18n"]
                           and i18n["staticChromeBilingual"]
                           and i18n["bilingualCallCount"] >= 60
                           and i18n["bilingualRatio"] == 1.0))
            hyg = REL._static_hygiene()
            checks.append(("发行版看板与源码零外链、零直连外网",
                           hyg["externalSrcHref"] == 0 and hyg["externalFetch"] == 0
                           and not hyg["directUrlopenModules"]))
            checks.append(("发行元数据无密钥、二维码原图或排行字节字段",
                           not REL._metadata_privacy()))
            checks.append(("发行级验收未放宽任何诚实边界门禁",
                           status_after["gates"]["productionReadinessGate"] == "blocked"
                           and status_after["gates"]["publicLaunchAllowed"] is False
                           and status_after["gates"]["productionCollectionEnabled"] is False
                           and status_after["gates"]["releaseEvidenceIsGate"] is False
                           and status_after["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status_after["gates"]["assistantRevenueGenerated"] == 0
                           and status_after["gates"]["loopbackOnly"] is True))

        _phase_11()
        def _phase_12():
            nonlocal MARKET, b_bundle, exc, name
            # Global plugin-market Top100 research & least-privilege acceptance (v1.8.0)
            import market_analysis as MARKET
            research = _get(base, MARKET_RESEARCH)
            man = _get(base, MARKET_ANALYSIS)
            perms = _get(base, MARKET_PERMISSIONS)
            trust = _get(base, MARKET_TRUST)
            checks.append(("全球插件市场 Top100 研究快照完整且带来源时点",
                           research["assistantResearchSnapshot"] is True
                           and len(research["datasets"]["chrome_web_store_top100"]["rows"]) == 100
                           and len(research["datasets"]["shopify_shoplist_100"]["rows"]) == 100
                           and len(research["sources"]) >= 12
                           and all(s["url"] and s["asOf"] for s in research["sources"])))
            checks.append(("研究快照严格隔离：不是用户榜、不作排序键、程序不联网抓取",
                           research["connectedToRedpacketRanking"] is False
                           and research["emitsRankBytes"] == 0
                           and research["unlocksAnyGate"] is False
                           and man["externalRequests"] == 0
                           and status_after["gates"]["marketResearchIsRankingKey"] is False
                           and status_after["gates"]["marketResearchExternalFetch"] == 0))
            checks.append(("Top100 数据分析可复现且集中度与双峰口碑结论成立",
                           man["chromeTop100"]["rows"] == 100
                           and man["chromeTop100"]["top10ShareOfTop100"] > 0.5
                           and man["chromeTop100"]["ratingBimodal"]["highInstallLowRatingCount"] > 0
                           and man["chromeTop100"]["ratingBimodal"]["highInstallHighRatingCount"] > 0
                           and man["shopifyTop100"]["rows"] == 100
                           and man["rootSha256"] == sha_hex(jdump({k: v for k, v in man.items()
                                                                   if k != "rootSha256"}))))
            checks.append(("最小权限审计覆盖全部插件且全部合规",
                           perms["allLeastPrivilege"] is True
                           and perms["manifestCount"] >= 16
                           and perms["mainManifest"]["leastPrivilege"] is True
                           and perms["unlocksNoGate"] is True))
            checks.append(("四维信任信号齐备且明示不解锁门禁",
                           trust["unlocksNoGate"] is True and trust["isRankingKey"] is False
                           and trust["privacyTransparency"]["loopbackOnly"] is True
                           and trust["leastPrivilege"]["allLeastPrivilege"] is True
                           and len(research["recommendations"]["adopt_for_v180"]) >= 5
                           and len(research["recommendations"]["reject_boundary_violations"]) >= 4))
            for name, extra_perm, extra_root in [
                ("拒绝插件申请宽域 hostPermissions", {"hostPermissions": ["<all_urls>"]}, {}),
                ("拒绝插件申请远程托管代码", {}, {"remoteCode": True}),
                ("拒绝插件申请 OAuth 身份权限", {}, {"oauth2": True}),
                ("拒绝插件申请读取 Cookie", {}, {"cookies": True}),
            ]:
                bad = dict(test_card, id="bad_priv_v18_" + sha_hex(name)[:8],
                           permissions=dict(test_card["permissions"], **extra_perm))
                if extra_root:
                    bad["permissions"] = dict(bad["permissions"], **extra_root)
                try:
                    _post(base, HOST_REGISTER, bad)
                    checks.append((name, False))
                except urllib.error.HTTPError as exc:
                    checks.append((name, exc.code == 400))
            b_bundle = _get(base, RELEASE_BUNDLE)
            checks.append(("用户账本包纯函数校验通过且抗篡改",
                           MARKET.verify_bundle_doc(b_bundle)
                           and not MARKET.verify_bundle_doc(dict(b_bundle, bundleRootSha256="0" * 64))
                           and b_bundle["releaseManifestRootSha256"] == mrep["rootSha256"]))
            checks.append(("市场研究升级未放宽任何诚实边界门禁",
                           status_after["gates"]["productionReadinessGate"] == "blocked"
                           and status_after["gates"]["publicLaunchAllowed"] is False
                           and status_after["gates"]["releaseEvidenceIsGate"] is False
                           and status_after["gates"]["trustSignalsUnlockNoGate"] is False
                           and status_after["gates"]["leastPrivilegePluginManifest"] is True
                           and status_after["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status_after["gates"]["assistantRevenueGenerated"] == 0))

        _phase_12()
        def _phase_13():
            nonlocal r
            # Full-data audit, CSP hash-lock and atomic-write acceptance (v1.9.0)
            import full_data_audit as FULL
            full = _get(base, DATA_AUDIT)
            checks.append(("全盘只读数据分析覆盖账本、11 链、端点与门禁且可复现",
                           full["rootSha256"] == FULL.root_hash(full)
                           and len(full["inventory"]) >= 13
                           and full["chains"]["cliChainCount"] == 11
                           and full["chains"]["cliHttpCoverageMatches"] is True
                           and full["acceptance"]["total"] >= 108
                           and full["research"]["chromeRows"] == 100
                           and full["research"]["shopifyRows"] == 100
                           and full["findings"]["auditIsGate"] is False
                           and full["externalRequests"] == 0))
            with DIRECT_OPENER.open(base + "/") as r:
                dash_csp = r.headers.get("Content-Security-Policy", "")
            with DIRECT_OPENER.open(base + "/vendor/t0-board") as r:
                vendor_csp = r.headers.get("Content-Security-Policy", "")
            with DIRECT_OPENER.open(base + STATUS_ENDPOINT) as r:
                json_csp = r.headers.get("Content-Security-Policy", "")
            dash_meta = ""
            with open(DASHBOARD, "r", encoding="utf-8") as fh:
                for line in fh:
                    if 'http-equiv="Content-Security-Policy"' in line:
                        dash_meta = (re.search(r'content="([^"]+)"', line) or [None, ""])[1]
                        break
            checks.append(("CSP 逐块 SHA-256 哈希锁定且零 unsafe-inline",
                           "'unsafe-inline'" not in dash_csp
                           and "'unsafe-inline'" not in vendor_csp
                           and "'unsafe-inline'" not in json_csp
                           and "'sha256-" in dash_csp and "'sha256-" in vendor_csp
                           and "script-src 'none'" in json_csp
                           and dash_meta == dash_csp
                           and csp_for_html(open(DASHBOARD, "rb").read()) == dash_csp))
            hy = full["staticHygiene"]
            checks.append(("全部账本与报告原子写、零外链零待办标记",
                           hy["atomicWriteComplete"] is True
                           and not hy["nonAtomicWrites"]
                           and not hy["unsafeInlineHtml"]
                           and not hy["externalSrcHref"]
                           and not hy["directUrlopenOutsideLoopback"]
                           and not hy["todoOrFixme"]
                           and hy["templateCspMatchesDashboard"] is True))
            with open(os.path.join(HERE, "quality_audit.json"), "r", encoding="utf-8") as fh:
                cli_qa = json.load(fh)
            checks.append(("CLI 与 HTTP 质量审计 11 条链口径一致且空态不虚构质量分",
                           cli_qa["summary"]["chainsChecked"] == 11
                           and qa["summary"]["chainsChecked"] == 11
                           and [c["source"] for c in cli_qa["chains"]]
                           == [c["source"] for c in qa["chains"]]
                           and cli_qa["qualityScore"] is None))
            checks.append(("隔离临时账本非空态闭环：导入→排序→质量分→证据密度→账本包校验",
                           qa["qualityScore"] is not None
                           and any(d.get("evidenceDensity") is not None for d in qa["dataQuality"]
                                   if d["boardId"] == "global_top100")
                           and MARKET.verify_bundle_doc(b_bundle)
                           and not os.path.exists(os.path.join(HERE, "leaderboard_global_top100.json"))))
            checks.append(("全盘升级未放宽任何诚实边界门禁",
                           status_after["gates"]["cspHashLocked"] is True
                           and status_after["gates"]["atomicLedgerWrites"] is True
                           and status_after["gates"]["cliHttpAuditChainParity"] is True
                           and status_after["gates"]["fullDataAuditIsGate"] is False
                           and status_after["gates"]["productionReadinessGate"] == "blocked"
                           and status_after["gates"]["publicLaunchAllowed"] is False
                           and status_after["gates"]["productionCollectionEnabled"] is False
                           and status_after["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status_after["gates"]["assistantRevenueGenerated"] == 0))

        _phase_13()
        def _phase_14():
            nonlocal cp, r
            # v2.3.0 owner data continuity, byte-exact reproducibility and B05/B06 preparation kit
            import release_pack as PACK
            spec_live = _get(base, RELEASE_API_SPEC)
            spec_file = json.load(open(os.path.join(HERE, "api_spec.json"), "r", encoding="utf-8"))
            contract_paths = set(load_contract()["endpoints"].values())
            checks.append(("OpenAPI 3.1 规格在线与离线一致且覆盖全部契约端点",
                           spec_live["openapi"] == "3.1.0"
                           and spec_live["info"]["version"] == "2.14.0"
                           and set(spec_live["paths"]) == contract_paths
                           and set(spec_file["paths"]) == contract_paths
                           and len(contract_paths) >= 43
                           and spec_live["x-honest-boundary"] == status_after["gates"]))
            docs = ("README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
                    "CHANGELOG.md", "CONTRIBUTING.md", "sbom.json")
            sbom = json.load(open(os.path.join(HERE, "sbom.json"), "r", encoding="utf-8"))
            checks.append(("海外发行文档套件与 CycloneDX SBOM 齐备",
                           all(os.path.isfile(os.path.join(HERE, n)) for n in docs)
                           and "MIT License" in open(os.path.join(HERE, "LICENSE"), encoding="utf-8").read()
                           and sbom["bomFormat"] == "CycloneDX"
                           and sbom["metadata"]["component"]["version"] == "2.14.0"
                           and sbom["properties"][0]["value"] == "0"))
            pack_rep = PACK.verify_archive()
            checks.append(("可复现发行归档与校验和验签通过且不含用户账本",
                           pack_rep["ok"]
                           and len(PACK.load_checksums()) == PACK.verify_archive()["memberCount"] + 1
                           and pack_rep["manifestMismatches"] == []))
            prov_live = _get(base, RELEASE_PROVENANCE)
            ci_text = open(os.path.join(HERE, ".github", "workflows", "verify.yml"),
                           encoding="utf-8").read() if os.path.isfile(os.path.join(HERE, ".github", "workflows", "verify.yml")) else ""
            checks.append(("确定性构建溯源端点与零第三方依赖离线 CI 工作流一致",
                           prov_live == json.load(open(os.path.join(HERE, "provenance.json"), encoding="utf-8"))
                           and prov_live.get("signed") is False
                           and prov_live.get("honestBoundary", {}).get("provenanceUnlocksNoGate") is True
                           and "pip install" not in ci_text
                           and "python3 release_pack.py --verify" in ci_text))
            import subprocess
            with tempfile.TemporaryDirectory() as td:
                junit_path = os.path.join(td, "junit.xml")
                cp = subprocess.run([sys.executable, os.path.join(HERE, "test_suite.py"),
                                     "--junit", junit_path], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=600)
                xml_ok = False
                if cp.returncode == 0 and os.path.isfile(junit_path):
                    root = ET.parse(junit_path).getroot()
                    xml_ok = (root.tag == "testsuite" and int(root.get("tests", "0")) >= 20
                              and int(root.get("failures", "0")) == 0
                              and int(root.get("errors", "0")) == 0)
            checks.append(("独立标准库单元测试套件与 JUnit XML 全部通过", xml_ok))
            import owner_backup as BACKUP
            import owner_prep_kit as PREP
            obp = _get(base, RELEASE_OWNER_BACKUP)
            checks.append(("所有者备份恢复策略端点与 B05/B06 准备件一致且不解锁门禁",
                           obp["backupUnlocksNoGate"] is True
                           and obp["reproducibilityUnlocksNoGate"] is True
                           and obp["autoUpload"] is False and obp["noNetwork"] is True
                           and obp["publicLaunchAllowed"] is False
                           and obp["publicReleaseBlockers"] == 7
                           and obp["allowlist"] == list(REL.USER_LEDGER_FILES) + ["leaderboard_<slug>.json"]
                           and BACKUP.drill()["pass"] and PREP.verify()["ok"]))

            with DIRECT_OPENER.open(base + VENDOR_VIEW) as r:
                v_html = r.read().decode("utf-8")
                v_csp = r.headers.get("Content-Security-Policy", "")
            v_meta = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', v_html)
            checks.append(("厂商只读看板双语无障碍且 CSP 头与 meta 一致",
                           v_meta is not None and v_meta.group(1) == v_csp
                           and csp_for_html(v_html) == v_csp
                           and len(re.findall(r'data-i18n=', v_html)) >= 40
                           and 'aria-live="polite"' in v_html
                           and ":focus-visible" in v_html
                           and "<form" not in v_html
                           and '"en":' in v_html))
            checks.append(("海外发行工程完备性未放宽任何诚实边界门禁",
                           status_after["gates"]["releaseEngineeringIsGate"] is False
                           and status_after["gates"]["productionReadinessGate"] == "blocked"
                           and status_after["gates"]["publicLaunchAllowed"] is False
                           and status_after["gates"]["productionCollectionEnabled"] is False
                           and status_after["gates"]["realVendorPayoutReceiptsNow"] == 0
                           and status_after["gates"]["assistantRevenueGenerated"] == 0))
        _phase_14()
        def _phase_15():
            nonlocal GRADE
            import compliance_kit as KIT
            import property_fuzz as FUZZ
            import grade_rubric as GRADE
            fuzz_live = FUZZ.run_all()
            stored_fuzz = json.load(open(os.path.join(HERE, "property_fuzz.json"), encoding="utf-8")) \
                if os.path.isfile(os.path.join(HERE, "property_fuzz.json")) else {}
            checks.append(("STRIDE 威胁模型 / 数据字典 / 隐私准备件与确定性属性测试一致",
                           KIT.verify()["ok"] and fuzz_live["pass"] and fuzz_live["cases"] >= 200
                           and stored_fuzz.get("digest") == fuzz_live["digest"]))
        _phase_15()
        def _phase_16():
            # v2.11.0 user-safety hardening (never relaxes any red line)
            def _safety_post(path, payload):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
                try:
                    conn.request("POST", path, body=payload,
                                 headers={"Host": host_hdr, "Content-Type": "application/json"})
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read().decode("utf-8"))
                finally:
                    conn.close()

            sp = _get(base, USER_SAFETY_POSTURE)
            pr_code, pr_safe = _safety_post(
                USER_SAFETY_PREFLIGHT, b'{"rows":[{"contact":"13800138000"}]}')
            er_code, er_denied = _safety_post(
                USER_SAFETY_ERASE, b'{"userConfirmed":true}')
            deep_code, _ = _safety_post(LB_SELECTION, b"[" * 120 + b"]" * 120)
            dup_code, dup_body = _safety_post(LB_SELECTION, b'{"a":1,"a":2}')
            nan_code, _ = _safety_post(LB_SELECTION, b'{"a":NaN}')
            checks.append(("用户安全态势端点可用且全部安全红线未放宽",
                           sp["localTechnicalPostureOk"] is True
                           and sp["unlocksNoGate"] is True
                           and sp["redLinesNeverRelaxed"]["productionReadinessGate"] == "blocked"
                           and sp["redLinesNeverRelaxed"]["publicLaunchAllowed"] is False))
            checks.append(("导入前安全预检拦截明文 PII 与排行字节字面量",
                           pr_code == 200 and pr_safe["safeToImport"] is False
                           and pr_safe["findingCount"] >= 1
                           and USER_SAFETY.preflight({"hint": "0x31"})["findingCount"] >= 1))
            checks.append(("应急擦除缺少精确确认短语时拒绝执行",
                           er_code == 200 and er_denied["ok"] is False
                           and er_denied["error"] == "confirmation_required"))
            checks.append(("安全 JSON 解析拒绝深度炸弹、重复键与非有限数值",
                           deep_code == 400 and dup_code == 400 and nan_code == 400
                           and dup_body["error"] == "duplicate_json_key"))
        _phase_16()
        def _phase_17():
            # v2.11.0 global market standards conformance (technical A+ 100/100 only)
            import global_standards as GSTD
            gs_live = GSTD.verify()
            gs_http = _get(base, GLOBAL_STANDARDS_REPORT)
            checks.append(("全球市场与软件开发标准矩阵 51 体系技术条款 A+ 100/100 且外部认证未伪造",
                           gs_live["ok"]
                           and gs_live["summary"]["allFrameworksAtAPlus"] is True
                           and gs_live["summary"]["technicalScore"] == 100.0
                           and gs_live["summary"]["externallyCertified"] is False
                           and gs_http["ok"] is True
                           and gs_http["summary"]["frameworksCovered"] == len(GSTD.FRAMEWORKS)))
            import dev_standards as DSTD
            ds_live = DSTD.verify()
            checks.append(("软件开发标准 AST 与产物证据全部机器核验且复杂度预算达标",
                           ds_live["ok"] is True
                           and ds_live["evidence"]["complexityBudgetOk"] is True
                           and ds_live["evidence"]["astParseOk"] is True
                           and ds_live["evidence"]["contractOpenapiParity"] is True))
            checks.append(("SLSA in-toto 溯源与 OpenSSF 自检可验证且公开上线门禁未放宽",
                           GSTD.build_slsa_provenance()["verification"]["ok"] is True
                           and GSTD.build_scorecard_selfcheck()["verification"]["ok"] is True
                           and gs_live["honestBoundary"]["publicLaunchAllowed"] is False
                           and gs_live["honestBoundary"]["productionReadinessGate"] == "blocked"))

        _phase_17()
        def _phase_18():
            live_acceptance = {"checks": [{"pass": ok} for _, ok in checks] + [{"pass": True}],
                               "version": REL.VERSION}
            grade_rep = GRADE.evaluate(acceptance_override=live_acceptance)
            stored_grade = json.load(open(os.path.join(HERE, "grade_report.json"), encoding="utf-8")) \
                if os.path.isfile(os.path.join(HERE, "grade_report.json")) else {}
            trace = __import__("standards_traceability").verify()
            checks.append(("标准条款双向可追溯与独立复算 100/100 且未放宽门禁",
                           trace["ok"]
                           and trace["summary"]["allConsistent"] is True
                           and trace["summary"]["recomputedScore"] == 100.0
                           and trace["summary"]["reverseAssertionLinks"] >= 50
                           and trace["summary"]["reverseSourceLinks"] >= 4
                           and trace["summary"]["clausesTotal"] >= 350))
            checks.append(("A+ 工程评级达标且不解锁任何门禁",
                           grade_rep["grade"] == "A+" and grade_rep["score"] >= 95
                           and grade_rep["honestBoundary"]["gradeUnlocksNoGate"] is True
                           and grade_rep["honestBoundary"]["publicLaunchAllowed"] is False
                           and all(stored_grade.get(k) == grade_rep.get(k)
                                   for k in ("grade", "score", "gaps",
                                             "invariants", "honestBoundary"))))
            return checks
        _phase_18()
        def _phase_19():
            # v2.11.0 user-controlled plugin admission + local data lifecycle
            import plugin_admission as ADMISSION
            import local_lifecycle as LIFE
            safe_manifest = {
                "id": "admission_probe_card", "name": "准入探针", "version": "1.0.0",
                "card": {"titleZh": "准入探针", "endpoint": "/api/bangbang/status"},
                "permissions": {"externalNetwork": False},
            }
            bad_manifest = dict(safe_manifest, card={"titleZh": "恶意卡片", "html": "<script>1</script>"})
            pf_ok = _post(base, ADMISSION_PREFLIGHT, {"manifest": safe_manifest})
            pf_deny = _post(base, ADMISSION_PREFLIGHT, {"manifest": bad_manifest})
            checks.append(("插件静态准入预检拦截 HTML 注入与外联而不执行第三方代码",
                           pf_ok["ok"] is True and pf_ok["risk"] == "low"
                           and pf_ok["stored"] is False
                           and pf_deny["ok"] is False and pf_deny["risk"] == "denied"
                           and any(f["code"] == "html_injection_key" for f in pf_deny["findings"])))
            tmp_chain = os.path.join(tempfile.gettempdir(), "rb_admission_probe_%d.json" % os.getpid())
            try:
                auth = ADMISSION.authorize(safe_manifest, user_consented=True, receipt_file=tmp_chain)
                rev = ADMISSION.revoke(safe_manifest["id"], receipt_file=tmp_chain)
                chain = ADMISSION.verify(receipt_file=tmp_chain)
                checks.append(("用户显式同意授权与撤销哈希链可独立验证且不解锁门禁",
                               auth["ok"] is True and rev["ok"] is True
                               and chain["ok"] is True and chain["events"] == 2
                               and auth["admission"]["unlocksNoGate"] is True
                               and ADMISSION.report(receipt_file=tmp_chain)["activeAuthorizations"] == 0))
                try:
                    ADMISSION.authorize(safe_manifest, user_consented=False, receipt_file=tmp_chain)
                    consent_enforced = False
                except ValueError:
                    consent_enforced = True
                checks.append(("缺少 userConsented=true 时拒绝写入准入授权收据",
                               consent_enforced is True))
            finally:
                if os.path.exists(tmp_chain):
                    os.remove(tmp_chain)
            life_http = _get(base, USER_SAFETY_LIFECYCLE)
            drill_http = _post(base, USER_SAFETY_LIFECYCLE_DRILL, {})
            life_check = LIFE.verify()
            checks.append(("本地数据生命周期清单与隔离擦除演练可复现且不触碰真实数据",
                           life_http.get("inventory", {}).get("keyMaterialExcluded") is True
                           and drill_http["ok"] is True
                           and drill_http["realWorkspaceTouched"] is False
                           and drill_http["syntheticFilesRemoved"] == 3
                           and drill_http["unlocksNoGate"] is True
                           and life_check["ok"] is True))
            rep = _get(base, ADMISSION_REPORT)
            checks.append(("插件准入与生命周期新端点纳入契约且不解锁任何门禁",
                           rep["honestBoundary"]["admissionUnlocksNoGate"] is True
                           and rep["honestBoundary"]["thirdPartyCodeExecution"] is False
                           and HONEST_GATES["pluginAdmissionStaticGuard"] is True
                           and HONEST_GATES["localLifecycleDrillUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False))
        _phase_19()
        def _phase_20():
            # v2.11.0 runtime request guard, redacted audit chain and data retention
            import runtime_guard as GUARD
            import data_retention as RETENTION
            gv = GUARD.verify()
            guard_http = _get(base, RUNTIME_GUARD_POSTURE)
            replay_http = _post(base, RUNTIME_GUARD_REPLAY,
                                {"vectors": GUARD.self_test(port)["vectors"]})
            checks.append(("运行时请求护栏策略与自检链/离线回放 100% 一致且无持久化日志",
                           gv["ok"] is True
                           and guard_http["policy"]["persistentLogs"] is False
                           and guard_http["runtimeChain"]["ok"] is True
                           and replay_http["ok"] is True
                           and replay_http["checked"] == 8
                           and HONEST_GATES["runtimeGuardEnforced"] is True))
            before = len(srv.guard_chain.events)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("GET", "/api/bangbang/status",
                             headers={"Host": "evil.example:%d" % port})
                spoof_resp = conn.getresponse()
                spoof_code = spoof_resp.status
                spoof_error = json.loads(spoof_resp.read().decode("utf-8")).get("error")
            finally:
                conn.close()
            chain_after = srv.guard_chain.verify()
            checks.append(("HTTP 入口实际执行护栏并仅记录脱敏拒绝事件",
                           spoof_code == 403 and spoof_error == "host_not_allowed"
                           and len(srv.guard_chain.events) == before + 1
                           and chain_after["ok"] is True
                           and all("path" not in e and "headers" not in e
                                   for e in srv.guard_chain.events)))
            rv = RETENTION.verify()
            retention_http = _get(base, DATA_RETENTION_POSTURE)
            preview_http = _post(base, DATA_RETENTION_PREVIEW, {})
            checks.append(("数据留存字段级清单与擦除白名单独立一致且私钥排除",
                           rv["ok"] is True
                           and retention_http["inventory"]["keyMaterialExcluded"] is True
                           and not retention_http["inventory"]["undeclaredUserData"]
                           and retention_http["inventory"]["allowlistParity"] is True
                           and HONEST_GATES["dataRetentionPolicyUnlocksNoGate"] is True))
            checks.append(("擦除预览只读列出受影响路径且保护私钥与收据",
                           preview_http["executesErasure"] is False
                           and preview_http["keyMaterialProtected"] is True
                           and preview_http["receiptProtected"] is True
                           and preview_http["requireUserConfirmed"] is True
                           and preview_http["unlocksNoGate"] is True))
            checks.append(("运行时护栏与数据留存新端点纳入契约且不解锁任何门禁",
                           RUNTIME_GUARD_POSTURE in load_contract()["endpoints"].values()
                           and DATA_RETENTION_PREVIEW in load_contract()["endpoints"].values()
                           and HONEST_GATES["runtimeGuardReplayUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False
                           and HONEST_GATES["productionCollectionEnabled"] is False))
        _phase_20()
        def _phase_21():
            # v2.11.0 consent governance, withdrawal propagation and non-unlockable gates
            import consent_governance as CONSENT
            cv = CONSENT.verify()
            posture = _get(base, CONSENT_POSTURE)
            checks.append(("用户同意治理声明、脱敏同意链与离线回放独立一致",
                           cv["ok"] is True
                           and posture["selfTest"]["chain"]["ok"] is True
                           and posture["selfTest"]["replay"]["ok"] is True
                           and posture["selfTest"]["withdrawnScopeResidualActive"] is False
                           and posture["runtimeChain"]["ok"] is True
                           and HONEST_GATES["consentGovernanceEnforced"] is True))
            blocked_eval = _post(base, CONSENT_EVALUATE,
                                 {"scope": "productionCollectionEnabled", "consented": True})
            grant_eval = _post(base, CONSENT_EVALUATE,
                               {"scope": "plugin_admission", "consented": True})
            withdraw_eval = _post(base, CONSENT_EVALUATE,
                                  {"scope": "plugin_admission", "action": "withdraw"})
            checks.append(("显式同意绝不解锁被阻断的安全门禁且撤销后零残留",
                           blocked_eval["decision"] == "deny"
                           and blocked_eval["code"] == "gate_never_consentable"
                           and grant_eval["decision"] == "allow"
                           and grant_eval["persistentGrant"] is False
                           and withdraw_eval["decision"] == "allow"
                           and withdraw_eval["residualActive"] is False
                           and srv.consent_chain.residual_active("plugin_admission") is False
                           and srv.consent_chain.verify()["ok"] is True))
            replay_http = _post(base, CONSENT_REPLAY,
                                {"events": srv.consent_chain.events})
            checks.append(("同意链事件可由独立离线回放逐事件复算",
                           replay_http["ok"] is True
                           and replay_http["checked"] == len(srv.consent_chain.events)
                           and replay_http["headSha256"] == srv.consent_chain.verify()["headSha256"]))
            checks.append(("同意治理端点纳入契约且不解锁任何门禁",
                           CONSENT_POSTURE in load_contract()["endpoints"].values()
                           and CONSENT_EVALUATE in load_contract()["endpoints"].values()
                           and CONSENT_REPLAY in load_contract()["endpoints"].values()
                           and HONEST_GATES["consentNeverUnlocksBlockedGate"] is True
                           and HONEST_GATES["consentGovernanceUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False))
        _phase_21()
        def _phase_22():
            # v2.13.0 deny-by-default runtime capability sandbox + durable ledger integrity
            import capability_sandbox as CAPABILITY
            import ledger_integrity as LEDGER
            cv = CAPABILITY.verify()
            posture = _get(base, CAPABILITY_POSTURE)
            checks.append(("默认拒绝能力沙箱策略与脱敏链离线回放 100% 一致",
                           cv["ok"] is True
                           and posture["policy"]["defaultDecision"] == "deny"
                           and posture["selfTest"]["deniedNeverEscalate"] is True
                           and posture["selfTest"]["gateNeverDelegable"] is True
                           and posture["runtimeChain"]["ok"] is True
                           and HONEST_GATES["capabilitySandboxEnforced"] is True
                           and HONEST_GATES["capabilityDenyByDefault"] is True))
            forbidden_eval = _post(base, CAPABILITY_EVALUATE,
                                   {"pluginId": "vendor_a", "capability": "code.execute"})
            gate_eval = _post(base, CAPABILITY_EVALUATE,
                              {"pluginId": "vendor_a", "capability": "publicLaunchAllowed"})
            allowed_eval = _post(base, CAPABILITY_EVALUATE,
                                 {"pluginId": "vendor_a", "capability": "card.render",
                                  "declared": ["card.render"]})
            checks.append(("禁止能力与被阻断门禁不可委派且声明外能力被拒绝",
                           forbidden_eval["decision"] == "deny"
                           and forbidden_eval["code"] == "capability_forbidden"
                           and gate_eval["decision"] == "deny"
                           and gate_eval["code"] == "gate_never_delegable"
                           and allowed_eval["decision"] == "allow"
                           and allowed_eval["persistentGrant"] is False))
            before = len(srv.capability_chain.events)
            try:
                _post(base, HOST_REGISTER, dict(test_card, id="cap_escape_card",
                                                capabilities=["code.execute", "network.egress"]))
                checks.append(("插件注册路径实际执行能力护栏并拒绝提权声明", False))
            except urllib.error.HTTPError as exc:
                checks.append(("插件注册路径实际执行能力护栏并拒绝提权声明",
                               exc.code == 403
                               and len(srv.capability_chain.events) == before + 1
                               and srv.capability_chain.verify()["ok"] is True))
            replay_http = _post(base, CAPABILITY_REPLAY,
                                {"events": srv.capability_chain.events})
            checks.append(("能力链事件可由独立离线回放逐事件复算且无载荷明文",
                           replay_http["ok"] is True
                           and replay_http["checked"] == len(srv.capability_chain.events)
                           and replay_http["headSha256"] == srv.capability_chain.verify()["headSha256"]
                           and all("payload" not in e and "manifest" not in e
                                   for e in srv.capability_chain.events)))
            lv = LEDGER.verify()
            ledger_posture = _get(base, LEDGER_INTEGRITY_POSTURE)
            inventory = _get(base, LEDGER_INTEGRITY_INVENTORY)
            drill_http = _post(base, LEDGER_INTEGRITY_DRILL, {})
            checks.append(("全部原子写受 fsync 保护且篡改→检测→恢复演练仅用合成数据",
                           lv["ok"] is True
                           and ledger_posture["policy"]["durableWriteEvidence"]["complete"] is True
                           and ledger_posture["policy"]["durableWriteEvidence"]["unprotectedSites"] == []
                           and inventory["keyMaterialExcluded"] is True
                           and inventory["corruptCount"] == 0
                           and drill_http["ok"] is True
                           and drill_http["tamperDetected"] is True
                           and drill_http["realUserLedgersTouched"] is False
                           and drill_http["ownerKeysTouched"] is False
                           and HONEST_GATES["durableAtomicLedgerWrites"] is True))
            eps = load_contract()["endpoints"].values()
            checks.append(("能力沙箱与账本完整性新端点纳入契约且不解锁任何门禁",
                           CAPABILITY_POSTURE in eps and CAPABILITY_EVALUATE in eps
                           and CAPABILITY_REPLAY in eps and LEDGER_INTEGRITY_POSTURE in eps
                           and LEDGER_INTEGRITY_INVENTORY in eps and LEDGER_INTEGRITY_DRILL in eps
                           and HONEST_GATES["capabilitySandboxUnlocksNoGate"] is True
                           and HONEST_GATES["ledgerIntegrityUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False
                           and HONEST_GATES["productionCollectionEnabled"] is False))
        _phase_22()
        def _phase_23():
            # v2.13.0 AST import scanner + cross-chain Merkle inclusion proofs
            import import_scanner as IMPORT_SCANNER
            import chain_merkle as MERKLE
            iv = IMPORT_SCANNER.verify()
            mv = MERKLE.verify()
            scanner_posture = _get(base, IMPORT_SCANNER_POSTURE)
            merkle_posture = _get(base, CHAIN_MERKLE_POSTURE)
            checks.append(("本地插件源码 AST 静态扫描默认拒绝且不执行用户代码",
                           iv["ok"] is True
                           and scanner_posture["policy"]["defaultDecision"] == "reject"
                           and scanner_posture["policy"]["executesUserCode"] is False
                           and scanner_posture["selfTest"]["enforcementWired"] is True
                           and scanner_posture["selfTest"]["tamperRejected"] is True
                           and HONEST_GATES["importScannerEnforced"] is True
                           and HONEST_GATES["importScannerExecutesNoUserCode"] is True))
            clean_source = "def create_plugin():\n    return {'card': {'span': 1}}\n"
            hostile_source = "import socket\ndef f():\n    return eval('publicLaunchAllowed=True')\n"
            clean_dec = _post(base, IMPORT_SCANNER_SCAN, {"source": clean_source})
            hostile_dec = _post(base, IMPORT_SCANNER_SCAN, {"source": hostile_source})
            checks.append(("任意本地源码扫描仅回传脱敏规则且不回显源码明文",
                           clean_dec["decision"] == "allow"
                           and hostile_dec["decision"] == "reject"
                           and hostile_dec["ruleCount"] >= 3
                           and all(k not in jdump(hostile_dec) for k in
                                   ("socket", "eval(", "publicLaunchAllowed", "create_plugin"))
                           and clean_dec["executesUserCode"] is False))
            before = len(srv.import_chain.events)
            try:
                _post(base, HOST_REGISTER, dict(test_card, id="ast_blocked_card",
                                                source=hostile_source))
                checks.append(("插件注册导入面执行 AST 扫描并拒绝危险源码", False))
            except urllib.error.HTTPError as exc:
                checks.append(("插件注册导入面执行 AST 扫描并拒绝危险源码",
                               exc.code == 403
                               and len(srv.import_chain.events) == before + 1
                               and srv.import_chain.verify()["ok"] is True))
            clean_reg = _post(base, HOST_REGISTER, dict(test_card, id="ast_clean_card",
                                                        source=clean_source))
            checks.append(("干净源码通过扫描后准入且源码不污染插件清单",
                           clean_reg["ok"] is True
                           and clean_reg["plugin"]["id"] == "ast_clean_card"
                           and "source" not in clean_reg["plugin"]))
            scan_replay = _post(base, IMPORT_SCANNER_SCAN, {"source": clean_source})
            checks.append(("导入扫描决策链离线逐事件复算且无源码明文",
                           scan_replay["decision"] == "allow"
                           and len(srv.import_chain.events) >= 3
                           and srv.import_chain.verify()["ok"] is True
                           and all("source" not in e and "sourceText" not in e
                                   for e in srv.import_chain.events)))
            checks.append(("跨审计链 Merkle 聚合与包含证明自检全绿",
                           mv["ok"] is True
                           and merkle_posture["selfTest"]["allLeafProofsOk"] is True
                           and merkle_posture["selfTest"]["allCrossChainProofsOk"] is True
                           and merkle_posture["selfTest"]["allTamperRejected"] is True
                           and merkle_posture["policy"]["recordsPii"] is False
                           and merkle_posture["policy"]["persistentLogs"] is False))
            proof_doc = _post(base, CHAIN_MERKLE_PROOF, {})
            chain_proofs = proof_doc["chainProofs"]
            verified = []
            for name, proof in chain_proofs.items():
                v = _post(base, CHAIN_MERKLE_VERIFY, proof)
                verified.append(v["ok"] is True and v["recomputedRoot"] == v["expectedRoot"])
            bad_leaf = dict(chain_proofs["capability"]["leaf"], code="forged_ok")
            bad_verify = _post(base, CHAIN_MERKLE_VERIFY, dict(
                chain_proofs["capability"], leaf=bad_leaf))
            checks.append(("四条运行时脱敏链可生成并被离线验证包含证明，篡改叶被拒绝",
                           len(proof_doc["chains"]) == 4
                           and all(verified)
                           and bad_verify["ok"] is False))
            eps = load_contract()["endpoints"].values()
            checks.append(("AST 扫描与跨链 Merkle 端点纳入契约且不解锁任何门禁",
                           IMPORT_SCANNER_POSTURE in eps and IMPORT_SCANNER_SCAN in eps
                           and CHAIN_MERKLE_POSTURE in eps and CHAIN_MERKLE_PROOF in eps
                           and CHAIN_MERKLE_VERIFY in eps
                           and HONEST_GATES["importScannerUnlocksNoGate"] is True
                           and HONEST_GATES["chainMerklePersistsNoPii"] is True
                           and HONEST_GATES["chainMerkleUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False
                           and HONEST_GATES["productionCollectionEnabled"] is False))
        _phase_23()
        def _phase_24():
            # v2.14.0 offline release evidence attestation & cross-report drift detection
            import release_attestation as ATTESTATION
            av = ATTESTATION.verify()
            posture = _get(base, RELEASE_ATTESTATION_POSTURE)
            checks.append(("离线发行证据集认证 9/9 全绿且 44 份证据 Merkle 根独立一致",
                           av["ok"] is True
                           and posture["summary"]["checksPassed"] == 9
                           and posture["summary"]["checksTotal"] == 9
                           and posture["summary"]["checksFailed"] == 0
                           and posture["policy"]["acyclicEvidenceBinding"] is True
                           and posture["summary"]["evidenceMerkleRoot"] == av["evidenceMerkleRoot"]
                           and posture["selfTest"]["allLeafProofsOk"] is True
                           and posture["selfTest"]["tamperRejected"] is True
                           and posture["drill"]["ok"] is True
                           and posture["drill"]["realEvidenceTouched"] is False
                           and HONEST_GATES["releaseAttestationCrossReportVerifiable"] is True))
            ev_proof = _post(base, RELEASE_ATTESTATION_PROOF, {"evidence": "contract.json"})
            ev_ok = _post(base, RELEASE_ATTESTATION_VERIFY, ev_proof)
            forged = dict(ev_proof["leaf"], sha256="f" * 64)
            ev_bad = _post(base, RELEASE_ATTESTATION_VERIFY, dict(ev_proof, leaf=forged))
            checks.append(("单份证据包含证明可离线验证且篡改叶被确定性拒绝",
                           ev_proof["leaf"]["name"] == "contract.json"
                           and ev_ok["ok"] is True
                           and ev_ok["recomputedRoot"] == ev_ok["expectedRoot"]
                           and ev_bad["ok"] is False))
            eps = load_contract()["endpoints"].values()
            checks.append(("证据集认证端点纳入契约且不解锁任何门禁",
                           RELEASE_ATTESTATION_POSTURE in eps
                           and RELEASE_ATTESTATION_PROOF in eps
                           and RELEASE_ATTESTATION_VERIFY in eps
                           and HONEST_GATES["releaseAttestationDetectsDrift"] is True
                           and HONEST_GATES["releaseAttestationUnlocksNoGate"] is True
                           and HONEST_GATES["productionReadinessGate"] == "blocked"
                           and HONEST_GATES["publicLaunchAllowed"] is False
                           and HONEST_GATES["productionCollectionEnabled"] is False))
        _phase_24()
        return checks
    finally:
        VENDOR.CHANNELS_FILE = saved_channels_file
        REVENUE.REVENUE_FILE = saved_revenue_file
        HOSTMOD.PLUGINS_FILE = saved_plugins_file
        HOSTMOD.LAYOUT_FILE = saved_layout_file
        HOSTMOD.HOST._added = saved_host_added
        HOSTMOD.HOST._layout = saved_host_layout
        HOSTMOD.HOST._enabled = saved_host_enabled
        for bid, st in LB.STORES.items():
            st.file = saved_lb_files[bid]
        srv.shutdown()
        srv.server_close()
        for tmp_path in all_tmp:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)


def verify():
    contract = build_contract()
    if os.path.exists(CONTRACT):
        with open(CONTRACT, "r", encoding="utf-8") as fh:
            existing = json.load(fh)
        contract["rootSha256"] = root_hash(contract)
        assert existing["rootSha256"] == contract["rootSha256"], "contract drift"
    else:
        atomic_write_text(CONTRACT, jdump(contract) + "\n")
    checks = run_integration()
    passed = sum(1 for _, ok in checks if ok)
    doc = {
        "artifact": "redpacket_bangbang_acceptance",
        "schema": SCHEMA + "/acceptance",
        "at": now(),
        "checks": [{"name": name, "pass": bool(ok)} for name, ok in checks],
        "summary": {"passed": passed, "failed": len(checks) - passed, "total": len(checks)},
        "contractRootSha256": contract["rootSha256"],
        "gates": HONEST_GATES,
    }
    atomic_write_text(ACCEPTANCE, jdump(doc) + "\n")
    return doc


def render_dashboard():
    """Write a self-contained, offline, draggable split-board HTML dashboard."""
    contract = build_contract() if not os.path.exists(CONTRACT) else load_contract()
    template = os.path.join(HERE, "dashboard_template.html")
    with open(template, "r", encoding="utf-8") as fh:
        html = fh.read()
    marker = "<!-- contractRootSha256: " + contract["rootSha256"] + " -->\n"
    html = html.replace("</head>", marker + "</head>", 1)
    csp = csp_for_html(html)
    meta = '<meta http-equiv="Content-Security-Policy" content="' + csp + '">'
    html, n = re.subn(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">',
                      lambda _m: meta, html, count=1)
    if n != 1:
        raise RuntimeError("dashboard CSP meta tag missing")
    atomic_write_text(DASHBOARD, html)
    with open(template, "r", encoding="utf-8") as fh:
        tmpl = fh.read()
    synced_tmpl = re.sub(r'<meta http-equiv="Content-Security-Policy" content="[^"]*">',
                         lambda _m: meta, tmpl, count=1)
    if synced_tmpl != tmpl:
        atomic_write_text(template, synced_tmpl)
    return DASHBOARD, len(html.encode("utf-8"))


def main():
    ap = argparse.ArgumentParser(description="Redpacket Bangbang standalone program")
    ap.add_argument("--serve", action="store_true", help="start loopback HTTP service")
    ap.add_argument("--port", type=int, default=8770, help="loopback port (default 8770)")
    ap.add_argument("--verify", action="store_true", help="run full contract + live integration acceptance")
    ap.add_argument("--status", action="store_true", help="print contract and honest-boundary gates")
    ap.add_argument("--render-dashboard", action="store_true", help="render standalone offline dashboard HTML")
    ap.add_argument("--audit", action="store_true", help="run read-only quality audit and write quality_audit.json")
    ap.add_argument("--market-analysis", action="store_true", help="write market_analysis.json from research snapshot")
    ap.add_argument("--permission-audit", action="store_true", help="write permission_audit.json")
    ap.add_argument("--write-api-spec", action="store_true", help="write OpenAPI 3.1 api_spec.json")
    args = ap.parse_args()
    if args.write_api_spec:
        contract = build_contract()
        atomic_write_text(CONTRACT, jdump(contract) + "\n")
        spec = build_api_spec()
        atomic_write_text(os.path.join(HERE, "api_spec.json"), jdump(spec) + "\n")
        print(jdump({"ok": True, "openapi": spec["openapi"], "paths": len(spec["paths"]),
                     "version": spec["info"]["version"]}))
        return 0
    if args.market_analysis:
        import market_analysis as MARKET
        doc = MARKET.analyze()
        atomic_write_text(MARKET.REPORT_FILE, jdump(doc) + "\n")
        print(jdump({"rootSha256": doc["rootSha256"],
                     "chromeTop100UsersM": doc["chromeTop100"]["usersTotalM"],
                     "shopifyTop100Stores": doc["shopifyTop100"]["storesTotal"]}))
        return 0
    if args.permission_audit:
        import market_analysis as MARKET
        doc = MARKET.audit_all_plugins()
        atomic_write_text(MARKET.PERMISSION_FILE, jdump(doc) + "\n")
        print(jdump({"allLeastPrivilege": doc["allLeastPrivilege"],
                     "manifestCount": doc["manifestCount"],
                     "rootSha256": doc["rootSha256"]}))
        return 0 if doc["allLeastPrivilege"] else 1
    if args.audit:
        # CLI audit must cover the same 11 chains as the live HTTP audit.
        rep = AUDIT.audit(core=sys.modules[__name__],
                          attestation=TriAttestationStore(),
                          signals=RankSignalStore(), write_report=True)
        print(jdump({"qualityScore": rep["qualityScore"], "summary": rep["summary"],
                     "auditRootSha256": rep["rootSha256"]}))
        return 0 if rep["summary"]["checksFailed"] == 0 else 1
    if args.verify:
        doc = verify()
        print(jdump({"summary": doc["summary"], "contractRootSha256": doc["contractRootSha256"]}))
        return 0 if doc["summary"]["failed"] == 0 else 1
    if args.status:
        print(jdump(load_contract()["honestBoundary"]))
        return 0
    if args.render_dashboard:
        p, n = render_dashboard()
        print(jdump({"dashboard": p, "bytes": n}))
        return 0
    if args.serve:
        srv = serve("127.0.0.1", args.port)
        print("Redpacket Bangbang listening on http://127.0.0.1:%d" % args.port, flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
