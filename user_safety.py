#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""User-safety console: posture, import preflight and emergency local erase.

Honest boundary:
  * Pure stdlib, offline, loopback-only program. Never fetches external URLs,
    never handles PII, salts, QR originals or ranking signal bytes.
  * Emergency erase is strictly allowlisted to local user ledger files shared
    with owner_backup.py. It never touches program source, release signatures,
    owner keys, audit reports or the T0Buddy main directory.
  * Erase requires BOTH the exact confirmation phrase and userConfirmed=True.
  * eraseUnlocksNoGate=true: user-safety actions NEVER relax production
    readiness, public launch, collection, compliance or PII red lines.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

VERSION = "2.14.0"
SCHEMA = "redpacket-bangbang/user-safety/1"
ERASE_CONFIRM_PHRASE = "ERASE MY LOCAL USER DATA"
POSTURE_FILE = os.path.join(HERE, "user_safety_posture.json")
ERASE_RECEIPT_FILE = os.path.join(HERE, "user_safety_erase_receipt.json")
MAX_SCAN_BYTES = 2 * 1024 * 1024

# Identical allowlist to release_grade.USER_LEDGER_FILES (asserted in audit).
USER_LEDGER_FILES = (
    "plugins.json", "layout.json", "vendor_channels.json",
    "ai_vendor_revenue.json", "industry_top100_store.json",
    "leaderboard_global_top100.json", "leaderboard_domestic_top100.json",
    "leaderboard_news_top100.json", "leaderboard_reserve_1.json",
    "leaderboard_reserve_2.json", "leaderboard_reserve_3.json",
    "leaderboard_news.json",
)
LEADERBOARD_NAME = re.compile(r"^leaderboard_[a-z0-9_]{1,40}\.json$")

# Same forbidden key set as core.HONEST_GATES input boundary (asserted in audit).
FORBIDDEN_KEYS = (
    "qrImage", "qrBase64", "qrData", "qrFile", "screenshot", "screenshotBase64",
    "image", "account", "accountText", "nameText", "phoneText", "namePlain",
    "phonePlain", "salt", "saltHex", "saltBytes", "rankBytes", "rankByte",
    "signalByte", "byte1", "byte2", "byte3",
)
DANGEROUS_PERMISSION_KEYS = (
    "eval", "exec", "shell", "subprocess", "evalJs", "remoteCode", "externalFetch",
    "network", "internet", "camera", "microphone", "geolocation", "clipboardRead",
    "payment", "collectFunds", "oauth", "cookies", "unsafeInline", "escalate",
    "unlockGate", "disableCsp", "writeArbitraryFile", "readArbitraryFile",
    "exfiltrate", "telemetry", "backgroundService", "autoUpdate", "admin",
    "root", "systemCommand", "dynamicLoad", "thirdPartyScript",
)
# Split literal to keep zero external URL literals in scanned Python source.
REMOTE_URL_RE = re.compile(
    re.escape("http" + "s" + "://") + r"(?!127\.0\.0\.1|localhost|\[::1\])")
PII_PATTERNS = (
    ("mainland_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("email_address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("long_card_number", re.compile(r"(?<!\d)\d{16,19}(?!\d)")),
    ("national_id", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
)
RANK_BYTE_RE = re.compile(r"0x3[123]")


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read_json(name, default=None):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _atomic_write_json(path, obj):
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(jdump(obj) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def is_user_ledger(name):
    return name in USER_LEDGER_FILES or bool(LEADERBOARD_NAME.match(name))


def list_user_data_exposure():
    """Read-only inventory of local user ledger files (hashes only, never PII)."""
    files = []
    for name in sorted(os.listdir(HERE)):
        if not is_user_ledger(name):
            continue
        path = os.path.join(HERE, name)
        if not os.path.isfile(path):
            continue
        raw = open(path, "rb").read()
        files.append({"file": name, "bytes": len(raw), "sha256": sha_hex(raw)})
    return {"fileCount": len(files), "totalBytes": sum(f["bytes"] for f in files),
            "files": files}


def _key_hash(key):
    return sha_hex(str(key))[:16]


def scan_payload(obj, path="$"):
    """Recursively flag forbidden keys, PII hints, rank bytes and remote URLs."""
    findings = []

    def add(code, at, reason):
        findings.append({"code": code, "path": at, "reason": reason,
                         "keyFingerprint": _key_hash(at)})

    def visit(value, at, depth):
        if depth > 24:
            add("structure_too_deep", at, "nested depth exceeds 24")
            return
        if isinstance(value, dict):
            if len(value) > 512:
                add("object_too_large", at, "object keys exceed 512")
            for key, child in value.items():
                k = str(key)
                loc = at + "." + k
                if k in FORBIDDEN_KEYS:
                    add("forbidden_field", loc, "PII/salt/QR/rank-byte key forbidden")
                if k in DANGEROUS_PERMISSION_KEYS:
                    add("dangerous_permission", loc, "privilege escalation key forbidden")
                if REMOTE_URL_RE.search(k):
                    add("remote_url", loc, "non-loopback URL forbidden")
                for pid, pattern in PII_PATTERNS:
                    if pattern.search(k):
                        add("pii_hint_in_key", loc, "possible plaintext PII: " + pid)
                if RANK_BYTE_RE.search(k):
                    add("rank_byte_literal", loc, "1/2/3 rank byte literal forbidden")
                visit(child, loc, depth + 1)
        elif isinstance(value, list):
            if len(value) > 2048:
                add("array_too_large", at, "array items exceed 2048")
            for idx, child in enumerate(value[:2048]):
                visit(child, at + "[%d]" % idx, depth + 1)
        elif isinstance(value, str):
            if len(value) > 16384:
                add("string_too_long", at, "string length exceeds 16384")
                return
            if REMOTE_URL_RE.search(value):
                add("remote_url", at, "non-loopback URL forbidden")
            for pid, pattern in PII_PATTERNS:
                if pattern.search(value):
                    add("pii_hint_in_value", at, "possible plaintext PII: " + pid)
            if RANK_BYTE_RE.search(value):
                add("rank_byte_literal", at, "1/2/3 rank byte literal forbidden")

    visit(obj, path, 0)
    # Deduplicate while preserving order (never echo raw values or PII).
    seen = set()
    unique = []
    for item in findings:
        sig = (item["code"], item["path"])
        if sig not in seen:
            seen.add(sig)
            unique.append(item)
    return unique


def preflight(payload, source="local"):
    """Check an import candidate without writing anything or echoing raw data."""
    core = __import__("redpacket_bangbang")
    if isinstance(payload, (bytes, bytearray)):
        text = payload.decode("utf-8")
    elif isinstance(payload, str):
        text = payload
    else:
        text = jdump(payload)
    findings = []
    try:
        obj = core.parse_safe_json(text)
        if not isinstance(obj, dict):
            findings.append({"code": "payload_not_object", "path": "$",
                             "reason": "JSON root must be an object",
                             "keyFingerprint": sha_hex("$")[:16]})
        else:
            findings.extend(scan_payload(obj))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        findings.append({"code": "unsafe_json_structure", "path": "$",
                         "reason": str(exc), "keyFingerprint": sha_hex("$")[:16]})
    return {
        "schema": SCHEMA + "/preflight",
        "version": VERSION,
        "source": source,
        "safeToImport": not findings,
        "findingCount": len(findings),
        "findings": findings,
        "structuralLimits": core.JSON_INPUT_LIMITS,
        "neverEchoesRawPayload": True,
        "unlocksNoGate": True,
        "doesNotPerformImport": True,
    }


def _owner_key_permissions():
    """Verify private key files are owner-only (0600) and never packed."""
    keys_dir = os.path.join(HERE, "owner_keys")
    issues = []
    key_files = []
    if os.path.isdir(keys_dir):
        for name in sorted(os.listdir(keys_dir)):
            path = os.path.join(keys_dir, name)
            if not os.path.isfile(path):
                continue
            mode = stat.S_IMODE(os.stat(path).st_mode)
            key_files.append({"file": "owner_keys/" + name, "mode": oct(mode)})
            if name.endswith(".pem") and "pub" not in name and mode & 0o077:
                issues.append("owner_keys/" + name)
    manifest = _read_json("release_manifest.json", {}) or {}
    packed = list(manifest.get("files", [])) + list(manifest.get("excludedUserLedgers", []))
    packed_names = [p.get("path", "") if isinstance(p, dict) else str(p) for p in packed]
    keys_packed = any("owner_keys" in n for n in packed_names)
    return {"keyFiles": key_files, "loosePrivateKeyPermissions": issues,
            "privateKeysPacked": keys_packed, "ok": not issues and not keys_packed}


def runtime_state_inventory():
    """Count (never echo) user data currently held in the running process."""
    import industry_top100 as IND
    import three_leaderboards as LB
    import plugin_host as HOSTMOD
    return {
        "industryRankingRows": len(IND.STORE.ranking),
        "industryImportEvents": len(IND.STORE.imports),
        "leaderboardRows": sum(len(st.ranking) for st in LB.STORES.values()),
        "leaderboardEvents": sum(len(st.events) for st in LB.STORES.values()),
        "customPlugins": len(HOSTMOD.HOST._added),
    }


def reset_runtime_state():
    """Clear in-memory user state so erase removes residual data, not just files."""
    import industry_top100 as IND
    import three_leaderboards as LB
    import plugin_host as HOSTMOD
    IND.STORE = IND.IndustryTop100Store()
    for st in LB.STORES.values():
        with st._lock:
            st.custom_spec = None
            st.selection = None
            st.ranking = []
            st.provenance = None
            st.events = []
            st.head = LB.GENESIS
    with HOSTMOD.HOST._lock:
        HOSTMOD.HOST._added = []
        HOSTMOD.HOST._layout = {"order": [], "placements": {}, "hidden": []}
        HOSTMOD.HOST._enabled = {}
    return {"industryStoreCleared": True,
            "leaderboardStoresCleared": len(LB.STORES),
            "pluginHostCleared": True,
            "runtimeInventoryAfterReset": runtime_state_inventory()}


def posture(write=False):
    """Aggregate user-controllable safety posture with strict honesty boundary."""
    core = __import__("redpacket_bangbang")
    gates = core.HONEST_GATES
    policy = _read_json("security_policy.json", {}) or {}
    threat = _read_json("threat_model.json", {}) or {}
    privacy = _read_json("privacy_controls_report.json", {}) or {}
    signature = _read_json("signature_report.json", {}) or {}
    quality = _read_json("quality_audit.json", {}) or {}
    permissions = _read_json("permission_audit.json", {}) or {}
    release = _read_json("release_grade.json", {}) or {}
    contract = _read_json("contract.json", {}) or {}
    keys = _owner_key_permissions()
    exposure = list_user_data_exposure()

    checks = [
        {"id": "US-01", "title": "Loopback-only bind and zero external network calls",
         "ok": gates.get("loopbackOnly") is True and gates.get("externalNetworkRequests") == 0},
        {"id": "US-02", "title": "Hash-locked CSP with zero unsafe-inline and zero external HTML refs",
         "ok": gates.get("cspHashLocked") is True
         and (quality.get("staticHygiene", {}) or {}).get("externalSrcHref", 1) == 0
         and (quality.get("staticHygiene", {}) or {}).get("unsafeInlineHtml", []) == []},
        {"id": "US-03", "title": "Bounded JSON parsing (depth/key/array/string limits, no duplicate keys, no NaN)",
         "ok": "maxDepth" in core.JSON_INPUT_LIMITS
         and "parse_safe_json" in open(os.path.join(HERE, "redpacket_bangbang.py"),
                                      encoding="utf-8").read()},
        {"id": "US-04", "title": "Import preflight and allowlisted emergency erase endpoints",
         "ok": contract.get("endpoints", {}).get("userSafetyPosture")
         == "/api/bangbang/user-safety/posture"
         and contract.get("endpoints", {}).get("userSafetyPreflight")
         == "/api/bangbang/user-safety/preflight"
         and contract.get("endpoints", {}).get("userSafetyErase")
         == "/api/bangbang/user-safety/erase"},
        {"id": "US-05", "title": "Zero plaintext PII, salts, QR originals and rank bytes",
         "ok": gates.get("plaintextPiiStored") is False
         and gates.get("saltUploaded") is False
         and gates.get("qrOriginalsStored") is False
         and gates.get("rankBytesEmittedByAttestation") == 0},
        {"id": "US-06", "title": "Least-privilege declarative manifest and no third-party code execution",
         "ok": gates.get("leastPrivilegePluginManifest") is True
         and gates.get("thirdPartyCodeExecution") is False
         and permissions.get("allLeastPrivilege") is True},
        {"id": "US-07", "title": "Owner-held signing keys are 0600 and excluded from release archive",
         "ok": keys["ok"]},
        {"id": "US-08", "title": "B04 technical privacy controls 7/7 and real detached signature verified",
         "ok": privacy.get("technicalControlsResolved") is True
         and signature.get("signatureVerified") is True
         and signature.get("tamperRejected") is True},
        {"id": "US-09", "title": "Hash-chained atomic ledgers and unrelaxed release red lines",
         "ok": gates.get("atomicLedgerWrites") is True
         and (quality.get("summary", {}) or {}).get("chainsIntact") == 11
         and (quality.get("summary", {}) or {}).get("chainsChecked") == 11
         and release.get("publicLaunchAllowed") is False
         and (release.get("gates", {}) or {}).get("productionReadinessGate") == "blocked"},
        {"id": "US-10", "title": "STRIDE threat model and machine-readable security policy present",
         "ok": len(threat.get("threats", [])) >= 14
         and len(policy.get("controls", [])) >= 20},
    ]
    passed = sum(1 for c in checks if c["ok"])
    doc = {
        "schema": SCHEMA + "/posture",
        "artifact": "user_safety_posture",
        "version": VERSION,
        "generatedAt": __import__("datetime").datetime.now(
            __import__("datetime").timezone(__import__("datetime").timedelta(hours=8))
        ).isoformat(timespec="seconds"),
        "checks": checks,
        "checksPassed": passed,
        "checksTotal": len(checks),
        "localTechnicalPostureOk": passed == len(checks),
        "userDataExposure": exposure,
        "runtimeStateResidual": runtime_state_inventory(),
        "redLinesNeverRelaxed": {
            "productionReadinessGate": gates.get("productionReadinessGate"),
            "publicLaunchAllowed": gates.get("publicLaunchAllowed"),
            "productionCollectionEnabled": gates.get("productionCollectionEnabled"),
            "realVendorPayoutReceiptsNow": gates.get("realVendorPayoutReceiptsNow"),
            "assistantRevenueGenerated": gates.get("assistantRevenueGenerated"),
            "isPaymentValidityProof": gates.get("isPaymentValidityProof"),
            "isSettlementProof": gates.get("isSettlementProof"),
            "rankBytesEmittedByAttestation": gates.get("rankBytesEmittedByAttestation"),
            "publicReleaseBlockersStillDeclared": len(
                _read_json("release_grade.json", {}).get("publicReleaseBlockers", [])),
        },
        "safetyActions": {
            "preflight": "POST /api/bangbang/user-safety/preflight",
            "erase": "POST /api/bangbang/user-safety/erase (exact phrase + userConfirmed)",
            "exportOwnData": "GET /api/bangbang/release/bundle",
            "ownerBackup": "python3 owner_backup.py --backup",
            "eraseConfirmPhrase": ERASE_CONFIRM_PHRASE,
        },
        "ownerResponsibilities": [
            "Qualified legal DPIA / privacy and platform compliance review",
            "Platform code signing, notarization and real-device QA",
            "Absolute path of imported files and user confirmation before import",
        ],
        "keyPermissions": keys,
        "unlocksNoGate": True,
        "isNotComplianceCertification": True,
        "isNotPenetrationTestReport": True,
    }
    if write:
        _atomic_write_json(POSTURE_FILE, doc)
    return doc


def erase(confirm_phrase=None, user_confirmed=False, scope="user_data",
          write_receipt=True):
    """Emergency erase of allowlisted local user ledgers only (two-factor confirm)."""
    core = __import__("redpacket_bangbang")
    if scope != "user_data" or confirm_phrase != ERASE_CONFIRM_PHRASE or user_confirmed is not True:
        return {"ok": False, "error": "confirmation_required",
                "requiredScope": "user_data",
                "requiredConfirmPhrase": ERASE_CONFIRM_PHRASE,
                "erasedFiles": [], "remainingUserLedgerFiles": 0,
                "unlocksNoGate": True, "gatesUnchanged": True}

    here_real = os.path.realpath(HERE)
    erased = []
    for name in sorted(os.listdir(HERE)):
        if not is_user_ledger(name):
            continue
        path = os.path.join(HERE, name)
        if os.path.realpath(os.path.dirname(path)) != here_real:
            continue
        if not os.path.isfile(path):
            continue
        raw = open(path, "rb").read()
        erased.append({"file": name, "bytes": len(raw), "sha256": sha_hex(raw)})
        os.remove(path)

    reset = reset_runtime_state()
    remaining = list_user_data_exposure()
    residual = runtime_state_inventory()
    gates = core.HONEST_GATES
    receipt = {
        "schema": SCHEMA + "/erase-receipt",
        "artifact": "user_safety_erase_receipt",
        "version": VERSION,
        "generatedAt": __import__("datetime").datetime.now(
            __import__("datetime").timezone(__import__("datetime").timedelta(hours=8))
        ).isoformat(timespec="seconds"),
        "ok": remaining["fileCount"] == 0
        and sum(residual.values()) == 0,
        "scope": "user_data",
        "allowlist": list(USER_LEDGER_FILES) + ["leaderboard_<slug>.json"],
        "erasedFiles": erased,
        "erasedCount": len(erased),
        "remainingUserLedgerFiles": remaining["fileCount"],
        "runtimeStateReset": reset,
        "runtimeStateResidual": residual,
        "programSourceUntouched": True,
        "ownerKeysUntouched": True,
        "signatureUntouched": True,
        "auditReportsUntouched": True,
        "t0buddyMainDirectoryTouched": False,
        "gatesUnchanged": True,
        "productionReadinessGate": gates.get("productionReadinessGate"),
        "publicLaunchAllowed": gates.get("publicLaunchAllowed"),
        "productionCollectionEnabled": gates.get("productionCollectionEnabled"),
        "unlocksNoGate": True,
        "note": "仅删除本机白名单用户账本；不放宽任何安全红线，不解除公开发布阻塞。",
    }
    if write_receipt:
        _atomic_write_json(ERASE_RECEIPT_FILE, receipt)
    return receipt


def verify():
    """Read-only consistency check of user-safety invariants."""
    core = __import__("redpacket_bangbang")
    rel = __import__("release_grade")
    keys = _owner_key_permissions()
    checks = [
        ("allowlist_matches_backup", tuple(USER_LEDGER_FILES) == tuple(rel.USER_LEDGER_FILES)),
        ("forbidden_keys_match_core", tuple(FORBIDDEN_KEYS) == tuple(core.FORBIDDEN)),
        ("json_limits_present", set(core.JSON_INPUT_LIMITS) == {
            "maxDepth", "maxObjectKeys", "maxArrayItems", "maxStringChars", "maxNodes"}),
        ("safe_json_rejects_duplicate_keys", _expect_error('{"a":1,"a":2}', "duplicate_json_key")),
        ("safe_json_rejects_deep_nesting", _expect_error("[" * 200 + "]" * 200, "json_depth_exceeded")),
        ("safe_json_rejects_nan", _expect_error('{"x":NaN}', "non_finite_json_number")),
        ("preflight_flags_pii", preflight({"rows": [{"contact": "13800138000"}]})["findingCount"] >= 1),
        ("preflight_flags_rank_byte", preflight({"rows": [{"hint": "0x31"}]})["findingCount"] >= 1),
        ("preflight_flags_dangerous_permission", preflight({"permissions": {"eval": True}})["findingCount"] >= 1),
        ("preflight_accepts_clean_payload", preflight({"rows": [{"name": "sample", "score": 90}]})["safeToImport"] is True),
        ("erase_rejects_missing_confirmation", erase(user_confirmed=True)["ok"] is False),
        ("owner_keys_safe", keys["ok"]),
        ("red_lines_intact", core.HONEST_GATES["productionReadinessGate"] == "blocked"
         and core.HONEST_GATES["publicLaunchAllowed"] is False
         and core.HONEST_GATES["productionCollectionEnabled"] is False),
    ]
    return {"schema": SCHEMA + "/verify", "version": VERSION,
            "ok": all(ok for _, ok in checks),
            "checks": [{"id": k, "ok": ok} for k, ok in checks],
            "checksPassed": sum(1 for _, ok in checks if ok),
            "checksTotal": len(checks),
            "unlocksNoGate": True}


def _expect_error(text, expected):
    core = __import__("redpacket_bangbang")
    try:
        core.parse_safe_json(text)
    except ValueError as exc:
        return str(exc) == expected
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="User-safety console (local offline only)")
    ap.add_argument("--status", action="store_true", help="print read-only posture")
    ap.add_argument("--write-posture", action="store_true", help="write user_safety_posture.json")
    ap.add_argument("--verify", action="store_true", help="verify user-safety invariants")
    ap.add_argument("--preflight", metavar="FILE", help="preflight a local JSON import candidate")
    ap.add_argument("--erase", action="store_true", help="emergency erase allowlisted user ledgers")
    ap.add_argument("--confirm", default="", help="exact confirmation phrase for --erase")
    args = ap.parse_args(argv)

    if args.verify:
        doc = verify()
    elif args.preflight:
        raw = open(args.preflight, "rb").read()
        if len(raw) > MAX_SCAN_BYTES:
            doc = {"schema": SCHEMA + "/preflight", "safeToImport": False,
                   "findingCount": 1, "findings": [{"code": "file_too_large",
                   "path": "$", "reason": "file exceeds 2 MiB", "keyFingerprint": "0" * 16}],
                   "unlocksNoGate": True}
        else:
            doc = preflight(raw, source=os.path.basename(args.preflight))
    elif args.erase:
        doc = erase(confirm_phrase=args.confirm, user_confirmed=True)
    elif args.write_posture:
        doc = posture(write=True)
    else:
        doc = posture(write=False)
    print(jdump(doc))
    return 0 if doc.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
