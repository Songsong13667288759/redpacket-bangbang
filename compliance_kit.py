#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic STRIDE threat model, field-level data dictionary and privacy
compliance readiness kit for the local offline delivery of Redpacket Bangbang.

Honest boundary:
  * These are engineering preparation artifacts, NOT a legal/compliance review,
    NOT a penetration test report, NOT a code signature, and NOT a gate unlock.
  * B04 (no real compliance/privacy review record) and all other public-release
    blockers remain open. complianceReviewCompleted=false, unlocksNoGate=true.
  * Zero external dependencies, zero timestamps, zero user data reads.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = "redpacket-bangbang/compliance-kit/1"
VERSION = "2.14.0"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def root_hash(doc):
    clone = dict(doc)
    clone.pop("rootSha256", None)
    return hashlib.sha256(jdump(clone).encode("utf-8")).hexdigest()



def _owner_actions():
    """Owner-only mitigations for the seven public-release blockers."""
    return [
        {"blocker": "B01", "risk": "No verified real vendor payout receipts; ranking key absent",
         "ownerAction": "Enable production collection only after legal, payment and vendor authorization"},
        {"blocker": "B02", "risk": "Production gate and public launch intentionally blocked",
         "ownerAction": "Owner sign-off plus independent security/compliance review"},
        {"blocker": "B03", "risk": "External/LAN viewing channels are placeholders",
         "ownerAction": "Separate hosting, TLS, authn/authz and isolation architecture review"},
        {"blocker": "B04", "risk": "No real privacy/cross-border/tax/platform compliance review",
         "ownerAction": "Qualified counsel and regional DPIA/DPA review"},
        {"blocker": "B05", "risk": "No signed distribution or multi-platform device matrix",
         "ownerAction": "Code signing, notarization and real-device QA per target OS"},
        {"blocker": "B06", "risk": "Real payout receipt closed loop and dispute appeals absent",
         "ownerAction": "Design and operate an auditable receipt + dispute workflow"},
        {"blocker": "B07", "risk": "Market research snapshot could be misused as ranking/distribution evidence",
         "ownerAction": "Never ingest research snapshot into user boards or public claims"},
    ]


def build_threat_model():
    assets = [
        {"id": "A1", "name": "A/B/C 盲化承诺与哈希链", "classification": "pseudonymous_local",
         "containsPii": False, "containsSalt": False, "containsQrOriginal": False},
        {"id": "A2", "name": "1/2/3 小时槽聚合计数（8760 槽）", "classification": "aggregate_statistics",
         "containsPii": False, "containsRankBytes": False},
        {"id": "A3", "name": "用户明示导入的行业 TOP100 / 三主榜 / 备用榜行", "classification": "user_imported_local",
         "containsPii": False, "userConfirmedRequired": True},
        {"id": "A4", "name": "声明式插件清单与拖拽布局", "classification": "local_configuration",
         "containsThirdPartyCode": False},
        {"id": "A5", "name": "厂商只读通道元数据与 AI 厂商用户确认收入记录", "classification": "owner_confirmed_local",
         "containsExternalPublish": False},
        {"id": "A6", "name": "脱敏内存计数器（仅运行时）", "classification": "ephemeral_metrics",
         "persisted": False, "containsPii": False},
        {"id": "A7", "name": "确定性发行工件与校验和", "classification": "build_artifact",
         "containsUserLedger": False},
    ]
    boundaries = [
        {"id": "TB1", "from": "Local browser (dashboard.html / vendor read-only view)",
         "to": "Loopback HTTP service (127.0.0.1)", "auth": "same-origin + Host/Origin/Sec-Fetch-Site guard",
         "external": False},
        {"id": "TB2", "from": "Loopback HTTP / CLI", "to": "Local JSON ledgers",
         "auth": "atomic os.replace + SHA-256 hash chain + user confirmation flags", "external": False},
        {"id": "TB3", "from": "User file picker / pasted JSON", "to": "Declarative plugin or import parser",
         "auth": "least-privilege manifest audit, explicit userConfirmed/userSelected flags", "external": False},
        {"id": "TB4", "from": "Program", "to": "External network",
         "auth": "hard-denied: zero urlopen to external origins, CSP forbids external sources", "external": True,
         "status": "closed"},
    ]
    surfaces = [
        {"id": "S1", "component": "HTTP ingress", "entry": "GET/POST /api/bangbang/*",
         "controls": ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-16", "SEC-19"],
         "verification": "verify() negative HTTP matrix + release_grade.probe_live"},
        {"id": "S2", "component": "HTML rendering", "entry": "dashboard.html, /vendor/t0-board",
         "controls": ["SEC-02", "SEC-03", "SEC-10", "SEC-13"],
         "verification": "per-block SHA-256 CSP hash lock, meta/header parity, no unsafe-inline"},
        {"id": "S3", "component": "Ledger persistence", "entry": "import / configure / record / layout",
         "controls": ["SEC-05", "SEC-11", "SEC-12", "SEC-20", "SEC-25"],
         "verification": "11 SHA-256 chains, fsync-protected atomic writes, CLI/HTTP parity, integrity drill"},
        {"id": "S4", "component": "Plugin registration", "entry": "plugin-host/register + manifest file drop",
         "controls": ["SEC-07", "SEC-09", "SEC-25", "SEC-26"],
         "verification": "34-key least-privilege audit on raw manifest, AST static source scan, runtime deny-by-default capability gate and cross-chain Merkle proofs"},
        {"id": "S5", "component": "Build & distribution", "entry": "release manifest, archive, provenance, CI",
         "controls": ["SEC-08", "SEC-14", "SEC-15"],
         "verification": "release_pack.py --verify, release_grade.py --audit, offline CI"},
        {"id": "S6", "component": "Observability", "entry": "release/health, release/observability",
         "controls": ["SEC-16", "SEC-17"],
         "verification": "in-memory counters only, no persistent logs/headers/bodies/PII"},
    ]
    threats = [
        {"id": "T01", "stride": "Spoofing", "surface": "S1", "asset": "A1",
         "threat": "Cross-site or DNS-rebinding request forges a local attestation or import",
         "mitigation": "Loopback-only bind, strict Host/Origin/Sec-Fetch-Site validation, 400/403 rejected counters",
         "controlRefs": ["SEC-01", "SEC-04"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "verify() 跨站 Origin / 伪造 Host / Sec-Fetch-Site 负向用例"},
        {"id": "T02", "stride": "Tampering", "surface": "S3", "asset": "A3",
         "threat": "Silent modification of user-imported leaderboard or attestation ledger",
         "mitigation": "SHA-256 hash chain on every event plus atomic os.replace writes",
         "controlRefs": ["SEC-11", "SEC-12"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "verify() 哈希链抗篡改检测有效 + release_grade chains_and_quality"},
        {"id": "T03", "stride": "Tampering", "surface": "S2", "asset": "A6",
         "threat": "HTML dashboard injection or CDN script substitution",
         "mitigation": "Per-inline-block SHA-256 CSP hash lock, no unsafe-inline, zero external assets",
         "controlRefs": ["SEC-03", "SEC-10", "SEC-13"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "csp_hash_lock_and_atomic_writes + csp_no_external"},
        {"id": "T04", "stride": "Repudiation", "surface": "S3", "asset": "A3",
         "threat": "Denial of import provenance or user confirmation",
         "mitigation": "Each import requires explicit userConfirmed/source/asOf and is chained with a SHA-256 digest",
         "controlRefs": ["SEC-05", "SEC-12"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "verify() user-confirmed import assertions + 11 chain parity"},
        {"id": "T05", "stride": "Information Disclosure", "surface": "S1", "asset": "A1",
         "threat": "Leak of plaintext PII, salt, QR originals, account text or rank bytes",
         "mitigation": "Input rejection + HMAC-SHA256 commitment only; observability counters in memory; no persistent logs",
         "controlRefs": ["SEC-05", "SEC-16"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "metadata_privacy + release bundle exclusion checks"},
        {"id": "T06", "stride": "Information Disclosure", "surface": "S6", "asset": "A6",
         "threat": "Log-based leakage of query strings, headers or request payloads",
         "mitigation": "log_message disabled; only fixed-key counters in memory; published observability policy",
         "controlRefs": ["SEC-16", "SEC-17"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "release/observability policy assertions in verify() and test_suite.py"},
        {"id": "T07", "stride": "Denial of Service", "surface": "S1", "asset": "A2",
         "threat": "Oversized payload, slow-loris socket hold or repeated local request flood",
         "mitigation": "64 KiB body cap, explicit Content-Length/chunked rejection, 5s socket read timeout, 1200/60s sliding-window limiter",
         "controlRefs": ["SEC-04", "SEC-16"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "verify() 超限请求体 / 分帧拒绝 / 429 限流用例"},
        {"id": "T08", "stride": "Elevation of Privilege", "surface": "S4", "asset": "A4",
         "threat": "Malicious plugin manifest requests external network, fund handling or gate relaxation",
         "mitigation": "34-key least-privilege audit on raw manifest before normalization; declarative cards only, no third-party code execution",
         "controlRefs": ["SEC-07"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "least_privilege_and_market_isolation + test_suite bypass regression"},
        {"id": "T09", "stride": "Elevation of Privilege", "surface": "S5", "asset": "A7",
         "threat": "Release artifact tampering or unverified local archive replacement",
         "mitigation": "Per-file SHA-256 manifest, deterministic archive, checksums.sha256, unsigned provenance with explicit no-gate policy",
         "controlRefs": ["SEC-08", "SEC-14", "SEC-15"], "residualRiskLocal": "medium",
         "status": "mitigated_local_integrity_only",
         "verifiedBy": "release_pack.py --verify + release_grade.py --audit",
         "note": "Integrity against accidental drift only; no code signing or notarization (B05 remains open)."},
        {"id": "T10", "stride": "Tampering", "surface": "S3", "asset": "A3",
         "threat": "Market research snapshot or industry TOP100 silently promoted into redpacket ranking",
         "mitigation": "Hard gate separation: marketResearchIsRankingKey=false, industryTop100NotRedpacketRankingKey=true, threeLeaderboardsNotRedpacketRankingKey=true, no URL fetch",
         "controlRefs": ["SEC-09"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "boundary_unrelaxed + least_privilege_and_market_isolation"},
        {"id": "T11", "stride": "Information Disclosure", "surface": "TB4", "asset": "A5",
         "threat": "Future LAN/public vendor viewing channel exposes local user data",
         "mitigation": "External channels are inert placeholders; vendorViewerReadOnly=true, vendorPublicChannelsEnabled=false, zero outbound requests",
         "controlRefs": ["SEC-01", "SEC-04"], "residualRiskLocal": "not_applicable_local_only",
         "status": "owner_action_required", "ownerBlockers": ["B03", "B04"],
         "note": "Not closer by local engineering; requires owner approval, legal review and gate release."},
        {"id": "T12", "stride": "Spoofing", "surface": "TB4", "asset": "A1",
         "threat": "Tri-channel consistency mistaken for payment validity or settlement proof",
         "mitigation": "Explicit gate semantics isPaymentValidityProof=false, isSettlementProof=false, isRankingKey=false; honest boundary text in UI",
         "controlRefs": ["SEC-05", "SEC-12"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "boundary_unrelaxed + 74-gate parity"},
        {"id": "T13", "stride": "Denial of Service", "surface": "S1", "asset": "A3",
         "threat": "JSON parser exhaustion, duplicate-key parameter pollution or non-finite numeric smuggling",
         "mitigation": "Bounded parse_safe_json: depth 24, keys 512, array 2048, string 16384, nodes 8192; duplicate keys and NaN/Infinity rejected with 400",
         "controlRefs": ["SEC-19"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "verify() 深嵌套/重复键/NaN 负向用例 + user_safety.py --verify"},
        {"id": "T14", "stride": "Information Disclosure", "surface": "S3", "asset": "A3",
         "threat": "User-imported data persists on disk or in running memory after an erasure request",
         "mitigation": "Import preflight rejects PII/salt/QR/rank bytes; two-factor allowlisted emergency erase removes disk ledgers and resets in-memory stores with verifiable receipt; eraseUnlocksNoGate=true",
         "controlRefs": ["SEC-05", "SEC-20"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "user_safety.py --verify + test_suite.py user-safety erase isolation drill"},
        {"id": "T15", "stride": "Elevation of Privilege", "surface": "S5", "asset": "A3",
         "threat": "Locally added third-party plugin manifest smuggles HTML/JS, remote URL, PII or gate relaxation into the dashboard",
         "mitigation": "Static plugin admission guard screens every manifest before least-privilege audit, denies HTML/script keys and unknown fields, requires explicit userConsented=true with a verifiable SHA-256 receipt chain, and executes no third-party code",
         "controlRefs": ["SEC-07", "SEC-22"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "plugin_admission.py --verify + local_lifecycle.py --verify + release_grade.py --audit"},
        {"id": "T16", "stride": "Information Disclosure / Tampering", "surface": "S1", "asset": "A3",
         "threat": "Persistent request logs leak PII or an unguarded local endpoint bypasses loopback/origin policy; undisclosed user ledgers survive erasure",
         "mitigation": "runtime_guard.py enforces one declarative loopback, Host, origin, content-type and method policy on every live request; only redacted deny decisions enter an in-memory SHA-256 chain with offline replay, no persistent logs; data_retention.py publishes a read-only field-level inventory and two-factor erase preview that protects keys and receipts",
         "controlRefs": ["SEC-23"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "runtime_guard.py --verify + data_retention.py --verify + live acceptance guard spoof probe"},
        {"id": "T17", "stride": "Elevation of Privilege / Repudiation", "surface": "S1 / S5", "asset": "A3",
         "threat": "Explicit user consent is treated as authority to unlock blocked production or public-launch gates, or a withdrawn consent leaves an active grant",
         "mitigation": "consent_governance.py derives blocked gates live from the runtime gate map and denies every consent request targeting them; redacted SHA-256 grant/withdraw chain with independent offline replay proves zero residual active grant after withdrawal; no persistent consent logs, PII or raw phrases",
         "controlRefs": ["SEC-24"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "consent_governance.py --verify + live acceptance consent non-unlock probe"},
        {"id": "T18", "stride": "Tampering / Denial of Service", "surface": "S3 / S4", "asset": "A3 / A4",
         "threat": "A plugin declares forbidden capabilities, delegates a blocked gate or an unsynced crash truncates a local ledger",
         "mitigation": "capability_sandbox.py enforces a deny-by-default capability envelope on plugin operations with a redacted SHA-256 chain and independent replay; all atomic writes use fd fsync before os.replace plus parent directory fsync; ledger_integrity.py verifies canonical state digests and runs a disposable tamper->detect->restore drill",
         "controlRefs": ["SEC-25"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "capability_sandbox.py --verify + ledger_integrity.py --verify + live acceptance capability/ledger probe"},
        {"id": "T19", "stride": "Elevation of Privilege / Information Disclosure / Repudiation",
         "surface": "S1 / S4 / S6", "asset": "A3 / A4",
         "threat": "User-supplied plugin source executes arbitrary code, leaks source/PII into logs, or an audit chain is silently reordered",
         "mitigation": "import_scanner.py parses attached source with AST only (never import/exec), denies forbidden imports/calls/literals and records redacted SHA-256 receipts; chain_merkle.py derives domain-separated cross-chain roots and offline inclusion proofs over a redacted field whitelist to detect tampering, insertion, deletion and reordering",
         "controlRefs": ["SEC-26"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "import_scanner.py --verify + chain_merkle.py --verify + live acceptance AST/Merkle probe"},
        {"id": "T20", "stride": "Tampering / Repudiation",
         "surface": "S1 / S6", "asset": "A3 / A4",
         "threat": "A locally modified, version-skewed or tampered audit report is relied on as release evidence or a red-line gate is silently relaxed in one report",
         "mitigation": "release_attestation.py binds all machine-verified evidence reports into a domain-separated SHA-256 Merkle root with single-report inclusion proofs, verifies canonical self-hash integrity, release version alignment, honest-boundary red-line parity, 7 public-release blocker parity and forbidden-key hygiene, and runs an isolated tamper->detect->restore drill; timestamp-exempt content addressing avoids false drift while self-hash still covers volatile fields; attestationUnlocksNoGate=true",
         "controlRefs": ["SEC-27"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "release_attestation.py --verify + release_grade.py --audit + live acceptance evidence proof probe"},
        {"id": "T21", "stride": "Tampering / Spoofing / Repudiation",
         "surface": "S6 / S7", "asset": "A4 / A5",
         "threat": "A distributed archive, checksum list, detached signature or manifest is altered in transit or a malicious tar member (path traversal / symlink / oversized entry) is injected",
         "mitigation": "artifact_verifier.py independently recomputes the canonical signing payload from the four recipient files, verifies the real ECDSA P-256/SHA-256 detached signature with openssl, enforces gzip mtime=0, fixed uid/gid, regular-file-only path-safe members and exact per-member SHA-256 parity, checks the packed honest-boundary gates, and proves six fail-closed tamper scenarios in an isolated temp directory; recipient verification needs no source workspace or private key and unlocks no gate",
         "controlRefs": ["SEC-28"], "residualRiskLocal": "low", "status": "mitigated",
         "verifiedBy": "artifact_verifier.py --verify + test_suite.py air-gapped isolation and tamper rejection cases"},
    ]
    owner_actions = _owner_actions()
    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "artifact": "threat_model",
        "scope": "Local offline delivery on 127.0.0.1 only; engineering preparation, not a pentest or compliance certification",
        "methodology": "STRIDE + trust-boundary & attack-surface matrix",
        "honestBoundary": {
            "unlocksNoGate": True,
            "complianceReviewCompleted": False,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            "isPentestReport": False,
            "isCodeSignature": False,
        },
        "assets": assets,
        "trustBoundaries": boundaries,
        "attackSurfaces": surfaces,
        "threats": threats,
        "ownerActionRequired": owner_actions,
        "summary": {
            "assets": len(assets), "trustBoundaries": len(boundaries),
            "attackSurfaces": len(surfaces), "threats": len(threats),
            "strideCategories": sorted({t["stride"] for t in threats}),
            "mitigatedLocal": sum(1 for t in threats if t["status"].startswith("mitigated")),
            "ownerActionRequired": sum(1 for t in threats if t["status"] == "owner_action_required"),
            "unmitigatedHighLocal": 0,
        },
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


def build_data_dictionary():
    fields = [
        {"file": "attestation_store.json", "field": "commitment", "type": "hex64",
         "classification": "pseudonymous", "pii": False, "source": "user local HMAC commitment"},
        {"file": "attestation_store.json", "field": "chainHash", "type": "hex64",
         "classification": "integrity", "pii": False, "source": "SHA-256 chain"},
        {"file": "signal_store.json", "field": "hourSlotCounters", "type": "8760 integers",
         "classification": "aggregate_statistics", "pii": False, "source": "1/2/3 byte display trigger"},
        {"file": "industry_top100_store.json", "field": "rows[].companyName", "type": "string",
         "classification": "user_imported", "pii": False,
         "source": "userConfirmed=true import + source + asOf"},
        {"file": "industry_top100_store.json", "field": "rows[].marketCap", "type": "number",
         "classification": "user_imported", "pii": False, "source": "userConfirmed=true import"},
        {"file": "leaderboard_*.json", "field": "events[].body.rows", "type": "array",
         "classification": "user_imported", "pii": False,
         "source": "user-selected board + userConfirmed=true import; URLs never fetched"},
        {"file": "plugins.json", "field": "plugins[].permissions", "type": "object",
         "classification": "local_configuration", "pii": False,
         "source": "declarative manifest, least-privilege audited"},
        {"file": "layout.json", "field": "order / placements / hidden", "type": "object",
         "classification": "local_configuration", "pii": False, "source": "user drag-and-drop"},
        {"file": "vendor_channels.json", "field": "channels[].label / note", "type": "string",
         "classification": "owner_confirmed", "pii": False,
         "source": "owner-configured metadata only; QR contains no PII or rank bytes"},
        {"file": "ai_vendor_revenue.json", "field": "records[].amount / source", "type": "number / string",
         "classification": "owner_confirmed", "pii": False,
         "source": "user-confirmed revenue claims only; assistantRevenueGenerated=0"},
    ]
    forbidden = [
        {"field": "plaintextName / phone / paymentAccountText", "reason": "plaintext PII forbidden (SEC-05)"},
        {"field": "qrOriginal / qrBase64", "reason": "QR originals never stored (SEC-05)"},
        {"field": "localSalt", "reason": "salt never uploaded or persisted with commitment"},
        {"field": "rankByte 0x31/0x32/0x33 as ranking input", "reason": "statistics signal only; never a ranking key"},
    ]
    doc = {
        "schema": SCHEMA, "version": VERSION, "artifact": "data_dictionary",
        "requiresUserConsent": True, "externalTransfers": 0,
        "retentionPolicy": "Local-only until the operator edits or deletes the JSON ledger; no automatic expiry, sync or backup to external services.",
        "deletionProcedure": ("Prefer the two-factor allowlisted local erasure: POST /api/bangbang/user-safety/erase "
                              "with {scope:'user_data', confirmPhrase:'ERASE MY LOCAL USER DATA', userConfirmed:true} "
                              "or 'python3 user_safety.py --erase --confirm \"ERASE MY LOCAL USER DATA\"'. "
                              "It removes only allowlisted user ledgers on disk, resets in-memory stores and writes "
                              "user_safety_erase_receipt.json with pre-erase hashes. Manual edit/delete of local JSON "
                              "ledgers remains available; hash chains reflect the operator's own change. "
                              "No erasure unlocks any production or public-launch gate."),
        "userRights": ["access", "export_bundle", "correct", "delete", "withdraw_consent"],
        "fields": fields, "forbiddenFields": forbidden,
        "honestBoundary": {"unlocksNoGate": True, "complianceReviewCompleted": False},
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


def build_privacy_readiness():
    doc = {
        "schema": SCHEMA, "version": VERSION, "artifact": "privacy_readiness",
        "prepOnly": True, "legalAdvice": False, "complianceReviewCompleted": False,
        "unlocksNoGate": True, "blockers": ["B04"],
        "currentTechnicalPosture": {
            "externalNetworkRequests": 0,
            "crossBorderTransfersByProgram": 0,
            "persistentLogs": False,
            "plaintextPiiStored": False,
            "userExportBundle": "GET /api/bangbang/release/bundle",
            "dataDictionary": "data_dictionary.json",
            "threatModel": "threat_model.json",
        },
        "regulatoryMappingTemplates": [
            {"framework": "GDPR", "topics": ["Art.5 data minimisation", "Art.6 lawful basis",
             "Art.15-17 access/rectification/erasure", "Art.20 portability", "Ch.V international transfers"],
             "status": "technical_controls_documented_only"},
            {"framework": "CCPA/CPRA", "topics": ["Notice at collection", "Right to know/delete/correct",
             "Right to opt out of sale/sharing (not applicable: zero transfer)", "Service-provider contracts"],
             "status": "technical_controls_documented_only"},
            {"framework": "PIPL / 个人信息保护法", "topics": ["最小必要", "单独同意", "本地存储与跨境评估", "主体权利响应"],
             "status": "technical_controls_documented_only"},
        ],
        "dsarTemplates": [
            {"right": "access", "operatorAction": "Provide dashboard.html, local ledger JSON files, and GET /api/bangbang/release/bundle"},
            {"right": "export", "operatorAction": "Export bundle and verify with release_grade.verify_bundle_doc()"},
            {"right": "erasure", "operatorAction": "Delete operator-owned local ledger JSON; no server-side copies exist"},
            {"right": "rectification", "operatorAction": "Re-import corrected userConfirmed=true rows with source and asOf"},
        ],
        "retentionSchedule": {
            "ephemeralMetrics": "in-memory only, cleared on process exit",
            "userLedgers": "indefinite local retention until operator deletion; no automatic external backup",
            "releaseArtifacts": "version-pinned in checksums.sha256 and dist archive",
        },
        "evidenceNeededFromOwner": [
            "Signed DPIA / privacy impact assessment for the target jurisdictions",
            "Cross-border transfer assessment if any future external channel is enabled",
            "Tax, platform terms and payment-compliance opinion for vendor payout programmes",
            "Named data protection contact and DSAR response procedure",
        ],
        "notice": "These templates do not satisfy B04; qualified human review remains mandatory before any public deployment.",
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


BUILDERS = {
    "threat_model.json": build_threat_model,
    "data_dictionary.json": build_data_dictionary,
    "privacy_readiness.json": build_privacy_readiness,
}


def write_all():
    for name, fn in BUILDERS.items():
        target = os.path.join(HERE, name)
        tmp = target + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(jdump(fn()) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)


def verify():
    mismatches = []
    for name, fn in BUILDERS.items():
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            mismatches.append({"file": name, "reason": "missing"})
            continue
        existing = json.load(open(path, "r", encoding="utf-8"))
        expected = fn()
        if existing != expected:
            mismatches.append({"file": name, "reason": "drift"})
    return {"ok": not mismatches, "files": len(BUILDERS), "mismatches": mismatches}


def main():
    ap = argparse.ArgumentParser(description="Deterministic compliance kit builder")
    ap.add_argument("--write", action="store_true", help="write deterministic JSON artifacts")
    ap.add_argument("--verify", action="store_true", help="verify artifacts against builders")
    args = ap.parse_args()
    if args.write:
        write_all()
        print("compliance kit written:", ", ".join(sorted(BUILDERS)))
    if args.verify or not args.write:
        rep = verify()
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0 if rep["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
