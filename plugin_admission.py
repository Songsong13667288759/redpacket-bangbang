"""User-controlled static admission guard for locally added plugin manifests.

This module never executes third-party code, never fetches remote resources and
never echoes raw manifest values into reports. Admission evidence is a tamper-
evident SHA-256 hash chain of redacted receipts, and never unlocks any release
or production gate.
"""
import hashlib
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "plugin_admission.json")
POLICY_VERSION = "plugin-admission/1"
ZERO_HASH = "0" * 64

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
ENDPOINT_PREFIX = "/api/bangbang/"
HTML_INJECTION_KEYS = frozenset((
    "html", "rawHtml", "innerHTML", "script", "js", "javascript",
    "onload", "onclick", "onerror", "srcdoc", "iframe", "evalJs",
))
GATE_RELAX_KEYS = frozenset((
    "productionCollectionEnabled", "publicLaunchAllowed", "externalNetworkRequests",
    "thirdPartyCodeExecution", "signalIsGateUnlock", "signalIsRankingKey",
    "objectiveRankingMutable", "paymentCollectionDelegated", "vendorPublicChannelsEnabled",
))
CONSENT_KEY = "userConsented"
MAX_MANIFEST_BYTES = 32768


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _atomic_write_json(path, obj):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(jdump(obj) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_json(path, default=None):
    if not os.path.isfile(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _finding(code, reason):
    return {"code": code, "reason": reason}


def _scan_keys(doc):
    """Delegate deep non-echoing payload screening to user_safety."""
    return __import__("user_safety").scan_payload(doc)


def _manifest_digest(doc):
    """Bind only the manifest payload, excluding the user's consent flag."""
    clone = {k: v for k, v in doc.items() if k != CONSENT_KEY} if isinstance(doc, dict) else doc
    return sha_hex(jdump(clone))


def inspect_manifest(doc):
    """Classify a plugin manifest without executing or echoing its content."""
    findings = []
    if not isinstance(doc, dict):
        return {"ok": False, "risk": "denied", "findings": [_finding("manifest_not_object", "manifest must be a JSON object")],
                "manifestSha256": "", "consentRequired": True, "explicitConsent": False,
                "policyVersion": POLICY_VERSION, "unlocksNoGate": True}
    if len(jdump(doc).encode("utf-8")) > MAX_MANIFEST_BYTES:
        findings.append(_finding("manifest_too_large", "manifest exceeds 32768 bytes"))
    pid = doc.get("id")
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        findings.append(_finding("invalid_id", "plugin id must match ^[a-z0-9][a-z0-9_-]{1,63}$"))
    version = doc.get("version")
    if not isinstance(version, str) or not SEMVER_RE.fullmatch(version):
        findings.append(_finding("invalid_version", "plugin version must be semver X.Y.Z"))
    card = doc.get("card")
    if not isinstance(card, dict):
        findings.append(_finding("missing_card", "card object is required"))
    else:
        endpoint = card.get("endpoint")
        if endpoint is not None:
            if (not isinstance(endpoint, str) or not endpoint.startswith(ENDPOINT_PREFIX)
                    or ".." in endpoint or "?" in endpoint or "#" in endpoint
                    or "//" in endpoint[len(ENDPOINT_PREFIX):]):
                findings.append(_finding("invalid_endpoint", "endpoint must be a plain /api/bangbang/* path"))
        for key in card:
            if key in HTML_INJECTION_KEYS:
                findings.append(_finding("html_injection_key", "card must not contain raw HTML or script keys"))
    permissions = doc.get("permissions", {})
    if not isinstance(permissions, dict):
        findings.append(_finding("invalid_permissions", "permissions must be an object"))
    elif any(permissions.values()):
        findings.append(_finding("privileged_permission_declared", "all permission flags must be false"))
    gates = doc.get("honestBoundary", {}).get("gates", {}) if isinstance(doc.get("honestBoundary"), dict) else {}
    if isinstance(gates, dict):
        for key in gates:
            if key in GATE_RELAX_KEYS and gates[key] not in (False, 0, None):
                findings.append(_finding("gate_relax_attempt", "plugin cannot declare release or ranking gates"))
    extra_keys = sorted(set(doc) - {"id", "name", "version", "card", "permissions", "honestBoundary", CONSENT_KEY})
    if extra_keys:
        findings.append(_finding("unknown_manifest_fields", "manifest contains non-contractual fields"))
    findings.extend(_scan_keys(doc))
    consent = doc.get(CONSENT_KEY)
    explicit = consent is True
    if CONSENT_KEY in doc and not isinstance(consent, bool):
        findings.append(_finding("invalid_consent_flag", "userConsented must be boolean when present"))
    denied = bool(findings) or any(f["code"] in (
        "html_injection_key", "gate_relax_attempt", "privileged_permission_declared",
        "forbidden_field", "dangerous_permission", "remote_url", "pii_hint_in_key",
        "pii_hint_in_value", "rank_byte_literal",
    ) for f in findings)
    risk = "denied" if denied else ("elevated" if extra_keys else "low")
    consent_required = risk != "low" or explicit is False
    return {
        "ok": not denied,
        "risk": risk,
        "findings": findings,
        "manifestSha256": _manifest_digest(doc),
        "consentRequired": consent_required,
        "explicitConsent": explicit,
        "policyVersion": POLICY_VERSION,
        "unlocksNoGate": True,
    }


def preflight(doc):
    """Read-only admission check; writes nothing and never returns raw values."""
    result = inspect_manifest(doc)
    result["stored"] = False
    return result


def _append_event(event, receipt_file):
    path = receipt_file or REPORT_FILE
    doc = _read_json(path, None) or {"schema": "redpacket-bangbang/plugin-admission/1",
                                     "policyVersion": POLICY_VERSION,
                                     "events": [], "headSha256": ZERO_HASH}
    prev = doc.get("headSha256", ZERO_HASH)
    event = dict(event)
    event["prevSha256"] = prev
    event["eventSha256"] = sha_hex(jdump(event))
    prev = sha_hex(prev + event["eventSha256"])
    doc["events"] = list(doc.get("events", [])) + [event]
    doc["headSha256"] = prev
    doc["eventCount"] = len(doc["events"])
    _atomic_write_json(path, doc)
    return event, prev


def authorize(doc, user_consented=False, receipt_file=None):
    """Record an explicit user-approved admission receipt on a verifiable chain."""
    result = inspect_manifest(doc)
    if not result["ok"] or result["risk"] == "denied":
        raise ValueError("plugin admission denied: %s" % ",".join(
            sorted({f["code"] for f in result["findings"]})) or "policy_violation")
    if result["consentRequired"] and user_consented is not True:
        raise ValueError("explicit userConsented=true is required for this plugin")
    event, head = _append_event({
        "event": "authorize",
        "id": doc["id"],
        "version": doc["version"],
        "manifestSha256": result["manifestSha256"],
        "risk": result["risk"],
        "findingsCount": len(result["findings"]),
        "userConsented": user_consented is True,
    }, receipt_file)
    return {"ok": True, "receipt": event, "headSha256": head,
            "admission": result, "unlocksNoGate": True}


def revoke(pid, receipt_file=None):
    """Append a revocation event without deleting prior audit history."""
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        raise ValueError("invalid plugin id")
    event, head = _append_event({"event": "revoke", "id": pid}, receipt_file)
    return {"ok": True, "receipt": event, "headSha256": head}


def report(receipt_file=None, write=False):
    """Return a read-only admission policy and chain summary."""
    path = receipt_file or REPORT_FILE
    doc = _read_json(path, None) or {
        "schema": "redpacket-bangbang/plugin-admission/1",
        "policyVersion": POLICY_VERSION, "events": [], "headSha256": ZERO_HASH,
        "eventCount": 0,
    }
    doc["honestBoundary"] = {
        "thirdPartyCodeExecution": False,
        "admissionIsGate": False,
        "admissionUnlocksNoGate": True,
        "productionReadinessGate": "blocked",
        "publicLaunchAllowed": False,
    }
    if write:
        _atomic_write_json(path, doc)
    events = doc.get("events", [])
    active = {}
    for ev in events:
        if ev.get("event") == "authorize":
            active[ev["id"]] = ev.get("manifestSha256")
        elif ev.get("event") == "revoke":
            active.pop(ev.get("id"), None)
    return {
        "schema": doc["schema"],
        "policyVersion": POLICY_VERSION,
        "maxManifestBytes": MAX_MANIFEST_BYTES,
        "endpointPrefix": ENDPOINT_PREFIX,
        "forbiddenInlineKeys": sorted(HTML_INJECTION_KEYS),
        "consentKey": CONSENT_KEY,
        "eventCount": len(events),
        "activeAuthorizations": len(active),
        "headSha256": doc.get("headSha256", ZERO_HASH),
        "honestBoundary": {
            "thirdPartyCodeExecution": False,
            "admissionIsGate": False,
            "admissionUnlocksNoGate": True,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
        },
    }


def verify(receipt_file=None):
    """Independently recompute the admission receipt chain and policy binding."""
    path = receipt_file or REPORT_FILE
    doc = _read_json(path, None)
    if not isinstance(doc, dict):
        return {"ok": True, "events": 0, "headSha256": ZERO_HASH, "absent": True}
    prev = ZERO_HASH
    for idx, item in enumerate(doc.get("events", [])):
        if item.get("prevSha256") != prev:
            return {"ok": False, "error": "chain_break", "at": idx}
        clone = {k: v for k, v in item.items() if k != "eventSha256"}
        if item.get("eventSha256") != sha_hex(jdump(clone)):
            return {"ok": False, "error": "receipt_tampered", "at": idx}
        prev = sha_hex(prev + item["eventSha256"])
    ok = (doc.get("headSha256") == prev
          and doc.get("policyVersion") == POLICY_VERSION
          and doc.get("eventCount") == len(doc.get("events", [])))
    return {"ok": ok, "events": len(doc.get("events", [])),
            "headSha256": doc.get("headSha256"), "computedHeadSha256": prev}


def main():
    print(jdump({"report": report(write=True), "verify": verify()}))
    return 0 if verify()["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
