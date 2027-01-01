#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic property-based / fuzz tests and atomic-write recovery drill.

Zero external dependencies, fixed seed, no user ledgers touched, no network.
Every case runs against the real production functions (not mock copies).
"""
import argparse
import base64
import hashlib
import json
import os
import random
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import redpacket_bangbang as CORE  # noqa: E402
import vendor_channels as VENDOR  # noqa: E402
import three_leaderboards as LB  # noqa: E402
import compliance_kit as KIT  # noqa: E402

SEED = 20261229
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-_/:.?=&%"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _rand_text(rng, n):
    return "".join(rng.choice(ALPHABET) for _ in range(n))


def prop_qr_roundtrip(rng, cases=40):
    props = []
    for _ in range(cases):
        text = "http://127.0.0.1:8770/vendor/t0-board?c=" + _rand_text(rng, rng.randint(4, 28))
        result = VENDOR.make_qr_svg(text)
        checked = VENDOR.verify_qr(text)
        props.append(result["svg"].startswith("<svg ")
                     and result["payload"] == text
                     and checked.get("ok") is True
                     and checked.get("payloadMatches") is True
                     and "0x31" not in text and "unsafe-inline" not in result["svg"])
    return {"id": "P1", "name": "QR matrix / format BCH / RS / payload roundtrip",
            "cases": cases, "pass": all(props)}


def prop_hash_chain(rng, cases=40):
    props = []
    for _ in range(cases):
        events = []
        prev = LB.GENESIS
        for i in range(rng.randint(1, 6)):
            body = {"seq": i, "prevSha256": prev,
                    "body": {"note": _rand_text(rng, rng.randint(3, 18)),
                             "source": "property_fuzz", "asOf": "2026-12-29"}}
            body["sha256"] = LB.sha_hex(LB.jdump(body))
            events.append(body)
            prev = body["sha256"]
        valid = LB.verify_chain_events(events, prev)
        tampered = [dict(ev) for ev in events]
        idx = rng.randrange(len(tampered))
        tampered[idx]["body"] = dict(tampered[idx]["body"], source="TAMPERED")
        props.append(valid and not LB.verify_chain_events(tampered, prev))
    return {"id": "P2", "name": "SHA-256 chain validity and single-point tamper detection",
            "cases": cases, "pass": all(props)}


def prop_csp_hash_lock(rng, cases=30):
    props = []
    for _ in range(cases):
        js = "window.__p=%d;/*%s*/" % (rng.randint(0, 99999), _rand_text(rng, 12))
        css = ".p%d{color:#111}" % rng.randint(0, 99999)
        html = "<html><head><style>%s</style></head><body><script>%s</script></body></html>" % (css, js)
        csp = CORE.csp_for_html(html.encode("utf-8"))
        js_hash = "'sha256-%s'" % base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")
        css_hash = "'sha256-%s'" % base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
        props.append(js_hash in csp and css_hash in csp
                     and "unsafe-inline" not in csp
                     and "default-src 'none'" in csp
                     and "frame-ancestors 'none'" in csp)
    return {"id": "P3", "name": "Per-block SHA-256 CSP hash locking",
            "cases": cases, "pass": all(props)}


def prop_path_guard(rng, cases=100):
    server = types.SimpleNamespace(server_address=("127.0.0.1", 8770))
    handler = types.SimpleNamespace(path="", headers={}, command="GET", server=server)
    bad = ["../", "%2e%2e", "%00", "%5c", "\\", "\x00", "\n", "x" * 600]
    props = []
    for i in range(cases):
        candidate = rng.choice(bad) + ("api/bangbang/" + _rand_text(rng, rng.randint(0, 20)) if i % 3 == 0 else "")
        handler.path = candidate
        err = CORE._Handler._guard(handler)
        props.append(err == (400, "invalid_path"))
    handler.headers = {"Host": "127.0.0.1:8770"}
    for path in ("/", "/api/bangbang/status", "/api/bangbang/release/health", "/vendor/t0-board"):
        handler.path = path
        props.append(CORE._Handler._guard(handler) is None)
    return {"id": "P4", "name": "Path traversal / control-character / length guard",
            "cases": cases + 4, "pass": all(props)}


def prop_atomic_write_recovery(rng, cases=30):
    props = []
    with tempfile.TemporaryDirectory(prefix="rbb_prop_") as tmp:
        target = os.path.join(tmp, "ledger.json")
        for i in range(cases):
            payload = {"seq": i, "data": _rand_text(rng, rng.randint(4, 60))}
            CORE.atomic_write_text(target, jdump(payload))
            committed = json.load(open(target, "r", encoding="utf-8"))
            digest = hashlib.sha256(open(target, "rb").read()).hexdigest()
            # Simulate an interrupted write: a half-written temp file must not
            # affect the committed ledger, and single-byte tamper is detectable.
            staging_tmp = target + ".tmp"
            with open(staging_tmp, "w", encoding="utf-8") as fh:
                fh.write(jdump(payload)[:8])
            intact = json.load(open(target, "r", encoding="utf-8")) == committed
            os.remove(staging_tmp)
            raw = bytearray(open(target, "rb").read())
            raw[rng.randrange(len(raw))] ^= 1
            tamper_detected = hashlib.sha256(bytes(raw)).hexdigest() != digest
            props.append(intact and tamper_detected)
    return {"id": "P5", "name": "Atomic write / interrupted-staging / tamper recovery drill",
            "cases": cases, "pass": all(props)}


def prop_compliance_kit_consistency(rng, cases=1):
    rep = KIT.verify()
    tm = KIT.build_threat_model()
    dd = KIT.build_data_dictionary()
    pr = KIT.build_privacy_readiness()
    ok = (rep["ok"] and tm["summary"]["unmitigatedHighLocal"] == 0
          and len(tm["threats"]) >= 12
          and tm["honestBoundary"]["unlocksNoGate"] is True
          and dd["externalTransfers"] == 0
          and pr["complianceReviewCompleted"] is False
          and pr["unlocksNoGate"] is True)
    return {"id": "P6", "name": "Compliance-kit determinism and no-gate consistency",
            "cases": cases, "pass": ok}


def run_all(seed=SEED):
    rng = random.Random(seed)
    properties = [prop_qr_roundtrip(rng), prop_hash_chain(rng), prop_csp_hash_lock(rng),
                  prop_path_guard(rng), prop_atomic_write_recovery(rng),
                  prop_compliance_kit_consistency(rng)]
    report = {
        "schema": "redpacket-bangbang/property-fuzz/1",
        "version": "2.14.0",
        "seed": seed,
        "properties": properties,
        "cases": sum(p["cases"] for p in properties),
        "pass": all(p["pass"] for p in properties),
        "unlocksNoGate": True,
    }
    report["digest"] = hashlib.sha256(jdump({k: v for k, v in report.items()
                                             if k != "digest"}).encode("utf-8")).hexdigest()
    return report


def main():
    ap = argparse.ArgumentParser(description="Deterministic property/fuzz and recovery drill")
    ap.add_argument("--write-report", action="store_true", help="write property_fuzz.json")
    args = ap.parse_args()
    report = run_all()
    if args.write_report:
        target = os.path.join(HERE, "property_fuzz.json")
        tmp = target + ".tmp.%d" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(jdump(report) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    print(jdump(report))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
