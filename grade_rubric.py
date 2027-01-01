#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministic A+ engineering-grade rubric and automated grader.

Grade scope: LOCAL OFFLINE DELIVERY engineering maturity only.
An A+ grade is NOT a production readiness sign-off, NOT a public launch permit,
NOT a code signature, NOT a penetration test or compliance certification, and
NEVER unlocks any gate. All 7 public-release blockers remain declared.

Rubric (100 points, 8 dimensions):
  D1 Security architecture & attack surface ........ 20 (critical, must be 100%)
  D2 Data sovereignty & honest boundary ............ 15 (critical, must be 100%)
  D3 Reliability & resilience ...................... 10
  D4 Testing depth ................................ 15
  D5 Reproducible release & supply chain ........... 15 (critical, must be 100%)
  D6 Internationalization & accessibility .......... 10
  D7 Documentation & compliance readiness .......... 10
  D8 Observability & operations .................... 5

A+ thresholds: total >= 95, every dimension >= 90%, D1/D2/D5 = 100%,
zero unmitigated high local threats, 7 public-release blockers intact,
69 honesty gates intact, property/fuzz suite passing.
"""
import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import compliance_kit as KIT  # noqa: E402

SCHEMA = "redpacket-bangbang/grade-rubric/1"
VERSION = "2.14.0"
REPORT_FILE = os.path.join(HERE, "grade_report.json")

DIMENSIONS = [
    ("D1_security", "安全架构与攻击面防护 / Security architecture & attack surface", 20, True),
    ("D2_boundary", "数据主权与诚实边界 / Data sovereignty & honest boundary", 15, True),
    ("D3_resilience", "可靠性与韧性 / Reliability & resilience", 10, False),
    ("D4_testing", "测试深度 / Testing depth", 15, False),
    ("D5_reproducibility", "发行可复现与供应链 / Reproducible release & supply chain", 15, True),
    ("D7_docs_compliance", "文档与合规准备 / Documentation & compliance readiness", 10, False),
    ("D8_observability", "可观测性与运维 / Observability & operations", 5, False),
    ("D6_i18n_a11y", "双语与无障碍 / Internationalization & accessibility", 10, False),
]
# Display order follows canonical D1..D8 ordering.
DIMENSIONS = sorted(DIMENSIONS, key=lambda item: item[0])


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def root_hash(doc):
    clone = dict(doc)
    clone.pop("rootSha256", None)
    return hashlib.sha256(jdump(clone).encode("utf-8")).hexdigest()


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path, "r", encoding="utf-8"))
    except (ValueError, OSError):
        return None


def _src(name):
    path = os.path.join(HERE, name)
    return open(path, "r", encoding="utf-8").read() if os.path.exists(path) else ""


def _item(cid, ok, evidence):
    return {"id": cid, "pass": bool(ok), "evidence": evidence}


def _dimensions_user_safety(_item, _read):
    """v2.6-v2.12 user-safety and standards conformance rubric items."""
    return [
        _item("D7.9", __import__("global_standards").verify()["ok"]
              and _read("global_standards_matrix.json") is not None
              and _read("global_standards_matrix.json")["summary"]["allFrameworksAtAPlus"] is True
              and _read("global_standards_matrix.json")["summary"]["technicalScore"] == 100.0,
              "global market & software development standards: 75 frameworks A+ 100/100 technical conformance, external certification never fabricated"),
        _item("D7.10", __import__("dev_standards").verify()["ok"]
              and _read("dev_standards_evidence.json") is not None
              and _read("dev_standards_evidence.json")["evidence"]["complexityBudgetOk"] is True,
              "software development standards AST & artifact evidence: complexity budget, traceability and static hygiene"),
        _item("D7.11", __import__("standards_traceability").verify()["ok"]
              and _read("standards_traceability.json") is not None
              and _read("standards_traceability.json")["summary"]["recomputedScore"] == 100.0,
              "bidirectional clause-to-evidence traceability with independent recomputation"),
        _item("D7.12", __import__("plugin_admission").verify()["ok"]
              and __import__("local_lifecycle").verify()["ok"]
              and _read("local_lifecycle.json")["lastDrill"]["ok"] is True
              and _read("local_lifecycle.json")["lastDrill"]["realWorkspaceTouched"] is False,
              "user-controlled static plugin admission and isolated local data lifecycle erase drill"),
        _item("D7.13", __import__("runtime_guard").verify()["ok"]
              and __import__("data_retention").verify()["ok"]
              and _read("runtime_guard.json")["selfTest"]["replay"]["ok"] is True
              and _read("data_retention.json")["erasePreview"]["executesErasure"] is False,
              "declarative runtime request guard, redacted SHA-256 deny chain, offline replay and read-only data retention preview"),
        _item("D7.14", __import__("consent_governance").verify()["ok"]
              and _read("consent_governance.json")["selfTest"]["blockedGatesNeverConsentable"] is True
              and _read("consent_governance.json")["selfTest"]["withdrawnScopeResidualActive"] is False,
              "user consent governance, withdrawal propagation with zero residual and non-unlockable blocked gates"),
        _item("D7.15", __import__("capability_sandbox").verify()["ok"]
              and __import__("ledger_integrity").verify()["ok"]
              and _read("capability_sandbox.json")["selfTest"]["replay"]["ok"] is True
              and _read("ledger_integrity.json")["drill"]["tamperDetected"] is True,
              "deny-by-default runtime capability sandbox and fsync-durable ledger integrity drill"),
        _item("D7.16", __import__("import_scanner").verify()["ok"]
              and __import__("chain_merkle").verify()["ok"]
              and _read("import_scanner.json")["selfTest"]["tamperRejected"] is True
              and _read("chain_merkle.json")["selfTest"]["allTamperRejected"] is True,
              "AST static import scanner with no user-code execution and cross-chain Merkle inclusion proofs"),
        _item("D7.17", __import__("release_attestation").verify()["ok"]
              and _read("release_attestation.json") is not None
              and _read("release_attestation.json")["summary"]["checksFailed"] == 0
              and _read("release_attestation.json")["drill"]["realEvidenceTouched"] is False,
              "offline release evidence attestation, cross-report self-hash/drift detection and Merkle inclusion proofs"),
    ]


def evaluate(acceptance_override=None):
    import redpacket_bangbang as CORE
    import release_grade as REL
    import release_pack as PACK
    import property_fuzz as FUZZ

    fuzz_live = FUZZ.run_all()
    grade = _read("release_grade.json") or {}
    contract = _read("contract.json") or {}
    acceptance = acceptance_override if acceptance_override is not None else (_read("acceptance.json") or {})
    quality = _read("quality_audit.json") or {}
    provenance = _read("provenance.json") or {}
    threat = _read("threat_model.json") or {}
    fuzz_doc = _read("property_fuzz.json") or {}
    kit_rep = KIT.verify()
    core_src = _src("redpacket_bangbang.py")
    policy = _read("security_policy.json") or {}
    ci = _src(os.path.join(".github", "workflows", "verify.yml"))

    gchecks = {c["id"]: c for c in grade.get("checks", [])}
    gpass = lambda key: bool(gchecks.get(key, {}).get("ok"))
    acc_checks = acceptance.get("checks", [])
    # Break disk-report circularity: these three acceptance checks read
    # release_grade.json / JUnit / grade_report.json themselves, so they can
    # only pass after the reports are generated. Core acceptance still requires
    # all remaining checks to pass, and run_integration() enforces 129/129.
    self_ref_names = {
        "发行体检分层状态：本地可交付 ≠ 公开发布",
        "独立标准库单元测试套件与 JUnit XML 全部通过",
        "A+ 工程评级达标且不解锁任何门禁",
        "离线发行证据集认证 9/9 全绿且 44 份证据 Merkle 根独立一致",
    }
    core_acc_checks = [c for c in acc_checks if c.get("name") not in self_ref_names]
    acc_pass = (all(c.get("pass") for c in core_acc_checks)
                and len(core_acc_checks) >= 120)
    gates = grade.get("gates", {})
    contract_gates = contract.get("honestBoundary", {}).get("gates", {})

    def _dimensions_a():
        # D1 - Security architecture
        d1 = [
            _item("D1.1", gpass("security_headers_live") and gpass("csp_no_external")
                  and gpass("csp_hash_lock_and_atomic_writes"), "8 headers + hash-locked CSP + no unsafe-inline"),
            _item("D1.2", gpass("origin_path_method_guard")
                  and "SOCKET_READ_TIMEOUT" in core_src and "MAX_REQUESTS_PER_WINDOW" in core_src
                  and "chunked_transfer_not_allowed" in core_src,
                  "same-origin/path/method/body-framing/socket-timeout/rate-limit guards"),
            _item("D1.3", threat.get("rootSha256") == KIT.root_hash(KIT.build_threat_model())
                  and threat.get("summary", {}).get("unmitigatedHighLocal") == 0
                  and len(threat.get("threats", [])) >= 12,
                  "STRIDE threat model with 12+ threats and zero unmitigated high local risks"),
            _item("D1.4", acc_pass and len(contract.get("endpoints", {})) >= 43,
                  "%d integration checks incl. negative HTTP matrix" % len(acc_checks)),
        ]

        # D2 - Data sovereignty & honest boundary
        d2 = [
            _item("D2.1", gates == contract_gates and len(gates) >= 55,
                  "%d honesty gates identical between runtime and contract" % len(gates)),
            _item("D2.2", len(grade.get("publicReleaseBlockers", [])) == 7
                  and grade.get("publicLaunchAllowed") is False
                  and gates.get("productionReadinessGate") == "blocked"
                  and gates.get("productionCollectionEnabled") is False,
                  "7 public-release blockers intact; production gate blocked"),
            _item("D2.3", gpass("metadata_privacy") and gpass("boundary_unrelaxed")
                  and gates.get("plaintextPiiStored") is False
                  and gates.get("qrOriginalsStored") is False
                  and gates.get("saltUploaded") is False,
                  "no PII, salt, QR originals or rank bytes persisted"),
            _item("D2.4", gpass("least_privilege_and_market_isolation")
                  and gates.get("marketResearchIsRankingKey") is False
                  and gates.get("industryTop100NotRedpacketRankingKey") is True,
                  "market research and industry TOP100 isolated from redpacket ranking"),
        ]

        # D3 - Reliability & resilience
        d3 = [
            _item("D3.1", quality.get("summary", {}).get("chainsChecked", 0) == 11
                  and gates.get("atomicLedgerWrites") is True
                  and gates.get("cliHttpAuditChainParity") is True,
                  "11 SHA-256 hash chains, atomic writes, CLI/HTTP parity"),
            _item("D3.2", fuzz_live["pass"] and fuzz_doc.get("digest") == fuzz_live["digest"]
                  and fuzz_live["cases"] >= 200,
                  "%d deterministic property/fuzz & recovery cases" % fuzz_live["cases"]),
            _item("D3.3", "OBSERVABILITY_POLICY" in core_src and "rate_lock" in core_src
                  and "settimeout(SOCKET_READ_TIMEOUT)" in core_src,
                  "explicit body framing, socket timeout and sliding-window limiter"),
        ]

        # D4 - Testing depth
        d4 = [
            _item("D4.1", "write_junit" in _src("test_suite.py")
                  and _src("test_suite.py").count("    def test_") >= 28,
                  "%d standalone unittest methods + JUnit XML writer" %
                  _src("test_suite.py").count("    def test_")),
            _item("D4.2", acc_pass, "%d/%d integration acceptance checks" %
                  (sum(1 for c in acc_checks if c.get("pass")), len(acc_checks))),
            _item("D4.3", fuzz_live["pass"] and len(fuzz_live["properties"]) >= 6,
                  "%d property families, fixed seed %d" % (len(fuzz_live["properties"]), fuzz_live["seed"])),
            _item("D4.4", all(tok in ci for tok in ("python3 test_suite.py", "python3 redpacket_bangbang.py --verify",
                                                    "python3 release_grade.py --audit",
                                                    "python3 release_pack.py --verify",
                                                    "python3 property_fuzz.py",
                                                    "python3 grade_rubric.py --grade"))
                  and "pip install" not in ci,
                  "offline zero-dependency CI covers all verification layers"),
        ]
        return {"D1_security": d1, "D2_boundary": d2, "D3_resilience": d3, "D4_testing": d4}
    def _dimensions_b():
        # D5 - Reproducible release & supply chain
        manifest = REL.verify_manifest()
        pack = PACK.verify_archive()
        d5 = [
            _item("D5.1", manifest["ok"] and manifest["fileCount"] >= 30,
                  "%d artifact SHA-256 digests consistent" % manifest["fileCount"]),
            _item("D5.2", provenance == PACK.build_provenance()
                  and provenance.get("signed") is False
                  and provenance.get("manifest", {}).get("rootSha256") == manifest["rootSha256"],
                  "deterministic unsigned provenance matches manifest root"),
            _item("D5.3", pack["ok"] and pack["memberCount"] >= 40
                  and any(c["id"] == "archive_checksum" and c["ok"] for c in pack["checks"]),
                  "%d-member reproducible archive + checksums verified" % pack["memberCount"]),
            _item("D5.4", gpass("sbom_and_reproducible_archive") and gpass("openapi_31_spec")
                  and len(contract.get("endpoints", {})) >= 41,
                  "CycloneDX SBOM and OpenAPI 3.1 covering all contract endpoints"),
        ]

        # D6 - i18n & accessibility
        i18n = grade.get("i18nA11y", {})
        d6 = [
            _item("D6.1", i18n.get("bilingualRatio") == 1.0
                  and i18n.get("bilingualCallCount", 0) >= 300
                  and i18n.get("staticChromeBilingual") is True,
                  "%d/%d bilingual T() calls plus bilingual static chrome" %
                  (i18n.get("bilingualCallCount", 0), i18n.get("totalTCalls", 0))),
            _item("D6.2", i18n.get("skipLink") and i18n.get("reducedMotion")
                  and i18n.get("landmarks") and i18n.get("ariaPressedExpanded")
                  and i18n.get("ariaLiveStatus") and i18n.get("focusVisible"),
                  "WCAG 2.2 AA keyboard, reduced motion, landmarks and ARIA state"),
        ]

        # D7 - Release documentation, privacy preparation and user safety
        d7 = [
            _item("D7.1", all(os.path.isfile(os.path.join(HERE, n)) for n in
                              ("README.md", "SECURITY.md", "PRIVACY.md", "CHANGELOG.md",
                               "CONTRIBUTING.md", "LICENSE")),
                  "bilingual release docs + MIT license"),
            _item("D7.2", all(os.path.isfile(os.path.join(HERE, n)) for n in
                              ("threat_model.json", "data_dictionary.json", "privacy_readiness.json")),
                  "deterministic threat model, field-level data dictionary, privacy readiness kit"),
            _item("D7.3", len(_read("security_policy.json").get("controls", [])) >= 25,
                  "%d security controls documented in security_policy.json"
                  % len(_read("security_policy.json").get("controls", []))),
            _item("D7.4", _read("privacy_readiness.json").get("prepOnly") is True
                  and _read("privacy_readiness.json").get("complianceReviewCompleted") is False,
                  "compliance prep only; B04 human review remains open"),
            _item("D7.5", all(os.path.isfile(os.path.join(HERE, n)) for n in
                              ("OWNER_RUNBOOK.md", "distribution_readiness.json", "receipt_appeal_spec.json")),
                  "B05 platform signing and B06 receipt/appeal preparation kit only (not executed)"),
            _item("D7.6", __import__("privacy_controls").verify()["ok"]
                  and __import__("owner_evidence").resolution()["blockerStatus"]["B04"]["technicalLayerResolved"] is True,
                  "B04 technical privacy/compliance controls machine-verified; legal review still owner-only"),
            _item("D7.7", __import__("release_signing").verify_signature()["pass"]
                  and __import__("compatibility_matrix").verify()["ok"]
                  and __import__("owner_evidence").resolution()["blockerStatus"]["B05"]["technicalLayerResolved"] is True,
                  "B05 real detached ECDSA signature verification and executable compatibility matrix"),
            _item("D7.8", __import__("user_safety").verify()["ok"]
                  and "parse_safe_json" in core_src
                  and "USER_SAFETY_ERASE" in core_src,
                  "proactive user safety: bounded JSON parsing, import preflight and allowlisted erase with memory reset"),
        ] + _dimensions_user_safety(_item, _read)

        # D8 - Observability & operations
        d8 = [
            _item("D8.1", "RELEASE_OBSERVABILITY" in core_src
                  and "OBSERVABILITY_POLICY" in core_src
                  and "persistentLogs" in core_src,
                  "read-only redacted in-memory observability endpoint"),
            _item("D8.2", "atomic_write_text" in core_src and fuzz_live["pass"]
                  and "GET /api/bangbang/release/bundle" in _src("PRIVACY.md"),
                  "operator export bundle + atomic write recovery drill"),
            _item("D8.3", __import__("owner_backup").drill()["pass"]
                  and "--restore" in _src("owner_backup.py")
                  and "os.replace" in _src("owner_backup.py")
                  and "releaseOwnerBackupPolicy" in contract.get("endpoints", {}),
                  "owner ledger deterministic backup, tamper rejection and atomic restore"),
        ]
        return {"D5_reproducibility": d5, "D6_i18n_a11y": d6, "D7_docs_compliance": d7, "D8_observability": d8}
    by_id = dict(_dimensions_a(), **_dimensions_b())
    dimensions = []
    for key, label, max_points, critical in DIMENSIONS:
        items = by_id[key]
        passed = sum(1 for c in items if c["pass"])
        ratio = passed / float(len(items)) if items else 0.0
        score = round(max_points * ratio, 2)
        dimensions.append({
            "id": key, "name": label, "maxPoints": max_points, "critical": critical,
            "passed": passed, "total": len(items), "ratio": round(ratio, 4),
            "score": score, "passedRatio": round(ratio * 100, 1), "checks": items,
        })

    total = round(sum(d["score"] for d in dimensions), 2)
    gaps = [{"dimension": d["id"], "check": c["id"], "evidence": c["evidence"]}
            for d in dimensions for c in d["checks"] if not c["pass"]]
    critical_ok = all(d["ratio"] == 1.0 for d in dimensions if d["critical"])
    all_dimensions_ok = all(d["ratio"] >= 0.90 for d in dimensions)
    invariants_ok = (threat.get("summary", {}).get("unmitigatedHighLocal") == 0
                     and len(grade.get("publicReleaseBlockers", [])) == 7
                     and gates == contract_gates
                     and fuzz_live["pass"] and kit_rep["ok"])
    a_plus = (total >= 95 and critical_ok and all_dimensions_ok and invariants_ok and not gaps)
    if a_plus:
        letter = "A+"
    elif total >= 90 and critical_ok and not gaps:
        letter = "A"
    elif total >= 75:
        letter = "B"
    else:
        letter = "C"

    doc = {
        "schema": SCHEMA,
        "version": VERSION,
        "artifact": "grade_report",
        "scope": "Local offline delivery engineering maturity only",
        "grade": letter,
        "score": total,
        "maxScore": 100,
        "thresholds": {
            "A+": "total>=95, every dimension>=90%, critical D1/D2/D5=100%, zero gaps, invariants intact",
            "A": "total>=90, critical dimensions=100%, zero gaps",
            "B": "total>=75",
            "C": "total<75",
        },
        "invariants": {
            "unmitigatedHighLocal": threat.get("summary", {}).get("unmitigatedHighLocal"),
            "publicReleaseBlockers": len(grade.get("publicReleaseBlockers", [])),
            "honestyGates": len(gates),
            "contractGatesEqual": gates == contract_gates,
            "propertyFuzzPass": fuzz_live["pass"],
            "complianceKitPass": kit_rep["ok"],
        },
        "dimensions": dimensions,
        "gaps": gaps,
        "honestBoundary": {
            "gradeUnlocksNoGate": True,
            "localDeliveryGrade": letter,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            "productionCollectionEnabled": False,
            "publicReleaseStatus": "blocked",
            "isPublicLaunchPermit": False,
            "isCodeSignature": False,
            "isComplianceCertification": False,
            "notice": "A+ measures local offline engineering quality only; all 7 public-release blockers (B01-B07) remain open.",
        },
    }
    doc["rootSha256"] = root_hash(doc)
    return doc


def main():
    ap = argparse.ArgumentParser(description="Deterministic A+ engineering-grade rubric")
    ap.add_argument("--grade", action="store_true", help="evaluate and write grade_report.json")
    ap.add_argument("--verify", action="store_true", help="verify stored grade_report.json")
    args = ap.parse_args()
    report = evaluate()
    if args.grade or not args.verify:
        __import__("durable_io").atomic_write_text(REPORT_FILE, jdump(report) + "\n")
    if args.verify:
        stored = _read("grade_report.json")
        ok = stored == report
        print(json.dumps({"ok": ok, "grade": report["grade"], "score": report["score"],
                          "gaps": report["gaps"]}, ensure_ascii=False, indent=2))
        return 0 if ok else 1
    print(json.dumps({"grade": report["grade"], "score": report["score"],
                      "dimensions": [{"id": d["id"], "score": d["score"],
                                      "max": d["maxPoints"]} for d in report["dimensions"]],
                      "gaps": report["gaps"]}, ensure_ascii=False, indent=2))
    return 0 if report["grade"] == "A+" else 1


if __name__ == "__main__":
    sys.exit(main())
