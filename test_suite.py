#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Standalone stdlib unittest suite + JUnit XML output (offline, read-only).

All tests are pure or operate inside a temporary directory; no user ledger is
mutated and no external network request is made. Honest boundary flags are
asserted as invariants.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import redpacket_bangbang as C  # noqa: E402
import market_analysis as MARKET  # noqa: E402
import plugin_host as HOST  # noqa: E402
import release_grade as REL  # noqa: E402
import three_leaderboards as LB  # noqa: E402
import vendor_channels as VENDOR  # noqa: E402

SALT = "a" * 32
ACCOUNT = "user-local-demo-account"
QR_SHA = "b" * 64


class HonestBoundaryTests(unittest.TestCase):
    def test_gates_never_relaxed(self):
        g = C.HONEST_GATES
        self.assertEqual(g["productionCollectionEnabled"], False)
        self.assertEqual(g["productionReadinessGate"], "blocked")
        self.assertEqual(g["publicLaunchAllowed"], False)
        self.assertEqual(g["realVendorPayoutReceiptsNow"], 0)
        self.assertEqual(g["assistantRevenueGenerated"], 0)
        self.assertEqual(g["qualityScoreIsGate"], False)
        self.assertEqual(g["releaseEvidenceIsGate"], False)
        self.assertEqual(g["fullDataAuditIsGate"], False)
        self.assertEqual(g["marketResearchIsRankingKey"], False)
        self.assertEqual(g["trustSignalsUnlockNoGate"], False)
        self.assertEqual(g["leastPrivilegePluginManifest"], True)

    def test_loopback_and_zero_dependencies(self):
        self.assertEqual(C.serve.__defaults__[0], "127.0.0.1")
        self.assertEqual(REL.ARTIFACT_FILES and len(REL.ARTIFACT_FILES) > 0, True)
        self.assertEqual(json.load(open(os.path.join(HERE, "release_manifest.json"), encoding="utf-8"))[
            "externalDependencies"], [])


class CryptoAndCspTests(unittest.TestCase):
    def test_sha_hex_deterministic(self):
        self.assertEqual(C.sha_hex("abc"), hashlib.sha256(b"abc").hexdigest())

    def test_account_digest_needs_salt_and_account(self):
        d = C.account_digest(SALT, ACCOUNT)
        self.assertEqual(len(d), 64)
        self.assertNotEqual(d, C.account_digest("b" * 32, ACCOUNT))
        with self.assertRaises(ValueError):
            C.account_digest("short", ACCOUNT)
        with self.assertRaises(ValueError):
            C.account_digest(SALT, "")

    def test_commitment_is_channel_and_salt_bound(self):
        c1 = C.commitment(SALT, "wechat_pay", QR_SHA, ACCOUNT)
        c2 = C.commitment(SALT, "alipay", QR_SHA, ACCOUNT)
        self.assertEqual(len(c1), 64)
        self.assertNotEqual(c1, c2)
        self.assertNotEqual(c1, C.commitment("b" * 32, "wechat_pay", QR_SHA, ACCOUNT))

    def test_forbidden_fields_rejected(self):
        self.assertIn("rankByte", C.FORBIDDEN)
        self.assertIn("qrImage", C.FORBIDDEN)
        self.assertIn("saltHex", C.FORBIDDEN)

    def test_csp_hash_lock_no_unsafe_inline(self):
        page = '<html><style>body{color:red}</style><script>var x=1;</script></html>'
        csp = C.csp_for_html(page)
        self.assertNotIn("unsafe-inline", csp)
        style_digest = hashlib.sha256(b"body{color:red}").digest()
        script_digest = hashlib.sha256(b"var x=1;").digest()
        import base64
        self.assertIn("'sha256-%s'" % base64.b64encode(style_digest).decode(), csp)
        self.assertIn("'sha256-%s'" % base64.b64encode(script_digest).decode(), csp)
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'self'", csp)

    def test_atomic_write_text(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ledger.json")
            C.atomic_write_text(p, '{"ok": true}\n')
            self.assertEqual(json.load(open(p, encoding="utf-8")), {"ok": True})
            self.assertEqual([n for n in os.listdir(d) if ".tmp." in n], [])


class ChainAndTamperTests(unittest.TestCase):
    def test_verify_chain_events_accepts_valid_and_detects_tamper(self):
        def make_event(prev, payload):
            body = dict(payload, prevSha256=prev)
            body["sha256"] = C.sha_hex(C.jdump(body))
            return body

        e1 = make_event(LB.GENESIS, {"action": "select", "boardId": "global_top100"})
        e2 = make_event(e1["sha256"], {"action": "import", "rows": 2})
        self.assertTrue(LB.verify_chain_events([e1, e2], e2["sha256"]))
        tampered = json.loads(json.dumps(e1))
        tampered["action"] = "tampered"
        self.assertFalse(LB.verify_chain_events([tampered, e2], e2["sha256"]))
        self.assertFalse(LB.verify_chain_events([e1, e2], "0" * 64))

    def test_runtime_stores_chain_integrity(self):
        att = C.TriAttestationStore().report()
        sig = C.RankSignalStore().dashboard()
        self.assertTrue(att["overview"]["chainIntegrityVerified"])
        self.assertTrue(sig["chainIntegrityVerified"])
        self.assertEqual(sig["hourlySlots"], 8760)

    def test_bundle_doc_pure_verifier(self):
        body = {"schema": "test-bundle/1", "files": [{"path": "a.json", "sha256": "0" * 64}]}
        doc = dict(body, bundleRootSha256=C.sha_hex(C.jdump(body)))
        self.assertTrue(MARKET.verify_bundle_doc(doc))
        doc["files"][0]["sha256"] = "1" * 64
        self.assertFalse(MARKET.verify_bundle_doc(doc))
        self.assertFalse(MARKET.verify_bundle_doc({"bundleRootSha256": "x"}))
        self.assertFalse(MARKET.verify_bundle_doc([]))

    def test_release_manifest_verified(self):
        rep = REL.verify_manifest()
        self.assertTrue(rep["ok"], rep.get("mismatches"))


class LeastPrivilegeAndManifestTests(unittest.TestCase):
    def test_permission_audit_rejects_broad_privileges(self):
        base = {"id": "probe", "permissions": {"externalNetwork": False}}
        self.assertTrue(MARKET.permission_audit(base)["ok"])
        for extra in ({"hostPermissions": ["<all_urls>"]}, {"remoteCode": True},
                      {"oauth2": True}, {"cookies": True}, {"scripting": True}):
            doc = dict(base, permissions=dict(base["permissions"], **extra))
            self.assertFalse(MARKET.permission_audit(doc)["ok"], extra)

    def test_all_builtin_cards_least_privilege(self):
        rep = MARKET.audit_all_plugins()
        self.assertTrue(rep["allLeastPrivilege"])
        self.assertGreaterEqual(rep["manifestCount"], 17)

    def test_plugin_manifest_verified(self):
        import plugin as PLUGIN
        m = PLUGIN.verify_manifest()
        self.assertEqual(m["version"], "2.14.0")
        self.assertIn("release.report", m["hostIntegration"]["capabilities"])
        self.assertIn("release.apiSpec", m["hostIntegration"]["capabilities"])

    def test_validate_manifest_rejects_empty(self):
        with self.assertRaises(ValueError):
            HOST.validate_manifest({})


class OfflineUiAndQrTests(unittest.TestCase):
    def test_offline_dashboard_no_external_resources(self):
        html = open(os.path.join(HERE, "dashboard.html"), encoding="utf-8").read()
        self.assertEqual(len(re.findall(r'(?:src|href)\s*=\s*["\']https?://', html)), 0)
        self.assertNotIn("unsafe-inline", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertIn("aria-live", html)

    def test_vendor_board_bilingual_and_csp_parity(self):
        page = VENDOR.render_vendor_board_html(C)
        m = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', page)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), C.csp_for_html(page))
        self.assertNotIn("unsafe-inline", page)
        self.assertGreaterEqual(len(re.findall(r'data-i18n=', page)), 40)
        self.assertIn('aria-live="polite"', page)
        self.assertIn(":focus-visible", page)
        self.assertIn('"en":', page)
        self.assertNotIn("<form", page)

    def test_qr_matrix_deterministic_and_square(self):
        payload = "http://127.0.0.1:8770/vendor/t0-board?channel=loopback_url&view=readonly"
        v1, mask1, m1 = VENDOR.make_qr_matrix(payload)
        v2, mask2, m2 = VENDOR.make_qr_matrix(payload)
        self.assertEqual((v1, mask1, m1), (v2, mask2, m2))
        self.assertEqual(len(m1), 17 + 4 * v1)
        self.assertEqual(len(m1), len(m1[0]))
        self.assertGreaterEqual(len(m1), 21)
        qr = VENDOR.make_qr_svg(payload)
        svg = qr["svg"] if isinstance(qr, dict) else qr
        self.assertIn("<svg", svg)
        self.assertIn('role="img"', svg)
        self.assertNotIn(payload, svg)
        self.assertNotIn("127.0.0.1", svg)


class ReleaseEngineeringTests(unittest.TestCase):
    def test_api_spec_present_and_openapi_31(self):
        path = os.path.join(HERE, "api_spec.json")
        self.assertTrue(os.path.isfile(path))
        spec = json.load(open(path, encoding="utf-8"))
        self.assertTrue(spec["openapi"].startswith("3.1"))
        self.assertGreaterEqual(len(spec["paths"]), 44)
        self.assertEqual(spec["info"]["version"], "2.14.0")

    def test_documentation_suite_present(self):
        for name in ("README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
                     "CHANGELOG.md", "CONTRIBUTING.md", "sbom.json"):
            self.assertTrue(os.path.isfile(os.path.join(HERE, name)), name)
        sbom = json.load(open(os.path.join(HERE, "sbom.json"), encoding="utf-8"))
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["metadata"]["component"]["version"], "2.14.0")

    def test_release_pack_verifies(self):
        import release_pack as PACK
        rep = PACK.verify_archive()
        self.assertTrue(rep["ok"], rep)

    def test_contract_and_plugin_version_alignment(self):
        contract = json.load(open(os.path.join(HERE, "contract.json"), encoding="utf-8"))
        plugin = json.load(open(os.path.join(HERE, "plugin.json"), encoding="utf-8"))
        grade = json.load(open(os.path.join(HERE, "release_grade.json"), encoding="utf-8"))
        self.assertEqual(plugin["version"], "2.14.0")
        self.assertEqual(grade["version"], "2.14.0")
        self.assertEqual(contract["releaseGrade"]["version"], "2.14.0")
        self.assertEqual(grade["publicReleaseStatus"], "blocked")
        self.assertEqual(len(grade["publicReleaseBlockers"]), 7)

    def test_provenance_and_offline_ci(self):
        import release_pack as PACK
        prov = json.load(open(os.path.join(HERE, "provenance.json"), encoding="utf-8"))
        self.assertEqual(prov, PACK.build_provenance())
        self.assertFalse(prov["signed"])
        self.assertEqual(prov["builder"]["externalDependencies"], [])
        self.assertFalse(prov["builder"]["networkAccess"])
        self.assertTrue(prov["honestBoundary"]["provenanceUnlocksNoGate"])
        ci = open(os.path.join(HERE, ".github", "workflows", "verify.yml"), encoding="utf-8").read()
        self.assertNotIn("pip install", ci)
        self.assertIn("python3 test_suite.py", ci)
        self.assertIn("python3 release_pack.py --verify", ci)
        self.assertIn("python3 release_grade.py --audit", ci)
        self.assertIn("python3 property_fuzz.py", ci)
        self.assertIn("python3 grade_rubric.py --grade --verify", ci)
        self.assertIn("python3 release_pack.py --reproduce", ci)
        self.assertIn("python3 owner_backup.py --write-drill-report", ci)
        self.assertIn("python3 owner_prep_kit.py --verify", ci)

    def test_property_fuzz_and_recovery_drill(self):
        import property_fuzz as FUZZ
        rep = FUZZ.run_all()
        stored = json.load(open(os.path.join(HERE, "property_fuzz.json"), encoding="utf-8"))
        self.assertTrue(rep["pass"])
        self.assertGreaterEqual(rep["cases"], 200)
        self.assertEqual(len(rep["properties"]), 6)
        self.assertEqual(rep["digest"], stored["digest"])
        self.assertTrue(rep["unlocksNoGate"])

    def test_compliance_kit_and_a_plus_grade(self):
        import compliance_kit as KIT
        import grade_rubric as GRADE
        self.assertTrue(KIT.verify()["ok"])
        threat = json.load(open(os.path.join(HERE, "threat_model.json"), encoding="utf-8"))
        self.assertEqual(threat["rootSha256"], KIT.root_hash(KIT.build_threat_model()))
        self.assertEqual(threat["summary"]["unmitigatedHighLocal"], 0)
        self.assertGreaterEqual(len(threat["threats"]), 12)
        readiness = json.load(open(os.path.join(HERE, "privacy_readiness.json"), encoding="utf-8"))
        self.assertFalse(readiness["complianceReviewCompleted"])
        self.assertTrue(readiness["unlocksNoGate"])
        stored = json.load(open(os.path.join(HERE, "grade_report.json"), encoding="utf-8"))
        self.assertEqual(stored["grade"], "A+")
        self.assertGreaterEqual(stored["score"], 95)
        self.assertEqual(stored["gaps"], [])
        self.assertTrue(stored["honestBoundary"]["gradeUnlocksNoGate"])
        self.assertFalse(stored["honestBoundary"]["publicLaunchAllowed"])
        self.assertEqual(stored["invariants"]["publicReleaseBlockers"], 7)


    def test_owner_backup_and_restore_drill(self):
        import owner_backup as BACKUP
        doc = BACKUP.build_backup()
        rep = BACKUP.verify_backup(doc)
        self.assertTrue(rep["ok"])
        self.assertTrue(doc["honestBoundary"]["backupUnlocksNoGate"])
        self.assertFalse(doc["networkAccess"])
        self.assertEqual(doc["backupRootSha256"], BACKUP.build_backup()["backupRootSha256"])
        tampered = json.loads(json.dumps(doc))
        tampered["files"][0]["contentBase64"] = base64.b64encode(b"tampered").decode("ascii")
        self.assertFalse(BACKUP.verify_backup(tampered)["ok"])
        traverse = json.loads(json.dumps(doc))
        traverse["files"][0]["path"] = "../escape.json"
        self.assertFalse(BACKUP.verify_backup(traverse)["ok"])
        drill = BACKUP.drill()
        self.assertTrue(drill["pass"])
        self.assertFalse(drill["realUserLedgersTouched"])
        self.assertEqual(drill, json.load(open(os.path.join(HERE, "owner_backup_drill.json"), encoding="utf-8")))

    def test_byte_exact_reproduce_and_owner_prep_kit(self):
        import release_pack as PACK
        import owner_prep_kit as PREP
        rep = PACK.reproduce_archive()
        self.assertTrue(rep["pass"])
        self.assertTrue(rep["byteIdentical"])
        self.assertEqual(rep["archiveSha256"], rep["rebuiltArchiveSha256"])
        self.assertFalse(rep["signed"])
        self.assertTrue(rep["honestBoundary"]["reproducibilityUnlocksNoGate"])
        stored = json.load(open(os.path.join(HERE, "reproduce_report.json"), encoding="utf-8"))
        self.assertTrue(stored["pass"] and stored["byteIdentical"])
        self.assertFalse(stored["signed"])
        self.assertEqual(stored["archive"], rep["archive"])
        self.assertTrue(stored["honestBoundary"]["reproducibilityUnlocksNoGate"])
        self.assertTrue(PREP.verify()["ok"])
        dist = json.load(open(os.path.join(HERE, "distribution_readiness.json"), encoding="utf-8"))
        receipt = json.load(open(os.path.join(HERE, "receipt_appeal_spec.json"), encoding="utf-8"))
        self.assertFalse(dist["signingExecutionCompleted"])
        self.assertFalse(dist["notarizationCompleted"])
        self.assertFalse(dist["deviceMatrixCompleted"])
        self.assertEqual(receipt["realReceiptRowsNow"], 0)
        self.assertFalse(receipt["receiptLoopLive"])
        self.assertFalse(receipt["disputeChannelLive"])
        self.assertFalse(receipt["rankingKeyEligible"])
        self.assertTrue(dist["unlocksNoGate"] and receipt["unlocksNoGate"])

    def test_b04_privacy_controls_technical_layer(self):
        import privacy_controls as PC
        live = PC.build_controls_report()
        self.assertTrue(live["technicalControlsResolved"])
        self.assertEqual(live["controlsPassed"], 7)
        self.assertEqual(live["controlsTotal"], 7)
        self.assertFalse(live["legalReviewCompleted"])
        self.assertTrue(live["unlocksNoGate"])
        self.assertTrue(PC.verify()["ok"])

    def test_b05_real_signature_and_tamper_rejection(self):
        import release_signing as SIGN
        rep = SIGN.verify_signature()
        self.assertTrue(rep["pass"])
        self.assertTrue(rep["signatureVerified"])
        self.assertTrue(rep["tamperRejected"])
        manifest = json.load(open(os.path.join(HERE, "signature_manifest.json"), encoding="utf-8"))
        self.assertEqual(manifest["trustAnchor"], SIGN.TRUST_ANCHOR)
        self.assertFalse(manifest["platformSigningCompleted"])
        self.assertFalse(manifest["notarizationCompleted"])
        self.assertTrue(manifest["unlocksNoGate"])
        self.assertNotIn("owner_keys/owner_ecdsa_p256.key", REL.ARTIFACT_FILES)

    def test_b05_executable_compatibility_matrix(self):
        import compatibility_matrix as CM
        rep = CM.verify()
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["checksPassed"], rep["checksTotal"])
        doc = json.load(open(os.path.join(HERE, "compatibility_matrix.json"), encoding="utf-8"))
        self.assertTrue(doc["technicalLayerResolved"])
        self.assertFalse(doc["deviceMatrixCompleted"])
        self.assertTrue(doc["unlocksNoGate"])
        for row in doc["platformMatrix"]:
            if row["platform"] != doc["host"].replace("darwin", "macos").replace("win32", "windows"):
                self.assertFalse(row["executedOnThisHost"])

    def test_owner_evidence_resolution_honest_boundary(self):
        import owner_evidence as OEV
        res = OEV.resolution()
        self.assertTrue(res["blockerStatus"]["B04"]["technicalLayerResolved"])
        self.assertTrue(res["blockerStatus"]["B05"]["technicalLayerResolved"])
        self.assertEqual(res["publicLaunchAllowed"], False)
        self.assertEqual(res["productionReadinessGate"], "blocked")
        self.assertTrue(res["unlocksNoGate"])
        with self.assertRaises(ValueError):
            OEV.validate_real_file(os.path.join(HERE, "privacy_controls_report.json"))
        self.assertTrue(OEV.verify()["ok"])


class TestUserSafety(unittest.TestCase):
    def test_bounded_json_parser_rejects_structural_attacks(self):
        import redpacket_bangbang as CORE
        bad = [
            ("[" * 120 + "]" * 120, "json_depth_exceeded"),
            ('{"a":1,"a":2}', "duplicate_json_key"),
            ('{"x":NaN}', "non_finite_json_number"),
            ('{"x":Infinity}', "non_finite_json_number"),
            ('{"a":"' + "x" * 20000 + '"}', "json_string_too_long"),
            ("[" + ",".join(["1"] * 3000) + "]", "json_array_too_large"),
        ]
        for text, expected in bad:
            with self.assertRaises(ValueError) as ctx:
                CORE.parse_safe_json(text)
            self.assertEqual(str(ctx.exception), expected)
        ok = CORE.parse_safe_json('{"note":"[brackets] {braces}", "rows":[{"score":90}]}')
        self.assertEqual(ok["rows"][0]["score"], 90)

    def test_import_preflight_flags_privacy_and_privilege_violations(self):
        import user_safety as US
        self.assertFalse(US.preflight({"rows": [{"contact": "13800138000"}]})["safeToImport"])
        self.assertFalse(US.preflight({"rows": [{"hint": "0x31"}]})["safeToImport"])
        self.assertFalse(US.preflight({"salt": "deadbeef"})["safeToImport"])
        self.assertFalse(US.preflight({"permissions": {"eval": True}})["safeToImport"])
        self.assertFalse(US.preflight({"url": "http" + "s://external.example/x"})["safeToImport"])
        clean = US.preflight({"rows": [{"company": "sample", "marketCap": 100}]})
        self.assertTrue(clean["safeToImport"])
        self.assertTrue(clean["neverEchoesRawPayload"])
        self.assertTrue(clean["unlocksNoGate"])

    def test_emergency_erase_requires_two_factor_confirmation(self):
        import user_safety as US
        self.assertEqual(US.erase(user_confirmed=True)["error"], "confirmation_required")
        self.assertEqual(US.erase(confirm_phrase=US.ERASE_CONFIRM_PHRASE)["error"],
                         "confirmation_required")
        self.assertEqual(US.erase(confirm_phrase="WRONG", user_confirmed=True)["error"],
                         "confirmation_required")
        self.assertEqual(US.erase(confirm_phrase=US.ERASE_CONFIRM_PHRASE,
                                  user_confirmed=True, scope="all")["error"],
                         "confirmation_required")

    def test_emergency_erase_isolated_disk_memory_and_red_lines(self):
        import user_safety as US
        import industry_top100 as IND
        import plugin_host as HOSTMOD
        import redpacket_bangbang as CORE
        saved_here = US.HERE
        saved_store = IND.STORE
        saved_added = list(HOSTMOD.HOST._added)
        saved_layout = dict(HOSTMOD.HOST._layout)
        with tempfile.TemporaryDirectory(prefix="rb-user-safety-") as td:
            try:
                US.HERE = td
                US.ERASE_RECEIPT_FILE = os.path.join(td, "user_safety_erase_receipt.json")
                for name, content in (("layout.json", '{"order":[]}'),
                                      ("plugins.json", '{"plugins":[]}'),
                                      ("leaderboard_global_top100.json", '{"rows":[]}')):
                    with open(os.path.join(td, name), "w", encoding="utf-8") as fh:
                        fh.write(content)
                with open(os.path.join(td, "SECURITY.md"), "w", encoding="utf-8") as fh:
                    fh.write("source must remain")
                IND.STORE.ranking.append({"company": "ephemeral"})
                HOSTMOD.HOST._added.append({"id": "ephemeral"})
                receipt = US.erase(confirm_phrase=US.ERASE_CONFIRM_PHRASE,
                                   user_confirmed=True)
                self.assertTrue(receipt["ok"])
                self.assertEqual(receipt["erasedCount"], 3)
                self.assertEqual(receipt["remainingUserLedgerFiles"], 0)
                self.assertEqual(sum(receipt["runtimeStateResidual"].values()), 0)
                self.assertEqual(receipt["erasedFiles"][0]["sha256"],
                                 hashlib.sha256(b'{"order":[]}').hexdigest())
                self.assertTrue(os.path.isfile(os.path.join(td, "SECURITY.md")))
                self.assertTrue(os.path.isfile(US.ERASE_RECEIPT_FILE))
                self.assertEqual(receipt["productionReadinessGate"], "blocked")
                self.assertFalse(receipt["publicLaunchAllowed"])
                self.assertTrue(receipt["unlocksNoGate"])
                self.assertFalse(receipt["t0buddyMainDirectoryTouched"])
                self.assertEqual(CORE.HONEST_GATES["productionReadinessGate"], "blocked")
            finally:
                US.HERE = saved_here
                US.ERASE_RECEIPT_FILE = os.path.join(HERE, "user_safety_erase_receipt.json")
                IND.STORE = saved_store
                HOSTMOD.HOST._added = saved_added
                HOSTMOD.HOST._layout = saved_layout

    def test_user_safety_verify_and_posture_red_lines(self):
        import user_safety as US
        ver = US.verify()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["checksPassed"], ver["checksTotal"])
        self.assertTrue(ver["unlocksNoGate"])
        post = US.posture(write=False)
        self.assertTrue(post["localTechnicalPostureOk"])
        self.assertEqual(post["redLinesNeverRelaxed"]["productionReadinessGate"], "blocked")
        self.assertFalse(post["redLinesNeverRelaxed"]["publicLaunchAllowed"])
        self.assertTrue(post["unlocksNoGate"])
        self.assertTrue(post["isNotComplianceCertification"])

    def test_global_standards_matrix_a_plus_and_honest_boundary(self):
        import global_standards as GSTD
        ver = GSTD.verify()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["passed"], ver["total"])
        s = ver["summary"]
        self.assertEqual(s["frameworksCovered"], 75)
        self.assertEqual(s["clausesTotal"], 524)
        self.assertEqual(s["machineVerifiedClauses"], 429)
        self.assertEqual(s["technicalClauses"], 466)
        self.assertEqual(s["technicalScore"], 100.0)
        self.assertEqual(s["localTechnicalGrade"], "A+")
        self.assertTrue(s["allFrameworksAtAPlus"])
        self.assertFalse(s["failedTechnicalClauses"])
        self.assertFalse(s["externallyCertified"])
        self.assertEqual(s["ownerEvidenceCompleted"], 0)
        self.assertGreaterEqual(s["ownerEvidenceClauses"], 58)
        self.assertFalse(ver["honestBoundary"]["publicLaunchAllowed"])
        self.assertEqual(ver["honestBoundary"]["productionReadinessGate"], "blocked")

    def test_dev_standards_evidence_and_complexity_budget(self):
        import dev_standards as DSTD
        ver = DSTD.verify()
        self.assertTrue(ver["ok"], ver["failed"])
        ev = ver["evidence"]
        self.assertTrue(ev["astParseOk"])
        self.assertTrue(ev["moduleDocstrings"])
        self.assertTrue(ev["noEvalExec"])
        self.assertTrue(ev["noBareExcept"])
        self.assertTrue(ev["noHardcodedSecrets"])
        self.assertTrue(ev["noTodoMarkers"])
        self.assertTrue(ev["complexityBudgetOk"])
        self.assertLessEqual(ev["maxCyclomaticComplexity"], DSTD.MAX_COMPLEXITY)
        self.assertLessEqual(ev["maxFunctionLines"], DSTD.MAX_FUNCTION_LINES)
        self.assertTrue(ev["contractOpenapiParity"])
        self.assertTrue(ev["routeTraceability"])
        self.assertTrue(ev["ciPipelineComplete"])
        self.assertTrue(ev["jsonCanonical"])
        self.assertGreaterEqual(ev["unitTestMethods"], 40)

    def test_standards_bidirectional_traceability_and_recompute(self):
        import standards_traceability as TRACE
        ver = TRACE.verify()
        self.assertTrue(ver["ok"], [c for c in ver["checks"] if not c["ok"]])
        self.assertEqual(ver["passed"], ver["total"])
        s = ver["summary"]
        self.assertEqual(s["recomputedScore"], 100.0)
        self.assertTrue(s["allConsistent"])
        self.assertTrue(s["allMachinePass"])
        self.assertFalse(s["consistencyMismatches"])
        self.assertFalse(s["uncoveredAssertions"])
        self.assertGreaterEqual(s["assertionKeys"], 129)
        self.assertGreaterEqual(s["reverseAssertionLinks"], 110)
        self.assertGreaterEqual(s["reverseSourceLinks"], 13)
        self.assertGreaterEqual(s["clausesTotal"], 524)
        doc = TRACE._json(TRACE.REPORT_FILE)
        self.assertEqual(doc["version"], "2.14.0")
        self.assertFalse(doc["honestBoundary"]["publicLaunchAllowed"])
        self.assertTrue(doc["honestBoundary"]["unlocksNoGate"])
        self.assertEqual(
            TRACE._json("global_standards_matrix.json")["rootSha256"],
            __import__("global_standards").build_matrix(write=False)["rootSha256"],
        )

    def test_slsa_provenance_and_scorecard_selfcheck_honesty(self):
        import global_standards as GSTD
        slsa = GSTD.build_slsa_provenance(write=False)
        self.assertTrue(slsa["verification"]["ok"])
        self.assertEqual(slsa["statementType"], "https://in-toto.io/Statement/v1")
        self.assertEqual(slsa["predicateType"], "https://slsa.dev/provenance/v1")
        self.assertEqual(slsa["honestBoundary"]["slsaBuildLevelSelfAssessed"], 0)
        self.assertFalse(slsa["honestBoundary"]["slsaBuildLevel3HostedBuilder"])
        sc = GSTD.build_scorecard_selfcheck(write=False)
        self.assertTrue(sc["verification"]["ok"])
        self.assertIsNone(sc["honestBoundary"]["computedScore"])
        self.assertGreaterEqual(len(sc["externalSignals"]), 6)

    def test_wcag22_target_size_and_dragging_alternative(self):
        import release_grade as REL
        a11y = REL._i18n_a11y_static()
        self.assertTrue(a11y["targetSizeMinimum"])
        self.assertTrue(a11y["draggingMovementsAlternative"])
        self.assertTrue(a11y["focusVisible"])
        self.assertEqual(a11y["bilingualRatio"], 1.0)

    def test_plugin_admission_static_denial_and_explicit_consent(self):
        import plugin_admission as ADM
        safe = {"id": "unit_probe", "name": "unit probe", "version": "1.0.0",
                "card": {"titleZh": "探针", "endpoint": "/api/bangbang/status"},
                "permissions": {"externalNetwork": False}}
        ok = ADM.preflight(safe)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["risk"], "low")
        self.assertFalse(ok["stored"])
        for bad_key, bad_val in (("html", "<script>1</script>"),
                                 ("script", "alert(1)"),
                                 ("endpoint", "http" + "s://example.invalid/x")):
            bad = dict(safe, card=dict(safe["card"]))
            bad["card"][bad_key] = bad_val
            res = ADM.preflight(bad)
            self.assertFalse(res["ok"])
            self.assertEqual(res["risk"], "denied")
            self.assertTrue(res["findings"])
        gate_bad = dict(safe, honestBoundary={"gates": {"publicLaunchAllowed": True}})
        self.assertFalse(ADM.preflight(gate_bad)["ok"])
        with self.assertRaises(ValueError):
            ADM.authorize(safe, user_consented=False,
                          receipt_file="/tmp/rb_unit_admission_no_consent.json")

    def test_plugin_admission_receipt_chain_and_revoke(self):
        import plugin_admission as ADM
        path = "/tmp/rb_unit_admission_chain_%d.json" % os.getpid()
        safe = {"id": "unit_chain", "name": "unit chain", "version": "1.0.0",
                "card": {"titleZh": "链探针", "endpoint": "/api/bangbang/status"},
                "permissions": {"externalNetwork": False}}
        try:
            auth = ADM.authorize(safe, user_consented=True, receipt_file=path)
            self.assertTrue(auth["ok"])
            self.assertEqual(ADM.report(receipt_file=path)["activeAuthorizations"], 1)
            rev = ADM.revoke("unit_chain", receipt_file=path)
            self.assertTrue(rev["ok"])
            self.assertEqual(ADM.report(receipt_file=path)["activeAuthorizations"], 0)
            self.assertTrue(ADM.verify(receipt_file=path)["ok"])
            doc = json.load(open(path, encoding="utf-8"))
            doc["events"][0]["userConsented"] = False
            tmp = path + ".tamper"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            self.assertFalse(ADM.verify(receipt_file=tmp)["ok"])
            os.remove(tmp)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_local_lifecycle_inventory_and_isolated_drill(self):
        import local_lifecycle as LIFE
        inv = LIFE.inventory()
        self.assertTrue(inv["keyMaterialExcluded"])
        self.assertGreater(inv["fileCount"], 50)
        self.assertTrue(all(f["eraseAffected"] for f in inv["files"] if f["userData"]))
        drill = LIFE.drill()
        self.assertTrue(drill["ok"])
        self.assertEqual(drill["syntheticFilesRemoved"], 3)
        self.assertFalse(drill["realWorkspaceTouched"])
        self.assertTrue(drill["unlocksNoGate"])
        self.assertTrue(LIFE.verify()["ok"])

    def test_user_safety_v29_gates_never_relaxed(self):
        core = __import__("redpacket_bangbang")
        g = core.HONEST_GATES
        self.assertTrue(g["pluginAdmissionStaticGuard"])
        self.assertTrue(g["pluginAdmissionUnlocksNoGate"])
        self.assertTrue(g["localLifecycleDrillUnlocksNoGate"])
        self.assertEqual(g["productionReadinessGate"], "blocked")
        self.assertFalse(g["publicLaunchAllowed"])
        self.assertFalse(g["productionCollectionEnabled"])
        self.assertEqual(g["realVendorPayoutReceiptsNow"], 0)
        self.assertEqual(g["assistantRevenueGenerated"], 0)

    def test_runtime_guard_policy_and_offline_replay(self):
        import runtime_guard as GUARD
        ver = GUARD.verify()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["replayChecked"], 8)
        self.assertEqual(ver["chainEvents"], 6)
        st = GUARD.self_test()
        self.assertTrue(st["replay"]["ok"])
        self.assertEqual(st["replay"]["mismatches"], [])
        bad = dict(st["vectors"][0], code="host_not_allowed")
        self.assertFalse(GUARD.replay([bad])["ok"])
        self.assertTrue(GUARD.policy()["persistentLogs"] is False)

    def test_runtime_guard_evaluate_redacted_chain(self):
        import runtime_guard as GUARD
        chain = GUARD.AuditChain()
        allow = GUARD.evaluate("GET", "/api/bangbang/status?secret=1",
                               {"Host": "127.0.0.1:8770"}, 8770, chain=chain)
        self.assertEqual(allow["decision"], "allow")
        self.assertEqual(len(chain.events), 0)
        deny = GUARD.evaluate("POST", "/api/bangbang/status?token=x",
                              {"Host": "evil.example:8770",
                               "Origin": "https://evil.example"}, 8770, chain=chain)
        self.assertEqual(deny["code"], "host_not_allowed")
        self.assertEqual(len(chain.events), 1)
        self.assertTrue(chain.verify()["ok"])
        event = chain.events[0]
        self.assertEqual(event["pathClass"], "api")
        self.assertNotIn("path", event)
        self.assertNotIn("headers", event)
        self.assertNotIn("token", __import__("json").dumps(event))

    def test_data_retention_inventory_and_dictionary(self):
        import data_retention as RETENTION
        ver = RETENTION.verify()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["undeclaredUserData"], [])
        self.assertGreaterEqual(ver["dictionaryFields"], 10)
        doc = RETENTION.build_report(write=False)
        self.assertTrue(doc["inventory"]["keyMaterialExcluded"])
        self.assertTrue(doc["inventory"]["allowlistParity"])
        self.assertTrue(doc["inventory"]["readsFileContents"] is False)
        self.assertEqual(doc["privacyControlsPassed"], 7)

    def test_data_retention_erase_preview_read_only(self):
        import data_retention as RETENTION
        ep = RETENTION.preview_erase()
        self.assertFalse(ep["executesErasure"])
        self.assertTrue(ep["keyMaterialProtected"])
        self.assertTrue(ep["receiptProtected"])
        self.assertTrue(ep["requireUserConfirmed"])
        self.assertTrue(ep["unlocksNoGate"])
        core = __import__("redpacket_bangbang")
        g = core.HONEST_GATES
        self.assertTrue(g["runtimeGuardEnforced"])
        self.assertTrue(g["runtimeGuardReplayUnlocksNoGate"])
        self.assertTrue(g["dataRetentionPolicyUnlocksNoGate"])
        self.assertEqual(g["productionReadinessGate"], "blocked")
        self.assertFalse(g["publicLaunchAllowed"])

    def test_consent_governance_chain_and_never_unlockable_gates(self):
        import consent_governance as CONSENT
        ver = CONSENT.verify()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["chainEvents"], 8)
        self.assertGreaterEqual(ver["blockedGates"], 7)
        st = CONSENT.build_report(write=False)["selfTest"]
        self.assertTrue(st["allDecisionsMatched"])
        self.assertTrue(st["blockedGatesNeverConsentable"])
        self.assertFalse(st["withdrawnScopeResidualActive"])
        self.assertEqual(st["activeAfterWithdrawal"], ["reserved_leaderboard"])
        for gate in CONSENT.never_consentable_gates():
            self.assertEqual(CONSENT.evaluate(gate, True)["decision"], "deny")

    def test_consent_withdrawal_and_tamper_rejection(self):
        import consent_governance as CONSENT
        chain = CONSENT.ConsentChain()
        granted = CONSENT.evaluate("plugin_admission", True, chain=chain)
        self.assertEqual(granted["code"], "consent_recorded")
        self.assertTrue(chain.residual_active("plugin_admission"))
        withdrawn = CONSENT.evaluate("plugin_admission", True,
                                     action="withdraw", chain=chain)
        self.assertEqual(withdrawn["residualActive"], False)
        self.assertFalse(chain.residual_active("plugin_admission"))
        self.assertTrue(CONSENT.replay(chain.events)["ok"])
        tampered = [dict(item) for item in chain.events]
        tampered[0]["code"] = "tampered"
        self.assertFalse(CONSENT.replay(tampered)["ok"])
        core = __import__("redpacket_bangbang")
        g = core.HONEST_GATES
        self.assertTrue(g["consentGovernanceEnforced"])
        self.assertTrue(g["consentNeverUnlocksBlockedGate"])
        self.assertTrue(g["consentGovernanceUnlocksNoGate"])
        self.assertEqual(g["productionReadinessGate"], "blocked")
        self.assertFalse(g["publicLaunchAllowed"])

    def test_capability_sandbox_deny_by_default_and_replay(self):
        import capability_sandbox as CAP
        chain = CAP.CapabilityChain()
        allowed = CAP.evaluate("vendor_a", "card.render", declared=["card.render"], chain=chain)
        denied = CAP.evaluate("vendor_a", "code.execute", declared=["code.execute"], chain=chain)
        gate = CAP.evaluate("vendor_a", "publicLaunchAllowed", chain=chain)
        self.assertEqual(allowed["decision"], "allow")
        self.assertEqual(denied["code"], "capability_forbidden")
        self.assertEqual(gate["code"], "gate_never_delegable")
        self.assertTrue(chain.verify()["ok"])
        rep = CAP.replay(chain.events)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["checked"], 3)
        self.assertTrue(CAP.verify()["ok"])
        gates = __import__("redpacket_bangbang").HONEST_GATES
        self.assertTrue(gates["capabilityDenyByDefault"])
        self.assertTrue(gates["capabilitySandboxUnlocksNoGate"])

    def test_ledger_integrity_fsync_and_isolated_drill(self):
        import ledger_integrity as LEDGER
        ev = LEDGER.durable_write_evidence()
        self.assertTrue(ev["complete"])
        self.assertEqual(ev["unprotectedSites"], [])
        self.assertTrue(ev["directoryFsyncWired"])
        inv = LEDGER.live_inventory()
        self.assertTrue(inv["keyMaterialExcluded"])
        self.assertEqual(inv["corruptCount"], 0)
        dr = LEDGER.drill()
        self.assertTrue(dr["ok"])
        self.assertTrue(dr["tamperDetected"])
        self.assertFalse(dr["realUserLedgersTouched"])
        self.assertFalse(dr["ownerKeysTouched"])
        self.assertTrue(LEDGER.verify()["ok"])
        gates = __import__("redpacket_bangbang").HONEST_GATES
        self.assertTrue(gates["durableAtomicLedgerWrites"])
        self.assertTrue(gates["ledgerIntegrityUnlocksNoGate"])


    def test_import_ast_scanner(self):
        import import_scanner as SCAN
        clean = SCAN.scan_source("def create_plugin():\n    return {'card': {'span': 1}}\n")
        hostile = SCAN.scan_source("import socket\ndef f():\n    return eval('publicLaunchAllowed=True')\n")
        self.assertEqual(clean["decision"], "allow")
        self.assertEqual(hostile["decision"], "reject")
        self.assertFalse(hostile["executesUserCode"])
        self.assertFalse(hostile["recordsSourceText"])
        self.assertNotIn("socket", __import__("json").dumps(hostile))
        self.assertTrue(SCAN.verify()["ok"])
        gates = __import__("redpacket_bangbang").HONEST_GATES
        self.assertTrue(gates["importScannerEnforced"])
        self.assertTrue(gates["importScannerExecutesNoUserCode"])
        self.assertTrue(gates["importScannerUnlocksNoGate"])

    def test_chain_merkle_proofs(self):
        import chain_merkle as MERKLE
        chains = MERKLE._synthetic_chains()
        agg = MERKLE.aggregate(chains)
        self.assertEqual(agg, MERKLE.aggregate(chains))
        for name, events in chains.items():
            root = next(c["root"] for c in agg["chains"] if c["chain"] == name)
            for idx in range(len(events)):
                p = MERKLE.inclusion_proof(events, idx)
                self.assertEqual(p["root"], root)
                self.assertTrue(MERKLE.verify_proof(
                    p["leaf"], p["index"], p["count"], p["proof"], p["root"])["ok"])
        bad = [dict(x) for x in agg["chains"]]
        bad[0] = dict(bad[0], count=999)
        p0 = MERKLE.inclusion_proof(agg["chains"], 0)
        self.assertFalse(MERKLE.verify_proof(bad[0], 0, len(bad), p0["proof"],
                                             agg["crossChainRoot"])["ok"])
        self.assertTrue(MERKLE.verify()["ok"])
        gates = __import__("redpacket_bangbang").HONEST_GATES
        self.assertTrue(gates["chainMerklePersistsNoPii"])
        self.assertTrue(gates["chainMerkleUnlocksNoGate"])

    def test_release_attestation_evidence_bundle(self):
        import release_attestation as ATTEST
        items = ATTEST.load_evidence(ATTEST.HERE)
        diag = ATTEST.diagnose(items)
        root = diag["evidenceMerkleRoot"]
        self.assertEqual(diag["evidenceCount"], len(ATTEST.EVIDENCE_FILES))
        self.assertTrue(diag["selfHashOk"])
        self.assertTrue(diag["versionAligned"])
        self.assertTrue(diag["gateParityOk"])
        self.assertTrue(diag["proseBoundaryOk"])
        self.assertTrue(diag["blockerParityOk"])
        self.assertTrue(diag["privacyHygieneOk"])
        proof = ATTEST.proof_for("contract.json")
        self.assertEqual(proof["root"], root)
        self.assertTrue(ATTEST.verify_proof(
            proof["leaf"], proof["index"], proof["count"], proof["proof"], root)["ok"])
        forged = dict(proof["leaf"], sha256="f" * 64)
        self.assertFalse(ATTEST.verify_proof(
            forged, proof["index"], proof["count"], proof["proof"], root)["ok"])
        gates = __import__("redpacket_bangbang").HONEST_GATES
        self.assertTrue(gates["releaseAttestationCrossReportVerifiable"])
        self.assertTrue(gates["releaseAttestationDetectsDrift"])
        self.assertTrue(gates["releaseAttestationUnlocksNoGate"])

    def test_release_attestation_isolated_drill_and_report(self):
        import release_attestation as ATTEST
        drill = ATTEST.isolated_drill()
        self.assertTrue(drill["ok"])
        self.assertTrue(drill["syntheticOnly"])
        self.assertTrue(drill["tamperDetected"])
        self.assertTrue(drill["gateDriftDetected"])
        self.assertTrue(drill["restored"])
        self.assertFalse(drill["realEvidenceTouched"])
        report = ATTEST.build_report(write=False)
        self.assertEqual(report["summary"]["checksPassed"], report["summary"]["checksTotal"])
        self.assertEqual(report["honestBoundary"]["externallyCertified"], False)
        self.assertEqual(report["honestBoundary"]["ownerEvidenceCompleted"], 0)
        self.assertTrue(report["unlocksNoGate"])

    def test_acyclic_evidence_binding_no_digest_cycle(self):
        import release_attestation as ATTEST
        import local_lifecycle as LIFE
        items = ATTEST.load_evidence(ATTEST.HERE)
        bound = set(LIFE.ATTESTATION_BOUND_REPORTS)
        expected = set(ATTEST.EVIDENCE_FILES)
        self.assertEqual(bound - {os.path.basename(ATTEST.REPORT_FILE)}, expected)
        self.assertIn(os.path.basename(LIFE.REPORT_FILE), bound)
        acyclic = ATTEST.acyclic_binding_check(items)
        self.assertTrue(acyclic["ok"])
        self.assertTrue(acyclic["selfReportBound"])
        self.assertFalse(acyclic["digestMismatches"])
        self.assertGreater(acyclic["nonAttestedFilesChecked"], 50)
        life = LIFE.verify()
        self.assertTrue(life["ok"])
        self.assertTrue(life["acyclicEvidenceBinding"])
        self.assertEqual(life["digestMismatches"], [])
        self.assertGreater(life["digestChecked"], 50)

    def test_air_gapped_recipient_artifact_verifier(self):
        import artifact_verifier as AV
        report = AV.verify(pubkey=AV.PUBLIC_KEY)
        self.assertTrue(report["summary"]["ok"])
        self.assertEqual(report["summary"]["checksFailed"], 0)
        self.assertEqual(report["summary"]["checksPassed"], report["summary"]["checksTotal"])
        self.assertEqual(report["summary"]["memberCount"], 62)
        self.assertTrue(report["signature"]["opensslSignatureVerified"])
        self.assertTrue(report["signature"]["publicKeyPinned"])
        self.assertTrue(report["archiveInspection"]["checksumParity"])
        self.assertEqual(report["archiveInspection"]["violations"], [])
        self.assertEqual(report["packedHonestBoundary"]["publicLaunchAllowed"], False)
        self.assertEqual(report["packedHonestBoundary"]["productionReadinessGate"], "blocked")
        self.assertTrue(report["tamperDrill"]["allDetected"])
        self.assertEqual(report["tamperDrill"]["scenarioCount"], 6)
        self.assertFalse(report["tamperDrill"]["realArtifactsTouched"])
        self.assertTrue(report["honestBoundary"]["unlocksNoGate"])
        self.assertEqual(report["rootSha256"], AV.root_hash(report))

    def test_air_gapped_four_file_isolation_and_tamper_rejection(self):
        import artifact_verifier as AV
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory(prefix="rb-av-iso-") as td:
            sources = ["dist/%s" % os.path.basename(AV.ARCHIVE),
                       "dist/%s" % os.path.basename(AV.SIGNATURE),
                       "checksums.sha256", "signature_manifest.json"]
            four = [os.path.basename(p) for p in sources]
            for src, name in zip(sources, four):
                shutil.copyfile(os.path.join(AV.HERE, src), os.path.join(td, name))
            report = AV.verify(archive=os.path.join(td, four[0]),
                               checksums=os.path.join(td, four[2]),
                               manifest_path=os.path.join(td, four[3]),
                               sig_path=os.path.join(td, four[1]),
                               pubkey=AV.PUBLIC_KEY)
            self.assertTrue(report["summary"]["ok"])
            tampered = os.path.join(td, four[0])
            with open(tampered, "ab") as fh:
                fh.write(b"!")
            bad = AV.verify(archive=tampered,
                            checksums=os.path.join(td, four[2]),
                            manifest_path=os.path.join(td, four[3]),
                            sig_path=os.path.join(td, four[1]))
            self.assertFalse(bad["summary"]["ok"])
            self.assertIn("archive_digest_bound", bad["summary"]["failedIds"])

    def test_offline_ci_mirror_parser_and_policy(self):
        import offline_ci as OCI
        commands = OCI.parse_ci_commands()
        self.assertEqual(len(commands), OCI.EXPECTED_COMMAND_COUNT)
        self.assertEqual(OCI.command_policy(commands), [])
        self.assertEqual(commands[0], "python3 --version")
        self.assertIn("python3 local_lifecycle.py", commands)
        self.assertIn("python3 artifact_verifier.py --verify", commands)
        self.assertLess(commands.index("python3 local_lifecycle.py"),
                        commands.index("python3 release_attestation.py --verify"))
        self.assertLess(commands.index("python3 release_pack.py --reproduce"),
                        commands.index("python3 local_lifecycle.py"))
        self.assertTrue(OCI.command_policy(["python3 x.py && curl https://evil.example/x"]))
        # The generated mirror report is a convergence artifact; inside the
        # isolated mirror itself (or before first --write) parser/policy checks
        # still apply, and in the real workspace the stored report is validated
        # end-to-end without circular self-reference.
        if (os.environ.get(OCI.MIRROR_ENV) != "1"
                and os.path.isfile(OCI.REPORT_FILE)):
            with open(OCI.REPORT_FILE, "r", encoding="utf-8") as fh:
                mirror = json.load(fh)
            self.assertTrue(mirror["summary"]["ok"])
            self.assertEqual(mirror["summary"]["commandCount"], OCI.EXPECTED_COMMAND_COUNT)
            self.assertEqual(mirror["evidenceDrift"], [])
            self.assertFalse(mirror["privateKeyCopied"])
            self.assertTrue(mirror["honestBoundary"]["unlocksNoGate"])


    def test_ai_governance_proof_and_isolated_mutation_drill(self):
        import ai_governance_proof as PROOF
        ver = PROOF.verify()
        self.assertTrue(ver["ok"], [c for c in ver["checks"] if not c["ok"]])
        self.assertEqual(ver["passed"], ver["total"])
        self.assertEqual(ver["summary"]["checksFailed"], 0)
        self.assertEqual(ver["summary"]["assertionCount"], 15)
        self.assertEqual(ver["summary"]["mutationScenarios"], 8)
        self.assertEqual(ver["summary"]["mutationPassed"], 8)
        self.assertFalse(ver["summary"]["realWorkspaceTouched"])
        self.assertTrue(ver["honestBoundary"]["unlocksNoGate"])
        self.assertFalse(ver["honestBoundary"]["publicLaunchAllowed"])
        self.assertEqual(ver["honestBoundary"]["productionReadinessGate"], "blocked")
        self.assertFalse(ver["honestBoundary"]["externallyCertified"])
        self.assertEqual(ver["honestBoundary"]["ownerEvidenceCompleted"], 0)
        self.assertGreaterEqual(len(PROOF._mutation_scenarios()), 8)

    def test_ai_governance_frameworks_are_fully_traceable(self):
        import global_standards as GSTD
        import standards_traceability as TRACE
        clauses = GSTD.build_matrix(write=False)["clauses"]
        for fw in ("EU_AI_ACT", "ISO42001", "OWASP_LLM", "NIST_AI_RMF"):
            rows = [c for c in clauses if c["framework"] == fw]
            self.assertTrue(rows)
            machine = [c for c in rows if c["layer"] == "machine_verified"]
            self.assertTrue(machine)
            self.assertTrue(all(c["ok"] for c in machine))
        doc = TRACE._json(TRACE.REPORT_FILE)
        sources = doc["reverseSources"]
        meta = doc["forwardClauses"]
        ai_proof_rows = [r for r in meta if r.get("assertion") in (
            "eu_ai_act_prohibited_practices_absent",
            "nist_ai_rmf_govern", "ai_mutational_fail_closed_drill")]
        self.assertTrue(ai_proof_rows)
        source = ai_proof_rows[0]["source"]
        self.assertIn("ai_governance_proof", source)
        self.assertTrue(all(r["source"] == source for r in ai_proof_rows))
        self.assertEqual(len(sources[source]), 18)
        self.assertEqual(doc["summary"]["recomputedScore"], 100.0)
        self.assertEqual(doc["summary"]["consistencyMismatches"], [])


    def test_full_chain_fail_closed_falsification_drill(self):
        import falsification_drill as F
        path = os.path.join(HERE, "falsification_drill.json")
        # During fixpoint bootstrap the terminal red-team report is removed to
        # break self-reference; step 7a regenerates it and step 8 verifies it.
        if not os.path.isfile(path):
            return
        doc = json.load(open(path, encoding="utf-8"))
        s = doc["summary"]
        self.assertEqual(doc["schema"], F.SCHEMA)
        self.assertEqual(s["checksFailed"], 0)
        self.assertEqual(s["checksPassed"], s["checksTotal"])
        self.assertEqual(s["scenarios"], 12)
        self.assertEqual(s["detected"], 12)
        self.assertGreaterEqual(s["detectorsCovered"], 9)
        self.assertFalse(s["realWorkspaceTouched"])
        self.assertEqual(doc["acyclicRole"], "terminal_red_team_verifier")
        self.assertTrue(doc["honestBoundary"]["unlocksNoGate"])
        self.assertEqual(doc["honestBoundary"]["productionReadinessGate"], "blocked")
        self.assertFalse(doc["honestBoundary"]["publicLaunchAllowed"])
        self.assertEqual(len(doc["checks"]), 14)
        self.assertTrue(all(c["ok"] for c in doc["drill"]["cases"]))

    def test_rollout_readiness_gated_channels(self):
        import rollout_readiness as R
        path = os.path.join(HERE, "rollout_readiness.json")
        if not os.path.isfile(path):
            return
        doc = json.load(open(path, encoding="utf-8"))
        s = doc["summary"]
        self.assertEqual(doc["schema"], R.SCHEMA)
        self.assertEqual(s["checksFailed"], 0)
        self.assertEqual(s["checksPassed"], s["checksTotal"])
        self.assertEqual(s["checksTotal"], 13)
        self.assertEqual(s["phaseCount"], 6)
        self.assertEqual(s["channelCount"], 17)
        self.assertEqual(s["mcpAdapterRequiredCount"], 8)
        self.assertEqual(s["ownerPublishedNpmPackages"], 3)
        self.assertEqual(s["assistantPublishedPackages"], 0)
        self.assertEqual(s["launchEligibility"], "blocked")
        self.assertFalse(s["submissionAllowed"])
        self.assertEqual(s["tamperCases"], 4)
        self.assertEqual(s["tamperDetected"], 4)
        self.assertFalse(s["realWorkspaceTouched"])
        self.assertTrue(all(c["assistantSubmits"] is False for c in doc["channels"]))
        self.assertTrue(all(c["submissionStatus"] == "not_submitted"
                            for c in doc["channels"] if c["id"] != "npm_registry"))
        npm = next(c for c in doc["channels"] if c["id"] == "npm_registry")
        self.assertEqual(npm["submissionStatus"], "owner_published_directly")
        self.assertFalse(npm["submissionAllowedNow"])
        self.assertEqual(doc["publishedNpmMirror"]["packageCount"], 3)
        self.assertFalse(doc["publishedNpmMirror"]["assistantPublished"])
        self.assertTrue(doc["honestBoundary"]["unlocksNoGate"])
        self.assertFalse(doc["honestBoundary"]["publicLaunchAllowed"])
        self.assertEqual(doc["honestBoundary"]["effectiveActiveBlockers"], list(R.BLOCKER_IDS))

    def test_npm_packages_offline(self):
        import npm_packages as NP
        path = os.path.join(HERE, "npm_packages.json")
        if not os.path.isfile(path):
            return
        doc = json.load(open(path, encoding="utf-8"))
        s = doc["summary"]
        self.assertEqual(doc["schema"], NP.SCHEMA)
        self.assertEqual(s["packageCount"], 3)
        self.assertEqual([p["name"] for p in doc["packages"]], [
            "@redpacket-bangbang/engine", "@redpacket-bangbang/cli",
            "@redpacket-bangbang/host-adapter"])
        self.assertEqual(s["checksPassed"], s["checksTotal"])
        self.assertEqual(s["checksFailed"], 0)
        self.assertEqual(s["tamperCases"], 6)
        self.assertEqual(s["tamperDetected"], 6)
        self.assertFalse(s["publicationAllowed"])
        self.assertFalse(s["publishedToRegistry"])
        self.assertFalse(s["realWorkspaceTouched"])
        self.assertTrue(all(p["private"] is True and p["dependencies"] == 0
                            and not p["installHooks"] for p in doc["packages"]))
        self.assertTrue(NP._io_free_ok(NP.PACKAGE_SPECS[0], HERE))
        self.assertTrue(NP._io_free_ok(NP.PACKAGE_SPECS[1], HERE))
        self.assertTrue(NP._host_adapter_ok(NP.PACKAGE_SPECS[2], HERE))
        self.assertTrue(NP._dependency_direction_ok(HERE))
        self.assertTrue(NP._node_smoke_ok(HERE))
        self.assertTrue(NP.verify(HERE))

    def test_owner_evidence_intake_report(self):
        import owner_evidence_intake as OI
        doc = json.load(open(os.path.join(HERE, "owner_evidence_intake.json"),
                             "r", encoding="utf-8"))
        s = doc["summary"]
        self.assertEqual(doc["schema"], OI.SCHEMA)
        self.assertEqual(s["blockerCount"], 7)
        self.assertEqual(s["unresolvedBlockerCount"], 7)
        self.assertEqual(s["checksPassed"], s["checksTotal"])
        self.assertEqual(s["checksFailed"], 0)
        self.assertEqual(s["fabricatedEvidenceCount"], 0)
        self.assertFalse(s["realWorkspaceTouched"])
        self.assertTrue(OI.verify(HERE))

    def test_owner_evidence_intake_preflight_fail_closed(self):
        import owner_evidence_intake as OI
        bad = OI.preflight_b04("privacy_controls_report.json", "counsel", "EU",
                               "scope", "2026-12-31")
        self.assertFalse(bad["ok"])
        self.assertFalse(bad["writesToWorkspace"])
        clean = OI.preflight_b04("README.md", "counsel", "EU", "scope", "2026-12-31")
        self.assertTrue(clean["ok"])
        self.assertIn("owner_evidence.py --import-b04", clean["ownerCommand"])
        self.assertFalse(OI.preflight_b05("macos", "short", "README.md",
                                          "README.md")["ok"])


def write_junit(result, path):
    suite = ET.Element("testsuite", {
        "name": "redpacket-bangbang", "tests": str(result.testsRun),
        "failures": str(len(result.failures)), "errors": str(len(result.errors)),
        "skipped": str(len(result.skipped)),
    })
    for test, err in result.failures + result.errors:
        case = ET.SubElement(suite, "testcase", {"name": str(test), "classname": test.__class__.__name__})
        ET.SubElement(case, "failure", {"message": err.splitlines()[-1] if err else "failed"}).text = err
    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="utf-8", xml_declaration=True)


def main():
    ap = argparse.ArgumentParser(description="Standalone unittest suite")
    ap.add_argument("--junit", help="write JUnit XML report to this path")
    args = ap.parse_args()
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if args.junit:
        write_junit(result, args.junit)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
