"""Bidirectional clause-to-evidence traceability with independent recomputation.

Every machine-verified clause in the global standards matrix is mapped to a
concrete assertion key, its evidence source and verification method, and is
recomputed independently of global_standards.py's own dynamic assertions.
Neither acceptance.json pass/fail nor standards_traceability.json is used as an
input, so no self-referential digest deadlock can arise.
"""

import argparse
import ast
import glob
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MATRIX_FILE = "global_standards_matrix.json"
REPORT_FILE = "standards_traceability.json"
MARKDOWN_FILE = "STANDARDS_TRACEABILITY.md"
SCHEMA = "redpacket_bangbang.standards_traceability.v1"
MACHINE = "machine_verified"
NOT_APPLICABLE = "not_applicable_by_design"
OWNER = "owner_evidence_required"
DEV_GROUP = "dev_standards_ast_artifact"
SOURCE_GROUP = "direct_source_and_manifest"
REPORT_GROUP = "specialized_report_primary"
CRYPTO_GROUP = "live_cryptographic_recompute"
USER_SAFETY_GROUP = "user_admission_and_lifecycle_recompute"
RUNTIME_GROUP = "runtime_guard_and_retention_recompute"
CONSENT_GROUP = "consent_governance_recompute"
CAPABILITY_GROUP = "capability_and_durability_recompute"
IMPORT_MERKLE_GROUP = "import_ast_and_merkle_recompute"
ATTESTATION_GROUP = "release_evidence_attestation_recompute"
ARTIFACT_GROUP = "artifact_verifier_air_gapped_recompute"
AI_TRUST_GROUP = "ai_governance_and_transparency_recompute"
AI_PROOF_GROUP = "ai_governance_proof_and_mutation_recompute"


def jdump(obj):
    """Canonical JSON serialization with sorted keys."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    """Hex SHA-256 of bytes or str."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def root_hash(doc):
    """SHA-256 of the canonical document without its own rootSha256 field."""
    clone = dict(doc)
    clone.pop("rootSha256", None)
    return sha_hex(jdump(clone))


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _json(name):
    text = _read(name)
    return json.loads(text) if text is not None else {}


def atomic_write_text(name, text):
    """Atomically replace a UTF-8 text file inside the project root."""
    target = os.path.join(HERE, name)
    tmp = target + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, target)


def _context():
    """Collect bottom-layer readable sources and reports (no acceptance pass/fail)."""
    return {
        "core_src": _read("redpacket_bangbang.py") or "",
        "user_src": _read("user_safety.py") or "",
        "host_src": _read("plugin_host.py") or "",
        "adm_src": _read("plugin_admission.py") or "",
        "life_src": _read("local_lifecycle.py") or "",
        "guard_src": _read("runtime_guard.py") or "",
        "ret_src": _read("data_retention.py") or "",
        "consent_src": _read("consent_governance.py") or "",
        "consent_report": _json("consent_governance.json") or {},
        "capability_src": _read("capability_sandbox.py") or "",
        "capability_report": _json("capability_sandbox.json") or {},
        "ledger_src": _read("ledger_integrity.py") or "",
        "ledger_report": _json("ledger_integrity.json") or {},
        "durable_src": _read("durable_io.py") or "",
        "import_src": _read("import_scanner.py") or "",
        "merkle_src": _read("chain_merkle.py") or "",
        "import_report": _json("import_scanner.json") or {},
        "merkle_report": _json("chain_merkle.json") or {},
        "attestation_report": _json("release_attestation.json") or {},
        "ai_proof": _json("ai_governance_proof.json") or {},
        "attestation_src": _read("release_attestation.py") or "",
        "artifact_report": _json("artifact_verifier.json") or {},
        "artifact_src": _read("artifact_verifier.py") or "",
        "ai_src": _read("ai_vendor_revenue.py") or "",
        "vendor_src": _read("vendor_channels.py") or "",
        "adm_report": _json("plugin_admission.json") or {},
        "life_report": _json("local_lifecycle.json") or {},
        "guard_report": _json("runtime_guard.json") or {},
        "ret_report": _json("data_retention.json") or {},
        "grade_src": _read("release_grade.py") or "",
        "html": _read("dashboard.html") or "",
        "tpl": _read("dashboard_template.html") or "",
        "ci_src": _read(".github/workflows/verify.yml") or "",
        "contract": _json("contract.json"),
        "plugin": _json("plugin.json"),
        "sbom": _json("sbom.json"),
        "api_spec": _json("api_spec.json"),
        "privacy_controls": _json("privacy_controls_report.json"),
        "privacy_readiness": _json("privacy_readiness.json"),
        "quality": _json("quality_audit.json"),
        "permission": _json("permission_audit.json"),
        "compat": _json("compatibility_matrix.json"),
        "threat": _json("threat_model.json"),
        "policy": _json("security_policy.json"),
        "slsa": _json("slsa_provenance.json"),
        "scorecard": _json("scorecard_selfcheck.json"),
        "reproduce": _json("reproduce_report.json"),
        "signature": _json("signature_report.json"),
    }


def _pc_ok(ctx, cid):
    return any(c.get("id") == cid and c.get("ok") is True
               for c in ctx["privacy_controls"].get("controls", []))


def _dev_group(dev):
    """Recompute AST/artifact assertions via the independent dev_standards engine."""
    return {
        "ast_hygiene": dev["astParseOk"] and dev["moduleDocstrings"],
        "module_docstrings": dev["moduleDocstrings"],
        "no_eval_exec": dev["noEvalExec"],
        "no_bare_except": dev["noBareExcept"],
        "no_hardcoded_secrets": dev["noHardcodedSecrets"],
        "no_todo_markers": dev["noTodoMarkers"],
        "complexity_budget": dev["complexityBudgetOk"],
        "contract_openapi_parity": dev["contractOpenapiParity"],
        "route_traceability": dev["routeTraceability"],
        "json_canonical": dev["jsonCanonical"],
        "ci_pipeline": dev["ciPipelineComplete"],
        "unit_tests": dev["unitTestCoverageBaseline"],
        "data_dictionary": dev["dataDictionaryPresent"],
        "docs_complete": dev["docsComplete"],
        "version_lockstep": dev["versionAligned"],
        "code_hygiene": (dev["astParseOk"] and dev["moduleDocstrings"]
                         and dev["noBareExcept"] and dev["noTodoMarkers"]),
        "error_handling": dev["noBareExcept"] and dev["noHardcodedSecrets"],
        "config_as_code": (dev["noHardcodedSecrets"] and dev["jsonCanonical"]
                           and dev["versionAligned"]),
        "release_automation": dev["ciPipelineComplete"] and dev["jsonCanonical"],
        "traceability_matrix": (dev["contractOpenapiParity"]
                                and dev["routeTraceability"]
                                and dev["ciPipelineComplete"]),
    }


def _loopback_arg(node):
    if not node.args or not isinstance(node.args[0], ast.Constant):
        return False
    value = node.args[0].value
    return isinstance(value, str) and any(
        host in value for host in ("127.0.0.1", "localhost", "::1"))


def _external_code_calls():
    """AST scan for non-loopback network call expressions across all Python sources."""
    banned_calls = {"urlopen", "create_connection", "urlretrieve",
                    "HTTPConnection", "HTTPSConnection"}
    hits = []
    for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):
        with open(path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.id if isinstance(node.func, ast.Name) else None
            attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
            symbol = name or attr
            if symbol not in banned_calls:
                continue
            if symbol in ("HTTPConnection", "HTTPSConnection") and _loopback_arg(node):
                continue
            hits.append((os.path.basename(path), symbol))
    return hits


def _source_int_dict(src, name):
    """Extract a literal constant dictionary from source by AST (no runtime import)."""
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                return {k.value: v.value for k, v in zip(node.value.keys, node.value.values)
                        if isinstance(k, ast.Constant) and isinstance(v, ast.Constant)}
    return {}


def _csp_meta(html):
    head = html.split('http-equiv="Content-Security-Policy"', 1)
    return head[1].split(">", 1)[0] if len(head) > 1 else ""


def _source_group(ctx):
    """Recompute source/manifest assertions directly from files, AST and regex."""
    core, user, tpl, html, ci = (ctx["core_src"], ctx["user_src"],
                                 ctx["tpl"], ctx["html"], ctx["ci_src"])
    gates = ctx["contract"].get("honestBoundary", {}).get("gates", {})
    limits = _source_int_dict(core, "JSON_INPUT_LIMITS")
    sbom, plugin = ctx["sbom"], ctx["plugin"]
    style = tpl.split("<style>", 1)[-1].split("</style>", 1)[0]
    csp_meta = _csp_meta(html)
    ext_refs = re.compile(r"""(?:src|href)\s*=\s*["']https?://""", re.I)
    ver = plugin.get("version") or ""
    return {
        "loopback_only": ('("127.0.0.1",' in core and '"0.0.0.0"' not in core
                          and gates.get("loopbackOnly") is True),
        "zero_external_requests": (not _external_code_calls()
                                   and not ext_refs.search(html + tpl)),
        "zero_external_html_refs": not ext_refs.search(html + tpl),
        "csp_hash_locked": ("default-src 'none'" in csp_meta
                            and "unsafe-inline" not in csp_meta
                            and csp_meta.count("sha256-") >= 2
                            and "def csp_for_html(" in core),
        "headers_complete": all(k in core for k in (
            "Content-Security-Policy", "Referrer-Policy", "X-Frame-Options",
            "X-Content-Type-Options", "Cross-Origin-Resource-Policy",
            "Cross-Origin-Opener-Policy", "Permissions-Policy", "Cache-Control")),
        "origin_guard": all(k in core for k in ("Sec-Fetch-Site", "Origin", "Host", "_guard(")),
        "bounded_json": ("def parse_safe_json(" in core
                         and limits.get("maxDepth") == 24
                         and limits.get("maxObjectKeys") == 512
                         and limits.get("maxArrayItems") == 2048
                         and limits.get("maxStringChars") == 16384
                         and limits.get("maxNodes") == 8192),
        "rate_limit": "MAX_BODY_BYTES = 65536" in core and "429" in core,
        "no_third_party_code": (sbom.get("dependencies") == []
                                and gates.get("thirdPartyCodeExecution") is False
                                and gates.get("externalNetworkRequests") == 0),
        "export_bundle": "def build_bundle(" in ctx["grade_src"] and "RELEASE_BUNDLE" in core,
        "erase_two_factor": ("ERASE MY LOCAL USER DATA" in user and "userConfirmed" in user),
        "preflight": "def preflight(" in user and "USER_SAFETY_PREFLIGHT" in core,
        "binary_artifacts_clean": not any(
            n.endswith((".exe", ".dll", ".so", ".dylib", ".bin", ".wasm"))
            for n in os.listdir(HERE)),
        "ci_offline": ("python3 test_suite.py" in ci
                       and "python3 release_pack.py --verify" in ci
                       and "pip install" not in ci and "curl " not in ci),
        "contrast_aa": "--ink:#1b2230" in tpl and "--bg:#f6f7f9" in tpl
        and "outline:2px solid var(--accent)" in tpl,
        "no_focus_obstruction": ("position:fixed" not in style and "position:sticky" not in style),
        "wcag22": ('lang="zh-CN"' in html
                   and "document.documentElement.lang" in html
                   and 'aria-live="polite"' in html and 'aria-label=' in html
                   and ":focus-visible" in html
                   and "function applyChromeI18n(" in html
                   and "min-height:24px;min-width:24px" in html
                   and 'class="skip-link"' in html
                   and "aria-pressed=" in html and "<main" in html),
        "semver_aligned": (bool(re.fullmatch(r"\d+\.\d+\.\d+", ver))
                           and ver == ctx["contract"].get("releaseEngineering", {}).get("version")
                           and ver == sbom.get("metadata", {}).get("component", {}).get("version")),
        "sbom_cyclonedx": (sbom.get("bomFormat") == "CycloneDX"
                           and sbom.get("specVersion") == "1.5"
                           and sbom.get("dependencies") == []
                           and len(sbom.get("components", [])) >= 2),
        "sbom_license": (os.path.isfile(os.path.join(HERE, "LICENSE"))
                         and sbom.get("metadata", {}).get("component", {})
                         .get("licenses", [{}])[0].get("license", {}).get("id") == "MIT"
                         and any(lic.get("license", {}).get("id") == "PSF-2.0"
                                 for c in sbom.get("components", [])
                                 for lic in c.get("licenses", []))),
        "openapi_parity": (ctx["api_spec"].get("openapi", "").startswith("3.1")
                           and ctx["api_spec"].get("info", {}).get("version") == ver
                           and len(ctx["contract"].get("endpoints", {})) >= 46),
        "honest_boundary": (gates.get("productionReadinessGate") == "blocked"
                            and gates.get("publicLaunchAllowed") is False
                            and gates.get("productionCollectionEnabled") is False
                            and gates.get("realVendorPayoutReceiptsNow") == 0
                            and gates.get("assistantRevenueGenerated") == 0),
        "acceptance_parity": ("python3 redpacket_bangbang.py --verify" in ci
                              and bool(re.fullmatch(r"[0-9a-f]{64}",
                                                    ctx["contract"].get("rootSha256", "")))),
    }


def _report_group(ctx):
    """Recompute assertions from specialized primary reports and raw manifests."""
    p = ctx["privacy_controls"]
    q = ctx["quality"]
    return {
        "least_privilege": (ctx["permission"].get("allLeastPrivilege") is True
                            and ctx["permission"].get("manifestCount", 0) >= 17
                            and ctx["permission"].get("mainManifest", {}).get("violations") == []),
        "no_pii_salt_qr": (_pc_ok(ctx, "PC-03") and _pc_ok(ctx, "PC-04")
                           and ctx["privacy_readiness"].get("currentTechnicalPosture", {})
                           .get("plaintextPiiStored") is False),
        "user_rights": _pc_ok(ctx, "PC-05"),
        "zero_cross_border": (_pc_ok(ctx, "PC-06")
                              and ctx["privacy_readiness"].get("currentTechnicalPosture", {})
                              .get("crossBorderTransfersByProgram") == 0),
        "atomic_writes": (_pc_ok(ctx, "PC-07")
                          and q.get("staticHygiene", {}).get("nonAtomicWrites") == []
                          and ctx["contract"].get("honestBoundary", {}).get("gates", {})
                          .get("atomicLedgerWrites") is True),
        "hash_chains": (q.get("summary", {}).get("chainsChecked") == 11
                        and q.get("summary", {}).get("chainsIntact") == 11
                        and q.get("summary", {}).get("checksFailed") == 0),
        "compat_matrix": (ctx["compat"].get("checksPassed", 0) == ctx["compat"].get("checksTotal", -1)
                          and ctx["compat"].get("checksTotal", 0) >= 5),
        "threat_model": (len(ctx["threat"].get("threats", [])) >= 14
                         and ctx["threat"].get("summary", {}).get("unmitigatedHighLocal") == 0),
        "security_policy": len(ctx["policy"].get("controls", [])) >= 21,
        "policy_controls": (len(ctx["policy"].get("controls", [])) >= 21
                            and len(ctx["policy"].get("forbiddenCapabilitiesEn", [])) >= 10),
        "slsa_provenance": (ctx["slsa"].get("statementType") == "https://in-toto.io/Statement/v1"
                            and ctx["slsa"].get("predicateType") == "https://slsa.dev/provenance/v1"
                            and ctx["slsa"].get("verification", {}).get("ok") is True),
        "scorecard_selfcheck": (ctx["scorecard"].get("verification", {}).get("ok") is True
                                and ctx["scorecard"].get("honestBoundary", {})
                                .get("computedScore") is None),
    }


def _crypto_group(ctx):
    """Independently verify the archive digest and detached ECDSA signature."""
    import release_pack as PACK
    import release_signing as SIGN

    version = ctx["plugin"].get("version") or ""
    expected = "dist/redpacket-bangbang-%s.tar.gz" % version
    archive = os.path.join(HERE, expected)
    actual = sha_hex(open(archive, "rb").read()) if os.path.isfile(archive) else ""
    checksums = _read("checksums.sha256") or ""
    repro = ctx["reproduce"]
    sig = ctx["signature"]
    live_sig = SIGN.verify_signature(tamper_probe=False)
    return {
        "reproducible": (bool(actual) and actual in checksums
                         and repro.get("byteIdentical") is True
                         and repro.get("archiveSha256") == actual
                         and repro.get("rebuiltArchiveSha256") == actual
                         and repro.get("checks", [{}])[0].get("ok") is True
                         and PACK.ROOT_PREFIX.endswith("/")),
        "signed_detached": (sig.get("signatureVerified") is True
                            and sig.get("tamperRejected") is True
                            and sig.get("archiveSha256") == actual
                            and all(c.get("ok") for c in live_sig.get("checks", []))),
    }


def _user_safety_group(ctx):
    """Independently recompute v2.11.0 admission and lifecycle assertions."""
    adm_src, life_src = ctx["adm_src"], ctx["life_src"]
    host_src, core_src = ctx["host_src"], ctx["core_src"]
    gates = ctx["contract"].get("honestBoundary", {}).get("gates", {})
    adm, life = ctx["adm_report"], ctx["life_report"]
    prev = "0" * 64
    chain_ok = isinstance(adm, dict) and adm.get("policyVersion") == "plugin-admission/1"
    for idx, item in enumerate(adm.get("events", []) if isinstance(adm, dict) else []):
        if item.get("prevSha256") != prev:
            chain_ok = False
            break
        if item.get("eventSha256") != sha_hex(jdump({k: v for k, v in item.items() if k != "eventSha256"})):
            chain_ok = False
            break
        prev = sha_hex(prev + item["eventSha256"])
    chain_ok = chain_ok and adm.get("headSha256") == prev
    inv = life.get("inventory", {}) if isinstance(life, dict) else {}
    dr = life.get("lastDrill", {}) if isinstance(life, dict) else {}
    drill_hash = sha_hex(jdump(dr.get("steps", [])))
    bad_class = [f["name"] for f in inv.get("files", [])
                 if (f.get("userData") and not f.get("eraseAffected"))
                 or (f.get("category") == "safety_receipt" and f.get("eraseAffected"))]
    return {
        "plugin_admission_static_guard": (
            all("def %s(" % fn in adm_src for fn in
                ("inspect_manifest", "preflight", "authorize", "revoke"))
            and "ADMISSION.inspect_manifest(doc)" in host_src
            and "ADMISSION_PREFLIGHT" in core_src
            and gates.get("pluginAdmissionStaticGuard") is True),
        "plugin_admission_receipt_chain": (
            chain_ok
            and adm.get("honestBoundary", {}).get("admissionUnlocksNoGate") is True
            and gates.get("pluginAdmissionUnlocksNoGate") is True),
        "local_lifecycle_inventory": (
            "def classify(" in life_src and "def inventory(" in life_src
            and inv.get("keyMaterialExcluded") is True
            and inv.get("fileCount", 0) > 50 and not bad_class),
        "local_lifecycle_drill": (
            "def drill(" in life_src and "tempfile.mkdtemp" in life_src
            and dr.get("ok") is True
            and dr.get("receiptSha256") == drill_hash
            and dr.get("realWorkspaceTouched") is False
            and dr.get("syntheticFilesRemoved") == 3
            and dr.get("unlocksNoGate") is True
            and gates.get("localLifecycleDrillUnlocksNoGate") is True),
    }


def _guard_chain_recompute(ctx):
    """Live-replay guard vectors and SHA-256 chain without trusting stored ok flags."""
    import runtime_guard as GUARD

    st = ctx["guard_report"].get("selfTest", {})
    vectors = st.get("vectors", [])
    port = 8770
    mismatches = []
    for item in vectors:
        dec = GUARD.evaluate(item.get("method"), item.get("path", ""),
                             item.get("headers", {}), port)
        if dec["status"] != item.get("status") or dec["code"] != item.get("code"):
            mismatches.append(item.get("code"))
    chain = GUARD.AuditChain()
    for item in vectors:
        GUARD.evaluate(item.get("method"), item.get("path", ""),
                       item.get("headers", {}), port, chain=chain)
    recomputed = chain.verify()
    stored = st.get("chain", {})
    return (len(vectors) == 8 and not mismatches
            and recomputed["ok"] is True
            and recomputed["events"] == stored.get("events")
            and recomputed["headSha256"] == stored.get("headSha256"))


def _retention_recompute(ctx):
    """Independently recompute erase preview and undeclared user-data exposure."""
    import release_grade as REL
    import user_safety as SAFE
    import data_retention as RET

    ledgers = REL.USER_LEDGER_FILES
    present = set(RET._walk_files())
    affected = sorted(n for n in present
                      if n in SAFE.USER_LEDGER_FILES
                      or bool(RET.LEADERBOARD_NAME.match(n)))
    undeclared = [n for n in present
                  if (n in ledgers or bool(RET.LEADERBOARD_NAME.match(n)))
                  and not (n in SAFE.USER_LEDGER_FILES
                           or bool(RET.LEADERBOARD_NAME.match(n)))]
    inv = ctx["ret_report"].get("inventory", {})
    ep = ctx["ret_report"].get("erasePreview", {})
    return (tuple(SAFE.USER_LEDGER_FILES) == tuple(ledgers)
            and not undeclared
            and inv.get("undeclaredUserData") == []
            and inv.get("keyMaterialExcluded") is True
            and ep.get("executesErasure") is False
            and ep.get("wouldErase") == affected
            and ep.get("keyMaterialProtected") is True
            and ep.get("receiptProtected") is True)


def _runtime_group(ctx):
    """Independently recompute v2.11.0 runtime guard and retention assertions."""
    guard_src, ret_src = ctx["guard_src"], ctx["ret_src"]
    core_src = ctx["core_src"]
    gates = ctx["contract"].get("honestBoundary", {}).get("gates", {})
    gr, rr = ctx["guard_report"], ctx["ret_report"]
    pol = gr.get("policy", {}) if isinstance(gr, dict) else {}
    st = gr.get("selfTest", {}) if isinstance(gr, dict) else {}
    replay = st.get("replay", {}) if isinstance(st, dict) else {}
    chain = st.get("chain", {}) if isinstance(st, dict) else {}
    dd = _json("data_dictionary.json") or {}
    priv = ctx["privacy_controls"] or {}
    priv_pass = sum(1 for c in priv.get("controls", []) if c.get("ok") is True)
    record_keys = set()
    if guard_src:
        for node in ast.walk(ast.parse(guard_src)):
            if isinstance(node, ast.FunctionDef) and node.name == "record":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Dict):
                        for key in sub.keys:
                            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                                record_keys.add(key.value)
    return {
        "runtime_guard_enforced": (
            all("def %s(" % fn in guard_src for fn in
                ("policy", "evaluate", "replay", "self_test"))
            and "GUARD.evaluate(" in core_src
            and "GUARD.AuditChain()" in core_src
            and gates.get("runtimeGuardEnforced") is True),
        "runtime_guard_replay": (
            replay.get("checked") == 8
            and replay.get("mismatches") == []
            and "RUNTIME_GUARD_REPLAY" in core_src
            and gates.get("runtimeGuardReplayUnlocksNoGate") is True),
        "runtime_guard_no_persistent_logs": (
            pol.get("persistentLogs") is False
            and all(pol.get(k) is False for k in (
                "recordsHeaders", "recordsQueryStrings", "recordsRequestBodies",
                "recordsPii", "recordsSalt", "recordsQrOriginals"))
            and '"persistentLogs": False' in guard_src),
        "runtime_guard_redacted_chain": (
            _guard_chain_recompute(ctx)
            and chain.get("events") == 6
            and "path" not in record_keys and "headers" not in record_keys
            and "pathClass" in record_keys),
        "data_retention_inventory": (
            "def inventory(" in ret_src
            and _retention_recompute(ctx)
            and "DATA_RETENTION_POSTURE" in core_src),
        "data_retention_preview": (
            "def preview_erase(" in ret_src
            and rr.get("erasePreview", {}).get("executesErasure") is False
            and rr.get("erasePreview", {}).get("requireUserConfirmed") is True
            and "DATA_RETENTION_PREVIEW" in core_src),
        "data_retention_dictionary": (
            len(dd.get("fields", [])) >= 10
            and bool(dd.get("forbiddenFields"))
            and priv_pass == 7
            and rr.get("lifecycleKeyMaterialExcluded") is True
            and gates.get("dataRetentionPolicyUnlocksNoGate") is True),
    }


def _consent_group(ctx):
    """Independently replay consent decisions and recompute SHA-256 chain state."""
    import consent_governance as CONSENT
    import redpacket_bangbang as CORE

    c_src = ctx["consent_src"]
    core_src = ctx["core_src"]
    doc = ctx["consent_report"]
    pol = doc.get("policy", {})
    blocked = sorted(k for k, v in CORE.HONEST_GATES.items()
                     if v is False or v == "blocked")
    chain = CONSENT.ConsentChain()
    steps = doc.get("selfTest", {}).get("steps", [])
    step_match = len(steps) == 8
    for item in steps:
        out = CONSENT.evaluate(item.get("scope"), item.get("consented") is True,
                               action=item.get("action", "grant"), chain=chain)
        if out["decision"] != item.get("decision") or out["code"] != item.get("code"):
            step_match = False
    chain_check = chain.verify()
    replay_check = CONSENT.replay(chain.events)
    residual = chain.residual_active("plugin_admission")
    active = chain.active_scopes()
    return {
        "consent_governance_enforced": (
            "def never_consentable_gates(" in c_src
            and "CONSENT.ConsentChain()" in core_src
            and "CONSENT.evaluate(" in core_src
            and CORE.HONEST_GATES.get("consentGovernanceEnforced") is True
            and step_match),
        "consent_scopes_declared": (
            len(pol.get("scopes", {})) >= 5
            and "userConsented=true" in pol.get("scopes", {}).get("plugin_admission", {}).get("consentField", "")
            and "CONSENT_POSTURE" in core_src),
        "consent_chain_replay": (
            chain_check["ok"] is True and replay_check["ok"] is True
            and replay_check["checked"] == 8
            and replay_check["headSha256"] == chain_check["headSha256"]
            and "CONSENT_REPLAY" in core_src),
        "consent_withdrawal_zero_residual": (
            residual is False and active == ["reserved_leaderboard"]
            and "def active_scopes(" in c_src),
        "consent_never_unlocks_gate": (
            len(blocked) >= 7 and pol.get("neverConsentableGates") == blocked
            and all(CONSENT.evaluate(g, True)["decision"] == "deny" for g in blocked)
            and CORE.HONEST_GATES.get("consentNeverUnlocksBlockedGate") is True
            and CORE.HONEST_GATES.get("productionReadinessGate") == "blocked"
            and CORE.HONEST_GATES.get("publicLaunchAllowed") is False),
        "consent_no_persistent_logs": (
            pol.get("persistentLogs") is False
            and pol.get("recordsPii") is False
            and pol.get("recordsRawPhrases") is False
            and '"prevSha256": self.prev_sha256' in c_src),
        "consent_enforcement_evidence": (
            all(pol.get("consentEnforcementEvidence", {}).values())
            and CORE.HONEST_GATES.get("consentGovernanceUnlocksNoGate") is True
            and doc.get("unlocksNoGate") is True),
    }


def _capability_group(ctx):
    """Independently replay capability decisions and recompute fsync evidence."""
    import capability_sandbox as CAPABILITY
    import ledger_integrity as LEDGER
    import redpacket_bangbang as CORE

    c_src = ctx["capability_src"]
    l_src = ctx["ledger_src"]
    core_src = ctx["core_src"]
    doc = ctx["capability_report"]
    led = ctx["ledger_report"]
    pol = doc.get("policy", {})
    lpol = led.get("policy", {})
    ev = lpol.get("durableWriteEvidence", {})
    dr = led.get("drill", {})
    chain = CAPABILITY.CapabilityChain()
    steps = doc.get("selfTest", {}).get("steps", [])
    step_match = len(steps) == 10
    for item in steps:
        out = CAPABILITY.evaluate(item.get("pluginId"), item.get("capability"),
                                  declared=item.get("declaredCapabilities"),
                                  chain=chain)
        if out["status"] != item.get("status") or out["code"] != item.get("code"):
            step_match = False
    chain_check = chain.verify()
    replay_check = CAPABILITY.replay(chain.events)
    blocked = sorted(k for k, v in CORE.HONEST_GATES.items()
                     if v is False or v == "blocked")
    return {
        "capability_deny_by_default": (
            pol.get("defaultDecision") == "deny"
            and len(pol.get("deniedCapabilities", {})) >= 10
            and CORE.HONEST_GATES.get("capabilityDenyByDefault") is True),
        "capability_enforcement_wired": (
            all("def %s(" % fn in c_src for fn in
                ("evaluate", "replay", "self_test", "declared_capabilities"))
            and "CAPABILITY.authorize(" in core_src
            and "CAPABILITY.CapabilityChain()" in core_src
            and CORE.HONEST_GATES.get("capabilitySandboxEnforced") is True),
        "capability_denied_never_escalate": (
            step_match
            and all(CAPABILITY.evaluate("vendor_a", c, declared=[c])["decision"] == "deny"
                    for c in CAPABILITY.DENIED_CAPABILITIES)
            and all(pol.get("enforcementEvidence", {}).values())),
        "capability_gate_never_delegable": (
            len(blocked) >= 7 and pol.get("neverDelegableGates") == blocked
            and all(CAPABILITY.evaluate("vendor_a", g)["decision"] == "deny"
                    for g in blocked)
            and CORE.HONEST_GATES.get("capabilitySandboxUnlocksNoGate") is True
            and CORE.HONEST_GATES.get("productionReadinessGate") == "blocked"
            and CORE.HONEST_GATES.get("publicLaunchAllowed") is False),
        "capability_chain_replay": (
            chain_check["ok"] is True
            and chain_check["events"] == 10
            and replay_check["ok"] is True
            and replay_check["checked"] == 10
            and replay_check["headSha256"] == chain_check["headSha256"]
            and pol.get("recordsPayloads") is False
            and "CAPABILITY_REPLAY" in core_src),
        "durable_fsync_all_atomic_writes": (
            ev.get("complete") is True
            and ev.get("unprotectedSites") == []
            and LEDGER.durable_write_evidence()["complete"] is True
            and ("os.fsync(fh.fileno())" in core_src
                 or "os.fsync(fh.fileno())" in ctx["durable_src"])
            and CORE.HONEST_GATES.get("durableAtomicLedgerWrites") is True),
        "directory_fsync_rename": (
            ev.get("directoryFsyncWired") is True
            and "def fsync_dir" in ctx["durable_src"]
            and "DURABLE.fsync_dir" in core_src
            and "DURABLE.fsync_dir" in ctx["host_src"]),
        "ledger_integrity_drill": (
            "def live_inventory(" in l_src and "def drill(" in l_src
            and "tempfile.mkdtemp" in l_src
            and LEDGER.drill()["ok"] is True
            and dr.get("ok") is True
            and dr.get("tamperDetected") is True
            and dr.get("restoredDigestMatchesSeal") is True
            and dr.get("realUserLedgersTouched") is False
            and dr.get("ownerKeysTouched") is False
            and lpol.get("exposesKeyMaterial") is False
            and CORE.HONEST_GATES.get("ledgerIntegrityUnlocksNoGate") is True),
    }


def _scan_live_recompute():
    """Recompute nine synthetic AST scan vectors and chain replay."""
    import import_scanner as SCAN
    chain = SCAN.ScanChain()
    clean = denied = 0
    for _, source, expected in [
        ("clean", "def create_plugin():\n    return {'card': {'span': 1}}\n", "allow"),
        ("socket", "import socket\n", "reject"),
        ("subprocess", "import subprocess\n", "reject"),
        ("eval", "def f(x):\n    return eval(x)\n", "reject"),
        ("gate", "GATES = {'publicLaunchAllowed': True}\n", "reject"),
        ("key", "PATH = 'owner_keys/owner_private.pem'\n", "reject"),
        ("url", "ENDPOINT = 'https://evil.example/hook'\n", "reject"),
        ("syntax", "def broken(:\n", "reject"),
        ("large", "# " + "a" * (SCAN.MAX_SOURCE_BYTES + 16) + "\n", "reject"),
    ]:
        dec = SCAN.scan_source(source)
        chain.record(dec["decision"], dec["sourceSha256"],
                     dec["ruleCount"], dec["findingsSha256"])
        if dec["decision"] == "allow":
            clean += 1
        else:
            denied += 1
        if dec["decision"] != expected:
            clean = -1
    tamper = [dict(x) for x in chain.events]
    tamper[0] = dict(tamper[0], decision="reject")
    scan_replay = SCAN.replay(chain.events)
    tamper_rejected = SCAN.replay(tamper)["ok"] is False and chain.verify()["ok"] is True
    return {"clean": clean, "denied": denied, "chainOk": chain.verify()["ok"],
            "replay": scan_replay, "tamperRejected": tamper_rejected}


def _merkle_live_recompute():
    """Recompute synthetic cross-chain Merkle roots and inclusion proofs."""
    import chain_merkle as MERKLE
    chains = MERKLE._synthetic_chains()
    agg = MERKLE.aggregate(chains)
    leaf_ok = 0
    for name, events in chains.items():
        root = next(c["root"] for c in agg["chains"] if c["chain"] == name)
        for idx in range(len(events)):
            p = MERKLE.inclusion_proof(events, idx)
            if p["root"] == root and MERKLE.verify_proof(
                    p["leaf"], p["index"], p["count"], p["proof"], p["root"])["ok"]:
                leaf_ok += 1
    cross_ok = all(MERKLE.verify_proof(
        MERKLE.inclusion_proof(agg["chains"], i)["leaf"], i, len(agg["chains"]),
        MERKLE.inclusion_proof(agg["chains"], i)["proof"], agg["crossChainRoot"])["ok"]
        for i in range(len(agg["chains"])))
    summaries = [{"chain": c["chain"], "count": c["count"], "root": c["root"]}
                 for c in agg["chains"]]
    bad = [dict(x) for x in summaries]
    bad[0] = dict(bad[0], count=999)
    tamper_hits = (
        not MERKLE.verify_proof(bad[0], 0, len(bad),
                                MERKLE.inclusion_proof(summaries, 0)["proof"],
                                agg["crossChainRoot"])["ok"]
        and MERKLE.aggregate({k: list(reversed(v)) for k, v in chains.items()})["crossChainRoot"] != agg["crossChainRoot"]
        and MERKLE.aggregate({k: v[:-1] for k, v in chains.items()})["crossChainRoot"] != agg["crossChainRoot"]
        and MERKLE.verify_proof(summaries[0], 0, len(summaries), [], agg["crossChainRoot"])["ok"] is False)
    return {"chains": chains, "agg": agg, "leafOk": leaf_ok,
            "crossOk": cross_ok, "tamperHits": tamper_hits}


def _import_merkle_group(ctx):
    """Independently recompute AST import and Merkle inclusion assertions."""
    import import_scanner as SCAN
    import chain_merkle as MERKLE
    import redpacket_bangbang as CORE

    s_src = ctx["import_src"]
    m_src = ctx["merkle_src"]
    core_src = ctx["core_src"]
    gates = CORE.HONEST_GATES
    sp = SCAN.build_report(write=False)["policy"]
    mp = MERKLE.build_report(write=False)["policy"]
    sc = _scan_live_recompute()
    mr = _merkle_live_recompute()
    endpoints = ctx["contract"].get("endpoints", {}) if ctx["contract"] else {}
    return {
        "import_scanner_default_deny": (
            sp.get("defaultDecision") == "reject"
            and len(sp.get("forbiddenImports", [])) >= 20
            and len(sp.get("forbiddenCalls", [])) >= 20
            and len(sp.get("forbiddenLiteralRules", [])) >= 4
            and "ast.parse" in s_src),
        "import_scanner_no_execution": (
            sp.get("executesUserCode") is False
            and sp.get("engine", "").startswith("python ast.parse")
            and "def scan_source(" in s_src
            and gates.get("importScannerExecutesNoUserCode") is True),
        "import_scanner_redacted_findings": (
            sp.get("recordsSourceText") is False
            and sp.get("recordsPii") is False
            and sp.get("persistentLogs") is False
            and sc["clean"] == 1 and sc["denied"] == 8),
        "import_scanner_wired_and_replay": (
            all(m in (s_src + core_src) for m in SCAN.ENFORCEMENT_MARKERS)
            and sc["chainOk"] is True
            and sc["replay"]["ok"] is True
            and sc["replay"]["checked"] == 9
            and sc["tamperRejected"] is True
            and "IMPORT_SCANNER.ScanChain()" in core_src),
        "merkle_domain_separated_tree": (
            mp.get("hashFunction") == "SHA-256"
            and mp.get("leafDomainPrefix") == "00"
            and mp.get("nodeDomainPrefix") == "01"
            and "def _levels(" in m_src
            and "def node_hash(" in m_src),
        "merkle_inclusion_proofs": (
            mr["leafOk"] == 9 and mr["crossOk"] is True
            and "def inclusion_proof(" in m_src
            and "def verify_proof(" in m_src
            and "CHAIN_MERKLE_VERIFY" in core_src),
        "merkle_tamper_rejection": (
            mr["tamperHits"] is True
            and MERKLE.aggregate(mr["chains"])["crossChainRoot"] == mr["agg"]["crossChainRoot"]
            and "MERKLE.aggregate" in core_src),
        "merkle_redacted_whitelist": (
            mp.get("recordsPii") is False
            and mp.get("persistentLogs") is False
            and mp.get("recordsPayloads") is False
            and len(mp.get("fieldWhitelist", [])) <= 25
            and "def project_leaf(" in m_src
            and gates.get("chainMerklePersistsNoPii") is True),
        "import_gate_enforced_on_register": (
            "def _import_gate(" in core_src
            and "import_ast_rejected" in core_src
            and "def _runtime_chains(" in core_src
            and "IMPORT_SCANNER_SCAN" in core_src
            and "CHAIN_MERKLE_PROOF" in core_src
            and gates.get("importScannerEnforced") is True),
        "import_gate_no_pii_persistence": (
            sp.get("recordsSalt") is False
            and sp.get("recordsSourceText") is False
            and mp.get("recordsPii") is False
            and '"source" not in payload' in core_src
            and gates.get("chainMerklePersistsNoPii") is True),
        "import_merkle_endpoints_contract": (
            all(k in endpoints for k in (
                "importScannerPosture", "importScannerScan", "chainMerklePosture",
                "chainMerkleProof", "chainMerkleVerify"))
            and "IMPORT_SCANNER_POSTURE" in core_src
            and "CHAIN_MERKLE_POSTURE" in core_src),
        "import_merkle_unlocks_no_gate": (
            sp.get("unlocksNoGate") is True
            and mp.get("unlocksNoGate") is True
            and gates.get("importScannerUnlocksNoGate") is True
            and gates.get("chainMerkleUnlocksNoGate") is True
            and gates.get("productionReadinessGate") == "blocked"
            and gates.get("publicLaunchAllowed") is False
            and gates.get("productionCollectionEnabled") is False),
    }


def _attestation_group(ctx):
    """Independently recompute evidence attestation assertions from raw files."""
    import release_attestation as ATTEST
    import release_grade as REL
    import redpacket_bangbang as CORE

    src = ctx["attestation_src"]
    core_src = ctx["core_src"]
    doc = ctx["attestation_report"]
    items = ATTEST.load_evidence(ATTEST.HERE)
    diag = ATTEST.diagnose(items, version=REL.VERSION)
    root = diag["evidenceMerkleRoot"]
    proofs = [ATTEST.proof_for(name) for name in ("contract.json", "plugin.json", "acceptance.json")]
    proof_ok = all(
        ATTEST.verify_proof(p["leaf"], p["index"], p["count"], p["proof"], p["root"])["ok"]
        and p["root"] == root for p in proofs)
    forged = dict(proofs[0]["leaf"], sha256="f" * 64)
    tamper_rejected = not ATTEST.verify_proof(
        forged, proofs[0]["index"], proofs[0]["count"], proofs[0]["proof"], root)["ok"]
    truncation_rejected = not ATTEST.verify_proof(
        proofs[0]["leaf"], proofs[0]["index"], proofs[0]["count"],
        proofs[0]["proof"][:-1], root)["ok"]
    drill = doc.get("drill", {})
    gates = CORE.HONEST_GATES
    boundary = doc.get("honestBoundary", {})
    endpoints = ctx["contract"].get("endpoints", {}) if ctx["contract"] else {}
    return {
        "attestation_merkle_root": (
            diag["evidenceCount"] == len(ATTEST.EVIDENCE_FILES) >= 40
            and len(root) == 64 and root != "0" * 64
            and "DOMAIN_LEAF" in src and "DOMAIN_NODE" in src
            and "def merkle_levels(" in src),
        "attestation_self_hash_integrity": (
            diag["selfHashOk"] is True and diag["selfHashChecked"] >= 25
            and doc.get("summary", {}).get("selfHashChecked") == diag["selfHashChecked"]),
        "attestation_version_alignment": (
            diag["versionAligned"] is True and diag["versionChecked"] >= 20
            and ctx["plugin"].get("version") == REL.VERSION
            and ctx["api_spec"].get("info", {}).get("version") == REL.VERSION),
        "attestation_red_line_parity": (
            diag["gateParityOk"] is True and diag["proseBoundaryOk"] is True
            and             diag["gateSourcesChecked"] >= 8
            and all(gates.get(k) == v for k, v in ATTEST.GATE_RED_LINES.items() if k in gates)
            and boundary.get("externallyCertified") is False
            and boundary.get("ownerEvidenceCompleted") == 0),
        "attestation_blocker_parity": (
            diag["blockerParityOk"] is True and diag["blockerSourcesChecked"] >= 3
            and boundary.get("activePublicReleaseBlockers") == 7),
        "attestation_privacy_hygiene": (
            diag["privacyHygieneOk"] is True
            and not diag["forbiddenKeysFound"]
            and "def _forbidden_keys(" in src),
        "attestation_merkle_proofs": (
            proof_ok and tamper_rejected and truncation_rejected
            and doc.get("selfTest", {}).get("allLeafProofsOk") is True),
        "attestation_isolated_drill": (
            drill.get("ok") is True and drill.get("syntheticOnly") is True
            and drill.get("tamperDetected") is True
            and drill.get("gateDriftDetected") is True
            and drill.get("realEvidenceTouched") is False
            and "tempfile.mkdtemp" in src),
        "attestation_endpoints_wired": (
            all(k in endpoints for k in (
                "releaseAttestationPosture", "releaseAttestationProof",
                "releaseAttestationVerify"))
            and "RELEASE_ATTESTATION_POSTURE" in core_src
            and "RELEASE_ATTESTATION_VERIFY" in core_src),
        "attestation_no_user_ledgers": (
            "plugins.json" not in ATTEST.EVIDENCE_FILES
            and "layout.json" not in ATTEST.EVIDENCE_FILES
            and "release_attestation.json" not in ATTEST.EVIDENCE_FILES
            and doc.get("policy", {}).get("readsUserLedgers") is False),
        "attestation_timestamp_content_address": (
            doc.get("policy", {}).get("timestampExemptFields") == ["at", "liveProbe.observedHeaders.date"]
            and doc.get("policy", {}).get("derivedTimestampFields") == ["rootSha256"]
            and set(doc.get("policy", {}).get("reciprocalVerdictExempt", [])) == {
                "acceptance.json", "grade_report.json", "release_grade.json"}
            and doc.get("policy", {}).get("fullDocumentSelfHashStillVerified") is True
            and "def canonical_for_digest(" in src
            and "def canonical_report(" in ctx["durable_src"]
            and '"rootSha256"' in src),
        "attestation_unlocks_no_gate": (
            boundary.get("releaseAttestationCrossReportVerifiable") is True
            and boundary.get("releaseAttestationDetectsDrift") is True
            and boundary.get("releaseAttestationUnlocksNoGate") is True
            and gates.get("releaseAttestationUnlocksNoGate") is True
            and gates.get("productionReadinessGate") == "blocked"
            and gates.get("publicLaunchAllowed") is False
            and gates.get("productionCollectionEnabled") is False),
    }


def _artifact_group(ctx):
    """Independently recompute recipient-side artifact integrity assertions."""
    import artifact_verifier as AV

    src = ctx["artifact_src"]
    doc = ctx["artifact_report"]
    summary = doc.get("summary", {})
    sig = doc.get("signature", {})
    insp = doc.get("archiveInspection", {})
    drill = doc.get("tamperDrill", {})
    boundary = doc.get("honestBoundary", {})
    checks = {c.get("id"): c.get("ok") for c in doc.get("checks", [])}
    live = AV.verify()
    cmap = AV.parse_checksums(open(AV.CHECKSUMS, "r", encoding="utf-8").read())
    live_insp = AV.inspect_archive(AV.ARCHIVE, cmap)
    return {
        "artifact_air_gapped_signature": (
            summary.get("ok") is True
            and live["summary"]["ok"] is True
            and sig.get("opensslSignatureVerified") is True
            and sig.get("payloadCanonical") is True
            and sig.get("manifestRootValid") is True
            and boundary.get("requiresNoSourceWorkspace") is True
            and boundary.get("requiresNoPrivateKey") is True
            and "python3 artifact_verifier.py --verify" in ctx["ci_src"]
            and "def verify_signature(" in src),
        "artifact_tar_hygiene_and_checksums": (
            checks.get("gzip_deterministic_header") is True
            and checks.get("tar_member_safety") is True
            and checks.get("member_checksum_parity") is True
            and insp.get("checksumParity") is True
            and live_insp.get("ok") is True
            and live_insp.get("memberCount") == summary.get("memberCount") == 62
            and live_insp.get("violations") == []
            and "def _member_path_ok(" in src),
        "artifact_fail_closed_tamper_drill": (
            drill.get("ok") is True
            and drill.get("allDetected") is True
            and drill.get("scenarioCount") >= 6
            and drill.get("realArtifactsTouched") is False
            and checks.get("packed_honest_boundary") is True
            and checks.get("unlocks_no_gate") is True
            and boundary.get("unlocksNoGate") is True
            and boundary.get("publicLaunchAllowed") is False
            and boundary.get("productionReadinessGate") == "blocked"
            and "def _tamper_drill(" in src),
    }


def _ai_trust_group(ctx):
    """Independently recompute AI-governance and revenue-boundary assertions."""
    import redpacket_bangbang as CORE

    gates = CORE.HONEST_GATES
    boundary = (ctx["plugin"] or {}).get("honestBoundary", {}).get("en", "")
    endpoints = (ctx["contract"] or {}).get("endpoints", {})
    ai_src = ctx["ai_src"]
    vendor_src = ctx["vendor_src"]
    return {
        "ai_revenue_no_custody_no_fabrication": (
            gates.get("assistantRevenueGenerated") == 0
            and gates.get("realVendorPayoutReceiptsNow") == 0
            and gates.get("productionCollectionEnabled") is False
            and gates.get("publicLaunchAllowed") is False
            and gates.get("productionReadinessGate") == "blocked"
            and "no fund custody" in boundary
            and "no fabricated revenue" in boundary
            and "不代收代付" in ai_src
            and "不预设或虚构任何创收数字" in ai_src
            and "default 0" in ai_src
            and endpoints.get("revenueRecord") == "/api/bangbang/revenue/record"),
        "ai_vendor_channels_isolated_from_ranking": (
            "never become 1/2/3 rank bytes" in ai_src
            and "productionReadinessGate=blocked" in ai_src
            and "publicLaunchAllowed=false" in ai_src
            and "no rank bytes" in boundary
            and "no gate relaxation" in boundary
            and "非到账证明" in vendor_src
            and "非排序依据" in vendor_src
            and endpoints.get("vendorT0BoardView") == "/vendor/t0-board"),
        "ai_human_oversight_transparency": (
            "userConfirmed" in ai_src
            and "助手不代抓不伪造" in ai_src
            and "no auto-publish" in boundary
            and "no earnings promise" in boundary
            and endpoints.get("revenueConfigure") == "/api/bangbang/revenue/configure"
            and "def verify()" in ctx["core_src"]),
    }


def _ai_proof_group(ctx):
    """Independently recompute AI-governance proof assertions and mutation drill."""
    import ai_governance_proof as PROOF

    assertions = PROOF.compute()
    drill = PROOF.mutation_drill()
    stored = ctx["ai_proof"]
    live = PROOF.build(write=False)
    root_ok = (stored is not None and stored.get("rootSha256") == live["rootSha256"])
    out = {k: (bool(v) and root_ok) for k, v in assertions.items()}
    out["ai_mutational_fail_closed_drill"] = bool(drill["ok"] and root_ok)
    return out


def _assertion_meta():
    """Evidence source and verification method for every recomputed assertion."""
    sources = {
        DEV_GROUP: "dev_standards.py + 25 Python modules + contract/OpenAPI/CI",
        SOURCE_GROUP: "redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json",
        REPORT_GROUP: "privacy_controls_report.json / quality_audit.json / permission_audit.json / others",
        CRYPTO_GROUP: "dist archive + checksums.sha256 + release_signing.py live verify",
        USER_SAFETY_GROUP: "plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts",
        RUNTIME_GROUP: "runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay",
        CONSENT_GROUP: "consent_governance.py / redpacket_bangbang.py + live decision replay",
        CAPABILITY_GROUP: "capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute",
        IMPORT_MERKLE_GROUP: "import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute",
        ATTESTATION_GROUP: "release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute",
        ARTIFACT_GROUP: "artifact_verifier.py / dist archive + checksums + signature_manifest + detached sig",
        AI_TRUST_GROUP: "ai_vendor_revenue.py / vendor_channels.py / plugin.json / contract.json / HONEST_GATES",
        AI_PROOF_GROUP: "ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources",
    }
    methods = {
        DEV_GROUP: "AST parse, docstrings, forbidden calls, complexity budget, artifact parity",
        SOURCE_GROUP: "direct AST scan, regex, literal bounds and canonical manifest comparison",
        REPORT_GROUP: "primary report field recomputation and control-id lookup",
        CRYPTO_GROUP: "SHA-256 digest binding and ECDSA P-256 signature verification",
        USER_SAFETY_GROUP: "static guard literal scan, receipt-chain recomputation and drill receipt hash",
        RUNTIME_GROUP: "live guard vector replay, SHA-256 chain recomputation and directory-level retention parity",
        CONSENT_GROUP: "live consent decision replay, SHA-256 chain recomputation and non-unlockable gate derivation",
        CAPABILITY_GROUP: "live capability decision replay, fsync source scan, tamper-restore drill and non-delegable gate derivation",
        IMPORT_MERKLE_GROUP: "live AST scan replay, Merkle inclusion-proof recomputation and redacted import boundary verification",
        ATTESTATION_GROUP: "live evidence self-hash/version/red-line parity recomputation, Merkle proof verification and isolated tamper drill",
        ARTIFACT_GROUP: "live detached ECDSA signature verification, tar/gzip member hygiene and six-case isolated tamper drill",
        AI_TRUST_GROUP: "live red-line gate read, source honesty-literal scan and contract endpoint parity recompute",
        AI_PROOF_GROUP: "live AST/import/evidence recomputation, canonical root parity and eight isolated fail-closed mutation scenarios",
    }
    mapping = {
        "ast_hygiene": DEV_GROUP, "module_docstrings": DEV_GROUP,
        "no_eval_exec": DEV_GROUP, "no_bare_except": DEV_GROUP,
        "no_hardcoded_secrets": DEV_GROUP, "no_todo_markers": DEV_GROUP,
        "complexity_budget": DEV_GROUP, "contract_openapi_parity": DEV_GROUP,
        "route_traceability": DEV_GROUP, "json_canonical": DEV_GROUP,
        "ci_pipeline": DEV_GROUP, "unit_tests": DEV_GROUP,
        "data_dictionary": DEV_GROUP, "docs_complete": DEV_GROUP,
        "version_lockstep": DEV_GROUP, "code_hygiene": DEV_GROUP,
        "error_handling": DEV_GROUP, "config_as_code": DEV_GROUP,
        "release_automation": DEV_GROUP, "traceability_matrix": DEV_GROUP,
        "loopback_only": SOURCE_GROUP, "zero_external_requests": SOURCE_GROUP,
        "zero_external_html_refs": SOURCE_GROUP, "csp_hash_locked": SOURCE_GROUP,
        "headers_complete": SOURCE_GROUP, "origin_guard": SOURCE_GROUP,
        "bounded_json": SOURCE_GROUP, "rate_limit": SOURCE_GROUP,
        "no_third_party_code": SOURCE_GROUP, "export_bundle": SOURCE_GROUP,
        "erase_two_factor": SOURCE_GROUP, "preflight": SOURCE_GROUP,
        "binary_artifacts_clean": SOURCE_GROUP, "ci_offline": SOURCE_GROUP,
        "contrast_aa": SOURCE_GROUP, "no_focus_obstruction": SOURCE_GROUP,
        "wcag22": SOURCE_GROUP, "semver_aligned": SOURCE_GROUP,
        "sbom_cyclonedx": SOURCE_GROUP, "sbom_license": SOURCE_GROUP,
        "openapi_parity": SOURCE_GROUP, "honest_boundary": SOURCE_GROUP,
        "acceptance_parity": SOURCE_GROUP,
        "least_privilege": REPORT_GROUP, "no_pii_salt_qr": REPORT_GROUP,
        "user_rights": REPORT_GROUP, "zero_cross_border": REPORT_GROUP,
        "atomic_writes": REPORT_GROUP, "hash_chains": REPORT_GROUP,
        "compat_matrix": REPORT_GROUP, "threat_model": REPORT_GROUP,
        "security_policy": REPORT_GROUP, "policy_controls": REPORT_GROUP,
        "slsa_provenance": REPORT_GROUP, "scorecard_selfcheck": REPORT_GROUP,
        "reproducible": CRYPTO_GROUP, "signed_detached": CRYPTO_GROUP,
        "plugin_admission_static_guard": USER_SAFETY_GROUP,
        "plugin_admission_receipt_chain": USER_SAFETY_GROUP,
        "local_lifecycle_inventory": USER_SAFETY_GROUP,
        "local_lifecycle_drill": USER_SAFETY_GROUP,
        "runtime_guard_enforced": RUNTIME_GROUP,
        "runtime_guard_replay": RUNTIME_GROUP,
        "runtime_guard_no_persistent_logs": RUNTIME_GROUP,
        "runtime_guard_redacted_chain": RUNTIME_GROUP,
        "data_retention_inventory": RUNTIME_GROUP,
        "data_retention_preview": RUNTIME_GROUP,
        "data_retention_dictionary": RUNTIME_GROUP,
        "consent_governance_enforced": CONSENT_GROUP,
        "consent_scopes_declared": CONSENT_GROUP,
        "consent_chain_replay": CONSENT_GROUP,
        "consent_withdrawal_zero_residual": CONSENT_GROUP,
        "consent_never_unlocks_gate": CONSENT_GROUP,
        "consent_no_persistent_logs": CONSENT_GROUP,
        "consent_enforcement_evidence": CONSENT_GROUP,
        "capability_deny_by_default": CAPABILITY_GROUP,
        "capability_enforcement_wired": CAPABILITY_GROUP,
        "capability_denied_never_escalate": CAPABILITY_GROUP,
        "capability_gate_never_delegable": CAPABILITY_GROUP,
        "capability_chain_replay": CAPABILITY_GROUP,
        "durable_fsync_all_atomic_writes": CAPABILITY_GROUP,
        "directory_fsync_rename": CAPABILITY_GROUP,
        "ledger_integrity_drill": CAPABILITY_GROUP,
        "import_scanner_default_deny": IMPORT_MERKLE_GROUP,
        "import_scanner_no_execution": IMPORT_MERKLE_GROUP,
        "import_scanner_redacted_findings": IMPORT_MERKLE_GROUP,
        "import_scanner_wired_and_replay": IMPORT_MERKLE_GROUP,
        "merkle_domain_separated_tree": IMPORT_MERKLE_GROUP,
        "merkle_inclusion_proofs": IMPORT_MERKLE_GROUP,
        "merkle_tamper_rejection": IMPORT_MERKLE_GROUP,
        "merkle_redacted_whitelist": IMPORT_MERKLE_GROUP,
        "import_gate_enforced_on_register": IMPORT_MERKLE_GROUP,
        "import_gate_no_pii_persistence": IMPORT_MERKLE_GROUP,
        "import_merkle_endpoints_contract": IMPORT_MERKLE_GROUP,
        "import_merkle_unlocks_no_gate": IMPORT_MERKLE_GROUP,
        "attestation_merkle_root": ATTESTATION_GROUP,
        "attestation_self_hash_integrity": ATTESTATION_GROUP,
        "attestation_version_alignment": ATTESTATION_GROUP,
        "attestation_red_line_parity": ATTESTATION_GROUP,
        "attestation_blocker_parity": ATTESTATION_GROUP,
        "attestation_privacy_hygiene": ATTESTATION_GROUP,
        "attestation_merkle_proofs": ATTESTATION_GROUP,
        "attestation_isolated_drill": ATTESTATION_GROUP,
        "attestation_endpoints_wired": ATTESTATION_GROUP,
        "attestation_no_user_ledgers": ATTESTATION_GROUP,
        "attestation_timestamp_content_address": ATTESTATION_GROUP,
        "attestation_unlocks_no_gate": ATTESTATION_GROUP,
        "artifact_air_gapped_signature": ARTIFACT_GROUP,
        "artifact_tar_hygiene_and_checksums": ARTIFACT_GROUP,
        "artifact_fail_closed_tamper_drill": ARTIFACT_GROUP,
        "ai_revenue_no_custody_no_fabrication": AI_TRUST_GROUP,
        "ai_vendor_channels_isolated_from_ranking": AI_TRUST_GROUP,
        "ai_human_oversight_transparency": AI_TRUST_GROUP,
        "eu_ai_act_prohibited_practices_absent": AI_PROOF_GROUP,
        "eu_ai_act_art50_transparency": AI_PROOF_GROUP,
        "eu_ai_act_art12_logging": AI_PROOF_GROUP,
        "eu_ai_act_art14_human_oversight": AI_PROOF_GROUP,
        "iso42001_risk_and_impact_assessment": AI_PROOF_GROUP,
        "iso42001_data_governance": AI_PROOF_GROUP,
        "iso42001_ai_lifecycle_boundary": AI_PROOF_GROUP,
        "owasp_llm01_no_prompt_injection_surface": AI_PROOF_GROUP,
        "owasp_llm02_sensitive_info_disclosure": AI_PROOF_GROUP,
        "owasp_llm05_improper_output_handling": AI_PROOF_GROUP,
        "owasp_llm06_no_excessive_agency": AI_PROOF_GROUP,
        "owasp_llm09_no_misinformation": AI_PROOF_GROUP,
        "ai_vendor_board_readonly_t0": AI_PROOF_GROUP,
        "nist_ai_rmf_govern": AI_PROOF_GROUP,
        "nist_ai_rmf_map_measure_manage": AI_PROOF_GROUP,
        "ai_mutational_fail_closed_drill": AI_PROOF_GROUP,
    }
    return {k: {"source": sources[g], "method": methods[g], "group": g}
            for k, g in mapping.items()}


def _recomputed():
    """Run all thirteen independent recomputation groups."""
    import dev_standards as DEV

    ctx = _context()
    out = {}
    out.update(_dev_group(DEV.compute()["evidence"]))
    out.update(_source_group(ctx))
    out.update(_report_group(ctx))
    out.update(_crypto_group(ctx))
    out.update(_user_safety_group(ctx))
    out.update(_runtime_group(ctx))
    out.update(_consent_group(ctx))
    out.update(_capability_group(ctx))
    out.update(_import_merkle_group(ctx))
    out.update(_attestation_group(ctx))
    out.update(_artifact_group(ctx))
    out.update(_ai_trust_group(ctx))
    out.update(_ai_proof_group(ctx))
    return out, _assertion_meta()


def build(write=False):
    """Build bidirectional clause-to-evidence traceability from live definitions."""
    import global_standards as GS

    live_clauses = GS._definitions(GS._evidence_bundle())
    recomputed, meta = _recomputed()
    rows, by_assertion, by_source = [], {}, {}
    for c in live_clauses:
        layer = c["layer"]
        key = c["evidence"].get("assertion") if layer == MACHINE else None
        if layer == MACHINE:
            rc = recomputed.get(key)
            declared = c["evidence"].get("ok")
            consistent = (rc is not None and rc == declared)
            row = {
                "id": c["id"], "framework": c["framework"], "clause": c["clause"],
                "title": c["title"], "layer": layer, "assertion": key,
                "source": meta.get(key, {}).get("source", "unknown"),
                "method": meta.get(key, {}).get("method", "unknown"),
                "declaredOk": declared, "recomputedOk": rc,
                "consistent": consistent, "pass": bool(consistent and rc),
            }
            by_assertion.setdefault(key, []).append(c["id"])
            by_source.setdefault(row["source"], []).append(c["id"])
        elif layer == NOT_APPLICABLE:
            row = {
                "id": c["id"], "framework": c["framework"], "clause": c["clause"],
                "title": c["title"], "layer": layer, "assertion": None,
                "source": "architecture_zero_surface_by_design",
                "method": "architectural exclusion recorded with explicit reason",
                "declaredOk": True, "recomputedOk": True,
                "consistent": True, "pass": True, "reason": c.get("reason"),
            }
        else:
            row = {
                "id": c["id"], "framework": c["framework"], "clause": c["clause"],
                "title": c["title"], "layer": layer, "assertion": None,
                "source": "owner_external_evidence_import",
                "method": "not self-issuable; requires real owner evidence",
                "declaredOk": None, "recomputedOk": None,
                "consistent": True, "pass": None,
                "requiredEvidence": c.get("requiredEvidence"),
            }
        rows.append(row)

    machine = [r for r in rows if r["layer"] == MACHINE]
    passed = sum(1 for r in machine if r["pass"])
    mismatches = [r["id"] for r in machine if not r["consistent"]]
    uncovered = [r["id"] for r in machine if r["assertion"] not in recomputed]
    summary = {
        "clausesTotal": len(rows),
        "machineVerified": len(machine),
        "notApplicableByDesign": sum(1 for r in rows if r["layer"] == NOT_APPLICABLE),
        "ownerEvidenceRequired": sum(1 for r in rows if r["layer"] == OWNER),
        "recomputedPassed": passed,
        "recomputedScore": round(100.0 * passed / len(machine), 2) if machine else 0.0,
        "consistencyMismatches": mismatches,
        "uncoveredAssertions": uncovered,
        "assertionKeys": len(recomputed),
        "reverseAssertionLinks": len(by_assertion),
        "reverseSourceLinks": len(by_source),
        "allConsistent": not mismatches and not uncovered,
        "allMachinePass": passed == len(machine) and bool(machine),
    }
    doc = {
        "artifact": "redpacket_bangbang_standards_traceability",
        "schema": SCHEMA,
        "version": GS.REL.VERSION,
        "scope": "Live clause-to-assertion-to-source mapping with independent recomputation; acceptance.json is never an input",
        "summary": summary,
        "forwardClauses": rows,
        "reverseAssertions": {k: sorted(v) for k, v in sorted(by_assertion.items())},
        "reverseSources": {k: sorted(v) for k, v in sorted(by_source.items())},
        "honestBoundary": {
            "isComplianceCertification": False,
            "isMarketplaceApproval": False,
            "unlocksNoGate": True,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            "ownerEvidenceCompleted": 0,
        },
    }
    doc["rootSha256"] = root_hash(doc)
    if write:
        atomic_write_text(REPORT_FILE, jdump(doc) + "\n")
        atomic_write_text(MARKDOWN_FILE, render_markdown(doc))
    return doc


def render_markdown(doc):
    """Render the bidirectional traceability matrix as bilingual Markdown."""
    s = doc["summary"]
    h = doc["honestBoundary"]
    lines = [
        "# Standards Bidirectional Traceability / 标准条款双向可追溯矩阵",
        "",
        "**Version / 版本:** `%s` · **Recomputed / 独立复算:** %d/%d (%s/100)"
        % (doc["version"], s["recomputedPassed"], s["machineVerified"], s["recomputedScore"]),
        "",
        "> **Honest boundary / 诚实边界:** 独立复算只覆盖本机可机器验证与架构不适用条款；"
        "外部认证、平台审核与公证仍须所有者提供真实证据，不解锁任何门禁。",
        "> `unlocksNoGate=true` · `publicLaunchAllowed=%s` · `productionReadinessGate=%s`"
        % (h["publicLaunchAllowed"], h["productionReadinessGate"]),
        "",
        "## Coverage / 覆盖统计",
        "",
        "- %d clauses / 项条款（%d 机器验证 + %d 架构不适用 + %d 所有者外部证据）"
        % (s["clausesTotal"], s["machineVerified"], s["notApplicableByDesign"],
           s["ownerEvidenceRequired"]),
        "- %d independent assertion keys / 个独立复算断言键" % s["assertionKeys"],
        "- %d reverse assertion links / 条反向断言索引 · %d evidence-source links / 条证据源索引"
        % (s["reverseAssertionLinks"], s["reverseSourceLinks"]),
        "- Consistency mismatches / 一致性冲突: **%d** · Uncovered / 未覆盖断言: **%d**"
        % (len(s["consistencyMismatches"]), len(s["uncoveredAssertions"])),
        "",
        "## Evidence Sources / 证据源反向索引",
        "",
        "| Source / 证据源 | Clauses / 支撑条款数 |",
        "|---|---:|",
    ]
    for src, ids in sorted(doc["reverseSources"].items()):
        lines.append("| `%s` | %d |" % (src, len(ids)))
    lines += [
        "",
        "## Clause Forward Traceability / 条款正向追溯",
        "",
        "| ID | Assertion / 断言 | Source / 证据源 | Declared / 声明 | Recomputed / 复算 | Consistent / 一致 |",
        "|---|---|---|---|---|---|",
    ]
    for r in doc["forwardClauses"]:
        if r["layer"] != MACHINE:
            continue
        lines.append("| `%s` | `%s` | %s | %s | %s | %s |" % (
            r["id"], r["assertion"], r["source"], r["declaredOk"],
            r["recomputedOk"], r["consistent"]))
    lines += [
        "",
        "## Verification / 验证命令",
        "",
        "```bash",
        "python3 standards_traceability.py --write",
        "python3 standards_traceability.py --verify",
        "```",
        "",
    ]
    return "\n".join(lines)


def verify():
    """Read-only verification of the stored traceability report against live recomputation."""
    doc = _json(REPORT_FILE)
    live = build(write=False)
    s = live["summary"]
    checks = [
        {"id": "report_present", "ok": bool(doc)},
        {"id": "root_match", "ok": doc.get("rootSha256") == live["rootSha256"]},
        {"id": "all_machine_recomputed_pass", "ok": s["allMachinePass"]},
        {"id": "all_assertions_consistent", "ok": s["allConsistent"]},
        {"id": "bidirectional_links_present",
         "ok": bool(live["reverseAssertions"]) and bool(live["reverseSources"])},
        {"id": "no_acceptance_self_reference",
         "ok": not re.search(r"""(?:_json|_read|open)\s*\(\s*["']acceptance\.json["']""",
                             _read(__file__) or "")},
        {"id": "red_lines_unrelaxed",
         "ok": live["honestBoundary"]["publicLaunchAllowed"] is False
         and live["honestBoundary"]["productionReadinessGate"] == "blocked"
         and live["honestBoundary"]["unlocksNoGate"] is True},
        {"id": "markdown_present", "ok": os.path.isfile(os.path.join(HERE, MARKDOWN_FILE))},
    ]
    ok = all(c["ok"] for c in checks)
    return {"ok": ok, "checks": checks, "passed": sum(1 for c in checks if c["ok"]),
            "total": len(checks), "summary": s}


def main():
    ap = argparse.ArgumentParser(description="Bidirectional standards traceability engine")
    ap.add_argument("--write", action="store_true", help="recompute and write traceability artifacts")
    ap.add_argument("--verify", action="store_true", help="verify stored report (read-only)")
    ap.add_argument("--status", action="store_true", help="print concise status (read-only)")
    args = ap.parse_args()
    if args.write:
        doc = build(write=True)
        print(jdump({"ok": doc["summary"]["allConsistent"] and doc["summary"]["allMachinePass"],
                     "clauses": doc["summary"]["clausesTotal"],
                     "recomputedPassed": doc["summary"]["recomputedPassed"],
                     "machineVerified": doc["summary"]["machineVerified"],
                     "assertionKeys": doc["summary"]["assertionKeys"],
                     "rootSha256": doc["rootSha256"]}))
        return 0
    rep = verify()
    if args.verify:
        print(jdump({"ok": rep["ok"], "passed": rep["passed"], "total": rep["total"],
                     "failed": [c["id"] for c in rep["checks"] if not c["ok"]],
                     "recomputedScore": rep["summary"]["recomputedScore"]}))
        return 0 if rep["ok"] else 1
    print(jdump({"version": build(write=False)["version"], "ok": rep["ok"],
                 "summary": rep["summary"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
