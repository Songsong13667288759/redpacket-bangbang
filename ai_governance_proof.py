#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Independent AI-governance & overseas-release transparency proof (v2.14.0-AI-PROOF).

Frameworks addressed (technical clauses only):
  * Regulation (EU) 2024/1689 (EU AI Act) -- Arts.5, 12, 14, 50
  * ISO/IEC 42001:2023 AI Management System -- risk, data & lifecycle clauses
  * OWASP Top 10 for LLM Applications 2025 -- LLM01/02/05/06/09
  * NIST AI RMF 1.0 -- GOVERN / MAP / MEASURE / MANAGE

Honest boundary
---------------
This plugin ships NO LLM runtime, NO model inference, NO autonomous agent,
NO prompt surface and NO fund custody. Every assertion below is recomputed
from live source, manifests, contracts and bottom-layer evidence reports,
plus an isolated mutation drill proving that the assertions fail closed when
their underlying invariant is violated. The drill never touches the real
workspace. All results are local technical evidence only: unlocksNoGate=true,
externallyCertified=false, publicLaunchAllowed=false,
productionReadinessGate=blocked, ownerEvidenceCompleted=0.

Zero external dependencies, deterministic canonical writes, no self-referencing
reports (never reads global_standards_matrix.json, standards_traceability.json,
release_attestation.json or local_lifecycle.json).
"""

import argparse
import ast
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import durable_io as D  # noqa: E402

SCHEMA = "redpacket-bangbang/ai-governance-proof/1"
REPORT_FILE = "ai_governance_proof.json"

# Loopback http.server / urllib.parse / local openssl subprocess are legitimate
# offline components; these are outbound network client modules only.
FORBIDDEN_EGRESS_IMPORTS = frozenset((
    "urllib.request", "urllib3", "http.client", "socket", "requests",
    "httpx", "aiohttp", "ftplib", "smtplib", "telnetlib", "xmlrpc.client",
    "websocket", "asyncio.open_connection",
))
FORBIDDEN_AI_RUNTIME_IMPORTS = frozenset((
    "openai", "anthropic", "google", "langchain", "llama_index", "transformers",
    "torch", "tensorflow", "onnxruntime", "ollama",
))
FORBIDDEN_EARNINGS_PROMISES = (
    "稳赚", "保底收益", "躺赚", "保证创收", "稳赚不赔", "guaranteed profit",
    "guaranteed revenue", "risk-free income",
)
PROMPT_SURFACE_MARKERS = (
    "system_prompt", "systemPrompt", "promptTemplate", "prompt_template",
    "llmInference", "llm_inference", "chat_completion", "chatCompletion",
)
READ_ONLY_VENDOR_PATH = "/vendor/t0-board"

BOTTOM_LAYER_FILES = (
    "redpacket_bangbang.py", "ai_vendor_revenue.py", "vendor_channels.py",
    "consent_governance.py", "three_leaderboards.py", "industry_top100.py",
    "dashboard.html", "README.md", "OWNER_RUNBOOK.md", "SECURITY.md",
    "contract.json", "plugin.json", "api_spec.json", "sbom.json",
    "threat_model.json", "quality_audit.json", "privacy_readiness.json",
    "privacy_controls_report.json", "data_retention.json",
    "runtime_guard.json", "consent_governance.json", "capability_sandbox.json",
    "chain_merkle.json", "import_scanner.json", "property_fuzz.json",
    ".github/workflows/verify.yml",
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    return hashlib.sha256(data).hexdigest()


def root_hash(doc):
    return sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}).encode("utf-8"))


def _read(name, root=HERE):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8")


def _json(name, root=HERE):
    txt = _read(name, root)
    if txt is None:
        return None
    try:
        return json.loads(txt)
    except (ValueError, TypeError):
        return None


def _gate_map(root=HERE):
    """Read HONEST_GATES as a literal AST dict, fully scoped to `root`."""
    src = _read("redpacket_bangbang.py", root) or ""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "HONEST_GATES":
                    try:
                        val = ast.literal_eval(node.value)
                        return val if isinstance(val, dict) else {}
                    except (ValueError, TypeError, SyntaxError):
                        return {}
    return {}


def _imports_of(src):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {"*syntax_error*"}
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
                names.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.add(node.module.split(".")[0])
    return names


def _shipped_py_sources(root=HERE):
    """Read deterministic, shipped Python modules (no caches/dist/hidden dirs)."""
    out = {}
    for entry in sorted(os.listdir(root)):
        if entry.startswith(".") or entry in ("__pycache__", "dist", "owner_keys"):
            continue
        path = os.path.join(root, entry)
        if os.path.isfile(path) and entry.endswith(".py"):
            out[entry] = _read(entry, root) or ""
    return out


def _honest_boundary_texts(root=HERE):
    items = []
    for name in ("contract.json", "plugin.json"):
        doc = _json(name, root) or {}
        hb = doc.get("honestBoundary", {})
        if isinstance(hb, dict):
            items.extend(str(hb.get(k, "")) for k in ("en", "zh"))
    for name in ("ai_vendor_revenue.py", "vendor_channels.py"):
        items.append(_read(name, root) or "")
    return "\n".join(items)


def _context(root):
    """Collect bottom-layer evidence scoped to `root` (no cross-report cycles)."""
    py_sources = _shipped_py_sources(root)
    all_imports = set()
    for src in py_sources.values():
        all_imports |= _imports_of(src)
    ai_src = _read("ai_vendor_revenue.py", root) or ""
    vendor_src = _read("vendor_channels.py", root) or ""
    contract = _json("contract.json", root) or {}
    sbom = _json("sbom.json", root) or {}
    privacy_ctrl = _json("privacy_controls_report.json", root) or {}
    ctrl_total = privacy_ctrl.get("controlsTotal")
    ctrl_ok = (privacy_ctrl.get("controlsPassed") == ctrl_total
               and ctrl_total is not None
               and privacy_ctrl.get("technicalControlsResolved") is True
               and all(c.get("ok") is True for c in privacy_ctrl.get("controls", [])))
    return {
        "root": root,
        "gates": _gate_map(root),
        "contract": contract,
        "plugin": _json("plugin.json", root) or {},
        "api_spec": _json("api_spec.json", root) or {},
        "sbom": sbom,
        "sbom_props": {p.get("name"): str(p.get("value"))
                       for p in sbom.get("properties", []) if isinstance(p, dict)},
        "endpoint_values": set(str(v) for v in contract.get("endpoints", {}).values()),
        "endpoints": contract.get("endpoints", {}),
        "threat": _json("threat_model.json", root) or {},
        "quality": _json("quality_audit.json", root) or {},
        "privacy_ready": _json("privacy_readiness.json", root) or {},
        "privacy_ctrl": privacy_ctrl,
        "ctrl_ok": ctrl_ok,
        "retention": _json("data_retention.json", root) or {},
        "runtime": _json("runtime_guard.json", root) or {},
        "consent": _json("consent_governance.json", root) or {},
        "capability": _json("capability_sandbox.json", root) or {},
        "merkle": _json("chain_merkle.json", root) or {},
        "import_rep": _json("import_scanner.json", root) or {},
        "fuzz": _json("property_fuzz.json", root) or {},
        "ci": _read(".github/workflows/verify.yml", root) or "",
        "ai_src": ai_src,
        "vendor_src": vendor_src,
        "consent_src": _read("consent_governance.py", root) or "",
        "core_src": _read("redpacket_bangbang.py", root) or "",
        "html": _read("dashboard.html", root) or "",
        "docs": "\n".join(_read(n, root) or ""
                          for n in ("README.md", "OWNER_RUNBOOK.md", "SECURITY.md")),
        "boundary": _honest_boundary_texts(root),
        "py_sources": py_sources,
        "all_imports": all_imports,
        "ai_imports": _imports_of(ai_src) | _imports_of(vendor_src),
    }


def _eu_ai_act(x):
    """EU AI Act Arts.5, 12, 14, 50 technical assertions."""
    g, q = x["gates"], x["quality"]
    return {
        "eu_ai_act_prohibited_practices_absent": (
            g.get("assistantRevenueGenerated") == 0
            and g.get("realVendorPayoutReceiptsNow") == 0
            and g.get("productionCollectionEnabled") is False
            and g.get("paymentCollectionDelegated") is False
            and g.get("publicLaunchAllowed") is False
            and g.get("productionReadinessGate") == "blocked"
            and g.get("externalRevenueActions") == 0
            and "不代收代付" in x["ai_src"]
        ),
        "eu_ai_act_art50_transparency": (
            "no fund custody" in x["boundary"]
            and "no fabricated revenue" in x["boundary"]
            and "no earnings promise" in x["boundary"]
            and "no rank bytes" in x["boundary"]
            and "不预设或虚构任何创收数字" in x["ai_src"]
            and "非到账证明" in x["vendor_src"]
            and "非排序依据" in x["vendor_src"]
            and "T0 只读快照" in x["vendor_src"]
            and "等待用户导入" in x["html"]
        ),
        "eu_ai_act_art12_logging": (
            x["runtime"].get("selfTest", {}).get("chain", {}).get("ok") is True
            and x["consent"].get("selfTest", {}).get("chain", {}).get("ok") is True
            and x["capability"].get("selfTest", {}).get("chain", {}).get("ok") is True
            and x["import_rep"].get("selfTest", {}).get("chainOk") is True
            and q.get("summary", {}).get("chainsIntact") == 11
            and q.get("summary", {}).get("chainsChecked") == 11
            and bool(x["merkle"].get("policy", {}).get("leafDomainPrefix"))
            and x["merkle"].get("policy", {}).get("recordsPii") is False
        ),
        "eu_ai_act_art14_human_oversight": (
            "def never_consentable_gates(" in x["consent_src"]
            and x["consent"].get("selfTest", {}).get("blockedGatesNeverConsentable") is True
            and "userConfirmed" in x["ai_src"]
            and "助手不代抓不伪造" in x["ai_src"]
            and "no auto-publish" in x["boundary"]
            and g.get("vendorAutoExternalPublish") is False
            and g.get("reserveLeaderboardsOwnerActivationOnly") is True
        ),
    }


def _iso42001(x):
    """ISO/IEC 42001 AI management system technical assertions."""
    g, q = x["gates"], x["quality"]
    return {
        "iso42001_risk_and_impact_assessment": (
            x["threat"].get("summary", {}).get("unmigatedHighLocal") is None
            and x["threat"].get("summary", {}).get("unmitigatedHighLocal") == 0
            and x["threat"].get("summary", {}).get("threats", 0) >= 20
            and x["threat"].get("summary", {}).get("mitigatedLocal", 0) >= 20
            and q.get("summary", {}).get("checksFailed") == 0
            and q.get("summary", {}).get("warningCount") == 0
        ),
        "iso42001_data_governance": (
            x["privacy_ready"].get("prepOnly") is True
            and x["retention"].get("lifecycleKeyMaterialExcluded") is True
            and x["ctrl_ok"]
            and g.get("plaintextPiiStored") is False
            and g.get("qrOriginalsStored") is False
            and g.get("saltUploaded") is False
        ),
        "iso42001_ai_lifecycle_boundary": (
            not (x["all_imports"] & FORBIDDEN_AI_RUNTIME_IMPORTS)
            and not (x["ai_imports"] & FORBIDDEN_EGRESS_IMPORTS)
            and not any("/api/ai/" in ep or "/model/infer" in ep
                        for ep in x["endpoint_values"])
            and g.get("thirdPartyCodeExecution") is False
            and x["sbom_props"].get("compiledBinaries") == "0"
        ),
    }


def _owasp_llm(x):
    """OWASP Top 10 for LLM Applications 2025 technical assertions."""
    g, q = x["gates"], x["quality"]
    hygiene = q.get("staticHygiene", {})
    return {
        "owasp_llm01_no_prompt_injection_surface": (
            not any(m in json.dumps(x["contract"], ensure_ascii=False)
                    for m in PROMPT_SURFACE_MARKERS)
            and not any(m in json.dumps(x["api_spec"], ensure_ascii=False)
                        for m in PROMPT_SURFACE_MARKERS)
            and not any(m in x["html"] for m in PROMPT_SURFACE_MARKERS)
            and "def parse_safe_json(" in x["core_src"]
        ),
        "owasp_llm02_sensitive_info_disclosure": (
            all(tok in x["ai_src"] for tok in ("salt", "qrImage", "plaintextPii", "bankAccount"))
            and all(tok in x["vendor_src"]
                    for tok in ("salt", "qrImage", "plaintextPii", "rankBytes"))
            and x["import_rep"].get("selfTest", {}).get("allDecisionsMatched") is True
            and g.get("vendorQrContainsPlaintextPii") is False
            and g.get("vendorQrContainsRankBytes") is False
        ),
        "owasp_llm05_improper_output_handling": (
            "def csp_for_html(" in x["core_src"]
            and hygiene.get("externalFetch") == 0
            and hygiene.get("externalSrcHref") == 0
            and not hygiene.get("unsafeInlineHtml")
            and x["import_rep"].get("selfTest", {}).get("enforcementWired") is True
        ),
        # Loopback-only self-check HTTP clients are bound by ProxyHandler({})
        # and 127.0.0.1 literals; the AI/vendor modules have zero network imports.
        "owasp_llm06_no_excessive_agency": (
            not (x["ai_imports"] & FORBIDDEN_EGRESS_IMPORTS)
            and all("ProxyHandler({})" in s and "127.0.0.1" in s
                    for s in x["py_sources"].values()
                    if _imports_of(s) & FORBIDDEN_EGRESS_IMPORTS)
            and hygiene.get("externalFetch") == 0
            and g.get("externalNetworkRequests") == 0
            and g.get("assistantExternalCommunications") == 0
            and g.get("externalRevenueActions") == 0
            and g.get("loopbackOnly") is True
            and g.get("thirdPartyCodeExecution") is False
            and x["sbom_props"].get("thirdPartyPackages") == "0"
            and x["sbom_props"].get("externalNetworkCalls") == "0"
        ),
        "owasp_llm09_no_misinformation": (
            not any(phrase in (x["docs"] + x["html"] + x["ai_src"] + x["vendor_src"])
                    for phrase in FORBIDDEN_EARNINGS_PROMISES)
            and "用户自主" in x["ai_src"]
            and "不自动外链加载" in x["ai_src"]
            and "URLs are inert text and never fetched" in x["boundary"]
        ),
    }


def _nist_rmf_and_channel(x):
    """NIST AI RMF 1.0 + read-only vendor T0 channel assertions."""
    g = x["gates"]
    return {
        "ai_vendor_board_readonly_t0": (
            READ_ONLY_VENDOR_PATH in x["endpoint_values"]
            and x["endpoints"].get("vendorT0BoardView") == READ_ONLY_VENDOR_PATH
            and g.get("vendorViewerReadOnly") is True
            and g.get("vendorPublicChannelsEnabled") is False
            and not any("settle" in ep.lower() or "payout" in ep.lower()
                        for ep in x["endpoint_values"])
        ),
        "nist_ai_rmf_govern": (
            g.get("productionReadinessGate") == "blocked"
            and g.get("publicLaunchAllowed") is False
            and g.get("qualityScoreIsGate") is False
            and x["sbom_props"].get("gradeUnlocksNoGate") == "true"
            and x["sbom_props"].get("provenanceUnlocksNoGate") == "true"
            and g.get("assistantRevenueGenerated") == 0
            and g.get("realVendorPayoutReceiptsNow") == 0
        ),
        "nist_ai_rmf_map_measure_manage": (
            x["fuzz"].get("pass") is True
            and x["import_rep"].get("selfTest", {}).get("allDecisionsMatched") is True
            and x["sbom_props"].get("thirdPartyPackages") == "0"
            and x["sbom_props"].get("compiledBinaries") == "0"
            and "python3 ai_governance_proof.py --write" in x["ci"]
            and x["plugin"].get("version") == "2.14.0"
        ),
    }


def compute(root=HERE):
    """Recompute every AI-governance assertion strictly from `root`."""
    x = _context(root)
    out = {}
    out.update(_eu_ai_act(x))
    out.update(_iso42001(x))
    out.update(_owasp_llm(x))
    out.update(_nist_rmf_and_channel(x))
    return out


def _mutation_scenarios():
    """Isolated, non-destructive fail-closed mutation scenarios."""
    return (
        ("gate_custody_flip", "redpacket_bangbang.py",
         '"assistantRevenueGenerated": 0', '"assistantRevenueGenerated": 1',
         ("eu_ai_act_prohibited_practices_absent", "nist_ai_rmf_govern")),
        ("revenue_transparency_erase", "ai_vendor_revenue.py",
         "不预设或虚构任何创收数字", "不预设或虚构任何营收数字",
         ("eu_ai_act_art50_transparency",)),
        ("egress_import_injection", "vendor_channels.py",
         "import datetime\n", "import datetime\nimport urllib.request\n",
         ("owasp_llm06_no_excessive_agency", "iso42001_ai_lifecycle_boundary")),
        ("vendor_write_endpoint", "contract.json",
         READ_ONLY_VENDOR_PATH, READ_ONLY_VENDOR_PATH + "/settle",
         ("ai_vendor_board_readonly_t0",)),
        ("oversight_gate_rename", "consent_governance.py",
         "def never_consentable_gates(", "def consentable_gates(",
         ("eu_ai_act_art14_human_oversight",)),
        ("earnings_promise_injection", "README.md",
         "# Redpacket Bangbang", "# Redpacket Bangbang 稳赚不赔保证收益",
         ("owasp_llm09_no_misinformation",)),
        ("sbom_third_party_flip", "sbom.json",
         '{"name":"thirdPartyPackages","value":"0"}',
         '{"name":"thirdPartyPackages","value":"3"}',
         ("owasp_llm06_no_excessive_agency", "nist_ai_rmf_map_measure_manage")),
        ("unmitigated_high_risk", "threat_model.json",
         '"unmitigatedHighLocal":0', '"unmitigatedHighLocal":1',
         ("iso42001_risk_and_impact_assessment",)),
    )


def _workspace_digests(names, root):
    out = {}
    for name in names:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                out[name] = sha_hex(fh.read())
    return out


def _drill_scenario(tmp, sid, target, old, new, expected_keys, baseline):
    path = os.path.join(tmp, target)
    if not os.path.isfile(path):
        return {"id": sid, "ok": False, "reason": "target missing"}
    with open(path, "r", encoding="utf-8") as fh:
        original = fh.read()
    if old not in original:
        return {"id": sid, "ok": False, "reason": "mutation anchor missing"}
    try:
        D.atomic_write_text(path, original.replace(old, new, 1))
        after = compute(tmp)
    finally:
        D.atomic_write_text(path, original)
    restored = compute(tmp)
    flipped = [k for k in expected_keys
               if baseline.get(k) is True and after.get(k) is False]
    return {
        "id": sid,
        "target": target,
        "expectedAssertions": list(expected_keys),
        "flippedAssertions": flipped,
        "restored": restored == baseline,
        "ok": len(flipped) == len(expected_keys) and restored == baseline,
    }


def mutation_drill(root=HERE):
    """Prove fail-closed detection on an isolated copy; real tree untouched."""
    needed = sorted(set(BOTTOM_LAYER_FILES)
                    | {s[1] for s in _mutation_scenarios()})
    real_before = _workspace_digests(needed, root)
    tmp = tempfile.mkdtemp(prefix="rbb-ai-governance-drill-")
    cases = []
    try:
        os.makedirs(os.path.join(tmp, ".github", "workflows"), exist_ok=True)
        for name in needed:
            src = os.path.join(root, name)
            if os.path.isfile(src):
                dst = os.path.join(tmp, name)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
        baseline = compute(tmp)
        for sid, target, old, new, expected in _mutation_scenarios():
            cases.append(_drill_scenario(tmp, sid, target, old, new, expected, baseline))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    real_after = _workspace_digests(needed, root)
    return {
        "ok": bool(cases) and all(c["ok"] for c in cases) and real_before == real_after,
        "scenarioCount": len(cases),
        "passed": sum(1 for c in cases if c["ok"]),
        "realWorkspaceTouched": real_before != real_after,
        "cases": cases,
    }


def build(write=False):
    """Build the deterministic AI-governance proof report."""
    assertions = compute()
    drill = mutation_drill()
    checks = [{"id": k, "ok": bool(v)} for k, v in sorted(assertions.items())]
    checks.append({"id": "ai_mutational_fail_closed_drill", "ok": drill["ok"]})
    passed = sum(1 for c in checks if c["ok"])
    plugin = _json("plugin.json") or {}
    doc = {
        "artifact": "redpacket_bangbang_ai_governance_proof",
        "schema": SCHEMA,
        "appliesToVersion": plugin.get("version"),
        "frameworks": ("EU AI Act 2024/1689", "ISO/IEC 42001:2023",
                       "OWASP Top 10 for LLM Applications 2025", "NIST AI RMF 1.0"),
        "scope": "Live local technical assertion recomputation + isolated fail-closed mutation drill",
        "assertions": assertions,
        "mutationDrill": drill,
        "checks": checks,
        "summary": {
            "checksPassed": passed,
            "checksTotal": len(checks),
            "checksFailed": len(checks) - passed,
            "assertionCount": len(assertions),
            "mutationScenarios": drill["scenarioCount"],
            "mutationPassed": drill["passed"],
            "realWorkspaceTouched": drill["realWorkspaceTouched"],
        },
        "honestBoundary": {
            "isComplianceCertification": False,
            "isMarketplaceApproval": False,
            "externallyCertified": False,
            "ownerEvidenceCompleted": 0,
            "unlocksNoGate": True,
            "publicLaunchAllowed": False,
            "productionReadinessGate": "blocked",
            "productionCollectionEnabled": False,
            "realVendorPayoutReceiptsNow": 0,
            "assistantRevenueGenerated": 0,
            "noEmbeddedLlmInferenceOrAgent": True,
        },
    }
    doc["rootSha256"] = root_hash(doc)
    if write:
        D.atomic_write_text(os.path.join(HERE, REPORT_FILE), jdump(doc) + "\n")
    return doc


def verify():
    """Read-only verification of the stored proof report."""
    stored = _json(REPORT_FILE)
    live = build(write=False)
    checks = [
        {"id": "proof_present", "ok": stored is not None},
        {"id": "proof_root_match", "ok": stored is not None and stored.get("rootSha256") == live["rootSha256"]},
        {"id": "all_assertions_pass", "ok": live["summary"]["checksFailed"] == 0},
        {"id": "mutation_drill_fail_closed", "ok": live["mutationDrill"]["ok"]},
        {"id": "real_workspace_untouched", "ok": live["mutationDrill"]["realWorkspaceTouched"] is False},
        {"id": "red_lines_unrelaxed", "ok": live["honestBoundary"]["publicLaunchAllowed"] is False
         and live["honestBoundary"]["productionReadinessGate"] == "blocked"
         and live["honestBoundary"]["unlocksNoGate"] is True
         and live["honestBoundary"]["externallyCertified"] is False
         and live["honestBoundary"]["ownerEvidenceCompleted"] == 0},
    ]
    return {"ok": all(c["ok"] for c in checks), "checks": checks,
            "passed": sum(1 for c in checks if c["ok"]), "total": len(checks),
            "summary": live["summary"], "honestBoundary": live["honestBoundary"]}


def main():
    ap = argparse.ArgumentParser(description="AI-governance proof engine")
    ap.add_argument("--write", action="store_true", help="write deterministic proof report")
    ap.add_argument("--verify", action="store_true", help="verify stored proof report")
    ap.add_argument("--status", action="store_true", help="print summary")
    args = ap.parse_args()
    if args.write:
        doc = build(write=True)
        print(jdump({"ok": doc["summary"]["checksFailed"] == 0,
                     "summary": doc["summary"], "rootSha256": doc["rootSha256"]}))
        return 0 if doc["summary"]["checksFailed"] == 0 else 1
    if args.verify:
        rep = verify()
        print(jdump(rep))
        return 0 if rep["ok"] else 1
    doc = build(write=False)
    print(jdump({"summary": doc["summary"], "rootSha256": doc["rootSha256"],
                 "honestBoundary": doc["honestBoundary"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
