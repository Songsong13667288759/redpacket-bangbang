#!/usr/bin/env python3
"""Software development standards evidence engine (v2.11.0).

Computes *real* static and artifact-level evidence for international software
development standards (ISO/IEC 25010, 12207, 15288, 5055, 9001, 27002, 27034,
5230/19770-2, 42010, 22301, 20000, IEEE 730, CMMI 3.0, OWASP SAMM/Top 10,
NIST SP 800-53, EU CRA / UK PSTI, PEP 8, DORA).

Every boolean is derived from live source / JSON artifacts with zero external
dependencies. This module never reads global_standards_matrix.json,
GLOBAL_STANDARDS.md, release_grade.json or grade_report.json, so there is no
self-referential grading loop. It certifies local engineering conformance only:
it is not a certification, appraisal, audit report or public-launch permit, and
it unlocks no gate.

Usage:
  python3 dev_standards.py --verify
  python3 dev_standards.py --status
"""

import argparse
import ast
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/dev-standards-evidence/1"
REPORT_FILE = "dev_standards_evidence.json"

MAX_COMPLEXITY = 60
MAX_FUNCTION_LINES = 200

REQUIRED_DOCS = (
    "README.md", "CHANGELOG.md", "SECURITY.md", "PRIVACY.md",
    "CONTRIBUTING.md", "LICENSE", "THREAT_MODEL.md", "OWNER_RUNBOOK.md",
    "GLOBAL_STANDARDS.md", "data_dictionary.json", "api_spec.json",
    "sbom.json", ".github/workflows/verify.yml",
)
VERSIONED_DOCS = (
    "README.md", "CHANGELOG.md", "SECURITY.md", "PRIVACY.md",
    "THREAT_MODEL.md", "OWNER_RUNBOOK.md", "GLOBAL_STANDARDS.md",
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _json(name):
    raw = _read(name)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _complexity(fn):
    """McCabe-style cyclomatic complexity of one function, excluding nested defs."""
    class _Visitor(ast.NodeVisitor):
        def __init__(self):
            self.score = 1

        def visit_FunctionDef(self, node):
            return

        def visit_AsyncFunctionDef(self, node):
            return

        def visit_ClassDef(self, node):
            return

        def generic_visit(self, node):
            if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While,
                                 ast.ExceptHandler, ast.With, ast.AsyncWith,
                                 ast.IfExp, ast.comprehension)):
                self.score += 1
            elif isinstance(node, ast.BoolOp):
                self.score += len(node.values) - 1
            super().generic_visit(node)

    v = _Visitor()
    for stmt in fn.body:
        v.visit(stmt)
    return v.score


def _own_lines(fn):
    """Line span of a function excluding nested def/class bodies."""
    span = fn.end_lineno - fn.lineno + 1
    intervals = sorted((n.lineno, n.end_lineno) for n in ast.walk(fn)
                       if n is not fn
                       and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    removed = 0
    cur_start, cur_end = None, None
    for a, b in intervals:
        if cur_end is None:
            cur_start, cur_end = a, b
        elif a <= cur_end:
            cur_end = max(cur_end, b)
        else:
            removed += cur_end - cur_start + 1
            cur_start, cur_end = a, b
    if cur_end is not None:
        removed += cur_end - cur_start + 1
    return max(1, span - removed)


def _string_literals(tree):
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def compute():
    """Compute all development-standard evidence from live artifacts."""
    py_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(HERE, "*.py")))
    trees = {}
    parse_errors = []
    for name in py_files:
        try:
            trees[name] = ast.parse(_read(name), filename=name)
        except (SyntaxError, ValueError) as exc:
            parse_errors.append("%s:%s" % (name, exc))

    py_lines = 0
    functions = 0
    classes = 0
    missing_docstrings = []
    eval_exec = []
    bare_except = []
    todo_code = []
    secret_hits = []
    marker_tokens = tuple("".join(parts) for parts in
                          (("TO", "DO"), ("FIX", "ME"), ("X", "XX"), ("HA", "CK")))
    marker_pattern = re.compile(r"^\s*(?:%s)\b" % "|".join(marker_tokens))
    complexity_rows = []
    core_literals = set()

    for name, tree in trees.items():
        src = _read(name)
        py_lines += len(src.splitlines())
        if not ast.get_docstring(tree):
            missing_docstrings.append(name)
        literals = _string_literals(tree)
        if name == "redpacket_bangbang.py":
            core_literals.update(literals)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions += 1
                complexity_rows.append({
                    "file": name,
                    "function": node.name,
                    "complexity": _complexity(node),
                    "lines": _own_lines(node),
                })
            elif isinstance(node, ast.ClassDef):
                classes += 1
            elif isinstance(node, ast.ExceptHandler) and node.type is None:
                bare_except.append("%s:%d" % (name, node.lineno))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in ("eval", "exec", "compile"):
                    eval_exec.append("%s:%d:%s" % (name, node.lineno, node.func.id))
        for text in literals:
            if marker_pattern.match(text):
                todo_code.append(name)
        for line in src.splitlines():
            if marker_pattern.match(line.lstrip().lstrip("#").strip()):
                todo_code.append(name)
        for idx, line in enumerate(src.splitlines(), 1):
            for pat in SECRET_PATTERNS:
                if pat.search(line):
                    secret_hits.append("%s:%d" % (name, idx))

    worst_cc = max((r["complexity"] for r in complexity_rows), default=0)
    worst_len = max((r["lines"] for r in complexity_rows), default=0)
    worst_rows = sorted(complexity_rows, key=lambda r: (-r["complexity"], -r["lines"]))[:5]

    contract = _json("contract.json") or {}
    api_spec = _json("api_spec.json") or {}
    plugin = _json("plugin.json") or {}
    sbom = _json("sbom.json") or {}
    props = _json("property_fuzz.json") or {}
    data_dict = _json("data_dictionary.json") or {}
    ci = _read(".github/workflows/verify.yml") or ""

    contract_paths = set(contract.get("endpoints", {}).values())
    openapi_paths = set(api_spec.get("paths", {}))
    route_trace = all(any(seg in lit for lit in core_literals)
                      for p in contract_paths
                      for seg in [p.rstrip("/").split("/")[-1]])

    test_tree = ast.parse(_read("test_suite.py"))
    unit_tests = sum(1 for n in ast.walk(test_tree)
                     if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))
    ci_checks = (
        "python3 test_suite.py" in ci,
        "python3 redpacket_bangbang.py --verify" in ci,
        "python3 grade_rubric.py --grade --verify" in ci,
        "python3 release_pack.py --verify" in ci,
        "python3 release_pack.py --reproduce" in ci,
        "python3 global_standards.py --verify" in ci,
        "python3 dev_standards.py --verify" in ci,
        "python3 standards_traceability.py --verify" in ci,
        "python3 plugin_admission.py" in ci,
        "python3 local_lifecycle.py" in ci,
        "python3 runtime_guard.py --write" in ci,
        "python3 data_retention.py --write" in ci,
        "python3 consent_governance.py --write" in ci,
        "python3 capability_sandbox.py --write" in ci,
        "python3 ledger_integrity.py --write" in ci,
        "python3 import_scanner.py --write" in ci,
        "python3 chain_merkle.py --write" in ci,
        "python3 release_attestation.py --verify" in ci,
        "permissions:\n  contents: read" in ci,
    )

    version = REL.VERSION
    json_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(HERE, "*.json")))
    noncanonical = []
    for name in json_files:
        raw = _read(name)
        try:
            obj = json.loads(raw)
        except ValueError:
            noncanonical.append(name)
            continue
        if raw != jdump(obj) + "\n":
            noncanonical.append(name)

    missing_docs = [n for n in REQUIRED_DOCS if not os.path.isfile(os.path.join(HERE, n))]
    docs_version_ok = all(version in (_read(n) or "") for n in VERSIONED_DOCS)
    dd_fields = len(data_dict.get("fields", data_dict.get("dataDictionary", [])))

    ev = {
        "pythonFiles": len(py_files),
        "pythonLines": py_lines,
        "functions": functions,
        "classes": classes,
        "astParseOk": not parse_errors,
        "parseErrors": parse_errors,
        "moduleDocstrings": not missing_docstrings,
        "missingDocstrings": missing_docstrings,
        "noEvalExec": not eval_exec,
        "evalExecCalls": eval_exec,
        "noBareExcept": not bare_except,
        "bareExcepts": bare_except,
        "noHardcodedSecrets": not secret_hits,
        "hardcodedSecretHits": secret_hits,
        "noTodoMarkers": not todo_code,
        "todoMarkers": sorted(set(todo_code)),
        "maxCyclomaticComplexity": worst_cc,
        "maxFunctionLines": worst_len,
        "complexityBudgetOk": worst_cc <= MAX_COMPLEXITY and worst_len <= MAX_FUNCTION_LINES,
        "complexityBudget": {"maxCyclomaticComplexity": MAX_COMPLEXITY,
                             "maxFunctionLines": MAX_FUNCTION_LINES},
        "topComplexity": worst_rows,
        "contractEndpointCount": len(contract_paths),
        "openapiPathCount": len(openapi_paths),
        "contractOpenapiParity": bool(contract_paths) and contract_paths == openapi_paths,
        "routeTraceability": route_trace,
        "unitTestMethods": unit_tests,
        "unitTestCoverageBaseline": unit_tests >= 40,
        "propertyFuzzCases": props.get("cases", 0),
        "ciPipelineComplete": all(ci_checks),
        "ciCheckDetail": dict(zip(("unitTests", "liveAcceptance", "gradeRubric",
                                   "archiveVerify", "archiveReproduce", "globalStandards",
                                   "devStandards", "traceabilityCi", "pluginAdmissionCi",
                                   "localLifecycleCi", "runtimeGuardCi",
                                   "dataRetentionCi", "consentGovernanceCi",
                                   "leastPrivilegeCi"),
                                  ci_checks)),
        "docsComplete": not missing_docs,
        "missingDocs": missing_docs,
        "docsVersionAligned": docs_version_ok,
        "jsonCanonical": not noncanonical,
        "nonCanonicalJson": noncanonical,
        "dataDictionaryFields": dd_fields,
        "dataDictionaryPresent": dd_fields > 0,
        "sbomLicenseComplete": (sbom.get("bomFormat") == "CycloneDX"
                                and any(l.get("license", {}).get("id") == "MIT"
                                        for l in sbom.get("metadata", {}).get("component", {})
                                        .get("licenses", []))),
        "version": version,
        "versionAligned": (plugin.get("version") == version
                           and sbom.get("metadata", {}).get("component", {}).get("version") == version
                           and api_spec.get("info", {}).get("version") == version
                           and docs_version_ok),
        "honestBoundary": (contract.get("honestBoundary", {}).get("gates", {})
                           .get("productionReadinessGate") == "blocked"
                           and contract.get("honestBoundary", {}).get("gates", {})
                           .get("publicLaunchAllowed") is False),
    }
    doc = {
        "artifact": "redpacket_bangbang_dev_standards_evidence",
        "schema": SCHEMA,
        "version": version,
        "evidence": ev,
        "scope": "Local offline static & artifact evidence only; not a certification, appraisal or public-launch permit",
        "unlocksNoGate": True,
    }
    doc["rootSha256"] = sha_hex(jdump(doc).encode("utf-8"))
    return doc


def verify():
    doc = compute()
    ev = doc["evidence"]
    required = (
        "astParseOk", "moduleDocstrings", "noEvalExec", "noBareExcept",
        "noHardcodedSecrets", "noTodoMarkers", "complexityBudgetOk",
        "contractOpenapiParity", "routeTraceability", "unitTestCoverageBaseline",
        "ciPipelineComplete", "docsComplete", "docsVersionAligned",
        "jsonCanonical", "dataDictionaryPresent", "sbomLicenseComplete",
        "versionAligned", "honestBoundary",
    )
    checks = [{"id": k, "ok": bool(ev.get(k))} for k in required]
    stored = _json(REPORT_FILE)
    checks.append({"id": "evidence_report_match",
                   "ok": stored is not None and stored.get("rootSha256") == doc["rootSha256"]})
    return {
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "passed": sum(1 for c in checks if c["ok"]),
        "total": len(checks),
        "failed": [c["id"] for c in checks if not c["ok"]],
        "evidence": ev,
        "rootSha256": doc["rootSha256"],
    }


def main():
    ap = argparse.ArgumentParser(description="Development standards evidence engine")
    ap.add_argument("--write", action="store_true", help="write evidence report")
    ap.add_argument("--verify", action="store_true", help="verify stored evidence (read-only)")
    ap.add_argument("--status", action="store_true", help="print concise status (read-only)")
    args = ap.parse_args()
    if args.write:
        doc = compute()
        text = jdump(doc) + "\n"
        tmp = os.path.join(HERE, REPORT_FILE + ".tmp.%d" % os.getpid())
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(HERE, REPORT_FILE))
        print(jdump({"ok": True, "rootSha256": doc["rootSha256"],
                     "evidence": doc["evidence"]}))
        return 0
    rep = verify()
    if args.verify:
        print(jdump({"ok": rep["ok"], "passed": rep["passed"], "total": rep["total"],
                     "failed": rep["failed"]}))
        return 0 if rep["ok"] else 1
    print(jdump({"ok": rep["ok"], "passed": rep["passed"], "total": rep["total"],
                 "evidence": {k: rep["evidence"][k] for k in (
                     "pythonFiles", "pythonLines", "functions", "classes",
                     "maxCyclomaticComplexity", "maxFunctionLines",
                     "contractEndpointCount", "unitTestMethods",
                     "complexityBudgetOk")}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
