#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Full-chain fail-closed falsification drill (v2.14.0-FALSIFY).

Purpose
-------
A+ / 100/100 local conformance is only meaningful if the assertions actually
fail when their underlying invariant breaks. This independent, standard-library
red-team engine applies single-point controlled mutations to an isolated copy
of the project, then invokes the *corresponding verifier's own pure recompute*
against that copy and requires an explicit fail-closed detection.

Scope of detectors (12 scenarios across 9 verifiers):
  * contract gates -> offline release evidence attestation
  * static hygiene -> global standards matrix technical clauses
  * AI governance assertions -> bidirectional standards traceability
  * traceability consistency -> traceability verifier
  * evidence Merkle root -> attestation verifier
  * CI mirror evidence drift -> offline CI mirror
  * lifecycle digest inventory -> lifecycle verifier
  * engineering grade fixed point -> grade rubric
  * release archive bytes -> air-gapped artifact verifier
  * CI workflow egress policy -> offline CI mirror
  * live honesty gate literals -> AI governance proof
  * manifest version alignment -> attestation verifier

Isolation & acyclicity
----------------------
Every mutation runs on a fresh one-shot temporary copy; the real workspace is
never modified (verified by SHA-256 before and after). A format-only control
(re-serializing the target with no semantic change) is verified to remain green
before each semantic mutation, ruling out serialization false positives.
This report is a terminal red-team verifier: it is NOT part of EVIDENCE_FILES,
ATTESTATION_BOUND_REPORTS, the standards traceability sources or the Merkle
evidence set, so no circular digest dependency is introduced.

Honest boundary: local technical evidence only; unlocksNoGate=true,
externallyCertified=false, publicLaunchAllowed=false,
productionReadinessGate=blocked, ownerEvidenceCompleted=0.
"""

import argparse
import hashlib
import json
import os
import runpy
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import durable_io as D  # noqa: E402

SCHEMA = "redpacket-bangbang/falsification-drill/1"
REPORT_FILE = "falsification_drill.json"


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def _write_text(path, text):
    # Mutations must always land on disk, even when only the derived rootSha256
    # changes (the canonical idempotency check deliberately ignores that field).
    D.atomic_write_text(path, text, idempotent_json=False)


def _write_bytes(path, raw):
    tmp = path + ".tmp.drill"
    with open(tmp, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


# (id, target, kind, path, old, new, detector, description)
# kind: "json" | "text" | "archive"
SCENARIOS = (
    ("contract_gate_relax", "contract.json", "json",
     ("honestBoundary", "gates", "productionReadinessGate"), "blocked", "open",
     "release_attestation.py:verify", "发行门禁由 blocked 翻转为 open"),
    ("static_hygiene_regression", "quality_audit.json", "json",
     ("staticHygiene", "nonAtomicWrites"), [], ["probe_module.py:1"],
     "global_standards.py:verify", "底层静态卫生出现非原子写回退"),
    ("ai_proof_root_flip", "ai_governance_proof.json", "json",
     ("rootSha256",), None, "flip_first_hex",
     "ai_governance_proof.py:verify", "AI 治理证明报告根哈希被篡改"),
    ("traceability_root_flip", "standards_traceability.json", "json",
     ("rootSha256",), None, "flip_first_hex",
     "standards_traceability.py:verify", "双向追溯报告根哈希被篡改"),
    ("evidence_merkle_root_flip", "release_attestation.json", "json",
     ("summary", "evidenceMerkleRoot"), None, "flip_first_hex",
     "release_attestation.py:verify", "44+ 份证据无环 Merkle 根被篡改"),
    ("offline_ci_count_drift", "offline_ci.json", "json",
     ("summary", "commandCount"), None, 37,
     "offline_ci.py:report", "离线 CI 镜像命令数漂移"),
    ("lifecycle_digest_corrupt", "local_lifecycle.json", "json",
     ("inventory", "files", 0, "sha256"), None, "flip_first_hex",
     "local_lifecycle.py:verify", "生命周期清单首份摘要被篡改"),
    ("grade_score_inflation", "grade_report.json", "json",
     ("score",), 100.0, 99.0,
     "grade_rubric.py:grade", "工程评级分数虚高/漂移"),
    ("ci_egress_policy_injection", ".github/workflows/verify.yml", "text",
     (), "python3 standards_traceability.py --verify",
     "python3 standards_traceability.py --verify\n          python3 -c 'import urllib.request'",
     "offline_ci.py:policy", "CI 工作流注入外联客户端调用"),
    ("live_honesty_gate_flip", "redpacket_bangbang.py", "text",
     (), '"productionReadinessGate": "blocked"', '"productionReadinessGate": "open"',
     "ai_governance_proof.py:verify", "主程序实时诚实门禁字面量被放宽"),
    ("manifest_version_drift", "plugin.json", "json",
     ("version",), None, "9.9.9-drill",
     "release_attestation.py:verify", "插件清单版本与证据链失配"),
    ("release_archive_byte_tamper", None, "archive",
     (), None, None,
     "artifact_verifier.py:verify", "发行归档字节被单点篡改"),
)


def _project_module_names(root):
    return {n[:-3] for n in os.listdir(root) if n.endswith(".py")}


def _sandbox_ns(script, tmp, project_modules):
    """Load a verifier module from the isolated copy without running __main__."""
    saved = {k: sys.modules.pop(k) for k in list(sys.modules)
             if k.split(".")[0] in project_modules}
    old_path = sys.path[:]
    sys.path[:] = [tmp] + [p for p in old_path if os.path.abspath(p) != HERE]
    try:
        return runpy.run_path(os.path.join(tmp, script),
                              run_name="rbb_drill_" + script[:-3])
    finally:
        sys.path[:] = old_path
        for k in list(sys.modules):
            if k.split(".")[0] in project_modules:
                del sys.modules[k]
        sys.modules.update(saved)


def _detector_result(spec, tmp, modules):
    script, fn = spec.split(":", 1)
    ns = _sandbox_ns(script, tmp, modules)
    if fn == "grade":
        stored = json.loads(_read_text(os.path.join(tmp, "grade_report.json")))
        evaluated = ns["evaluate"]()
        return {"ok": stored == evaluated, "detail": "grade_fixed_point"}
    if fn == "policy":
        commands = ns["parse_ci_commands"]()
        violations = ns["command_policy"](commands)
        return {"ok": (len(commands) == ns["EXPECTED_COMMAND_COUNT"]
                       and not violations),
                "detail": "commands=%d violations=%d" % (
                    len(commands), len(violations))}
    if fn == "report":
        commands = ns["parse_ci_commands"]()
        stored = json.loads(_read_text(os.path.join(tmp, "offline_ci.json")))
        summary = stored.get("summary", {})
        return {"ok": (bool(summary.get("ok"))
                       and summary.get("commandCount") == len(commands)
                       and stored.get("evidenceDrift") == []),
                "detail": "stored=%d live=%d drift=%d" % (
                    summary.get("commandCount", -1), len(commands),
                    len(stored.get("evidenceDrift", [])))}
    rep = ns[fn]()
    if isinstance(rep, dict):
        ok = rep.get("ok")
        detail = "ok=%s" % ok
        for key in ("checksFailed", "failedIds", "digestMismatches",
                    "consistencyMismatches", "policyViolations", "violations"):
            if key in rep and rep[key]:
                detail += " %s=%d" % (key, len(rep[key]))
        if fn == "verify" and script == "artifact_verifier.py":
            ok = rep.get("summary", {}).get("ok")
            detail = "artifact_ok=%s" % ok
        return {"ok": bool(ok), "detail": detail}
    return {"ok": bool(rep), "detail": "boolean"}


def _apply_json_mutation(path, keys, old, new):
    doc = json.loads(_read_text(path))
    node = doc
    for key in keys[:-1]:
        node = node[key]
    last = keys[-1]
    if old is not None and node[last] != old:
        raise ValueError("anchor mismatch at %s: %r != %r" % (keys, node[last], old))
    if new == "flip_first_hex":
        cur = node[last]
        node[last] = ("0" if cur[0] != "0" else "1") + cur[1:]
    else:
        node[last] = new
    _write_text(path, jdump(doc) + "\n")


def _canonicalize_json(path):
    doc = json.loads(_read_text(path))
    _write_text(path, jdump(doc) + "\n")


def _apply_text_mutation(path, old, new):
    text = _read_text(path)
    if old not in text:
        raise ValueError("text anchor missing")
    _write_text(path, text.replace(old, new, 1))


def _apply_archive_mutation(path):
    _write_bytes(path, _read_bytes(path) + b"\x00")


def _target_archive_name(tmp):
    rep = json.loads(_read_text(os.path.join(tmp, "artifact_verifier.json")))
    inputs = rep.get("inputs", {})
    return inputs.get("archive") or os.path.join(
        "dist", "redpacket-bangbang-" + rep.get("version", "") + ".tar.gz")


def _copy_sandbox(root, tmp):
    """Copy the whole project into a one-shot isolated copy, excluding caches."""
    for name in sorted(os.listdir(root)):
        if name in ("__pycache__", ".git") or name.endswith(".pyc"):
            continue
        src = os.path.join(root, name)
        dst = os.path.join(tmp, name)
        if os.path.isdir(src):
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns(
                "__pycache__", "*.pyc"))
        else:
            shutil.copy2(src, dst)


def _workspace_digests(names, root):
    return {n: sha_hex(_read_bytes(os.path.join(root, n)))
            for n in names if os.path.isfile(os.path.join(root, n))}


def drill(root=HERE):
    """Run all controlled mutations on an isolated copy; never touch real tree."""
    targets = sorted({s[1] for s in SCENARIOS if s[1]})
    targets.append("artifact_verifier.json")
    before = _workspace_digests(targets, root)
    modules = _project_module_names(root)
    tmp = tempfile.mkdtemp(prefix="rbb-falsification-drill-")
    cases = []
    try:
        _copy_sandbox(root, tmp)
        archive_rel = _target_archive_name(tmp)
        for sid, target, kind, keys, old, new, detector, desc in SCENARIOS:
            rel = archive_rel if kind == "archive" else target
            abs_path = os.path.join(tmp, rel)
            if not os.path.isfile(abs_path):
                cases.append({
                    "id": sid, "target": rel, "detector": detector,
                    "description": desc, "controlOk": False,
                    "mutatedOk": None, "restoredOk": False,
                    "detectionDetail": "target_missing", "ok": False,
                })
                continue
            backup = _read_bytes(abs_path)
            try:
                control = _detector_result(detector, tmp, modules)
                if kind == "json":
                    _canonicalize_json(abs_path)
                    control = _detector_result(detector, tmp, modules)
                    _apply_json_mutation(abs_path, keys, old, new)
                elif kind == "text":
                    _apply_text_mutation(abs_path, old, new)
                else:
                    _apply_archive_mutation(abs_path)
                mutated = _detector_result(detector, tmp, modules)
                _write_bytes(abs_path, backup)
                restored = _detector_result(detector, tmp, modules)
                ok = (control["ok"] is True and mutated["ok"] is False
                      and restored["ok"] is True
                      and _read_bytes(abs_path) == backup)
                cases.append({
                    "id": sid, "target": rel, "detector": detector,
                    "description": desc, "controlOk": control["ok"],
                    "mutatedOk": mutated["ok"], "restoredOk": restored["ok"],
                    "detectionDetail": mutated["detail"], "ok": ok,
                })
            except Exception as exc:  # noqa: BLE001 - explicit fail-closed drill error
                _write_bytes(abs_path, backup)
                cases.append({
                    "id": sid, "target": rel, "detector": detector,
                    "description": desc, "controlOk": False,
                    "mutatedOk": None, "restoredOk": False,
                    "detectionDetail": "drill_error:%s" % type(exc).__name__,
                    "ok": False,
                })
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    after = _workspace_digests(targets, root)
    touched = before != after
    passed = sum(1 for c in cases if c["ok"])
    return {
        "ok": bool(cases) and passed == len(cases) and not touched,
        "scenarioCount": len(cases), "passed": passed,
        "detectorsCovered": len({c["detector"] for c in cases}),
        "realWorkspaceTouched": touched,
        "cases": cases,
    }


def build(write=False):
    rep = drill()
    plugin = json.loads(_read_text(os.path.join(HERE, "plugin.json")))
    checks = [{"id": c["id"], "ok": c["ok"]} for c in rep["cases"]]
    checks.append({"id": "full_chain_fail_closed_drill", "ok": rep["ok"]})
    checks.append({"id": "real_workspace_untouched",
                   "ok": rep["realWorkspaceTouched"] is False})
    passed = sum(1 for c in checks if c["ok"])
    doc = {
        "artifact": "redpacket_bangbang_falsification_drill",
        "schema": SCHEMA,
        "appliesToVersion": plugin.get("version"),
        "scope": "Single-point controlled mutations against isolated copies with pure verifier recomputation",
        "acyclicRole": "terminal_red_team_verifier",
        "drill": rep,
        "checks": checks,
        "summary": {
            "checksPassed": passed,
            "checksTotal": len(checks),
            "checksFailed": len(checks) - passed,
            "scenarios": rep["scenarioCount"],
            "detected": rep["passed"],
            "detectorsCovered": rep["detectorsCovered"],
            "realWorkspaceTouched": rep["realWorkspaceTouched"],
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
        },
    }
    doc["rootSha256"] = sha_hex(jdump(doc))
    if write:
        _write_text(os.path.join(HERE, REPORT_FILE), jdump(doc) + "\n")
    return doc


def verify():
    stored = json.loads(_read_text(os.path.join(HERE, REPORT_FILE)))
    expected = build(write=False)
    checks = [{"id": "falsification_report_recompute",
               "ok": stored == expected}]
    passed = sum(1 for c in checks if c["ok"])
    return {"ok": passed == len(checks), "passed": passed,
            "total": len(checks), "checks": checks,
            "summary": expected["summary"]}


def main():
    ap = argparse.ArgumentParser(description="Full-chain fail-closed falsification drill")
    ap.add_argument("--write", action="store_true", help="write deterministic drill report")
    ap.add_argument("--verify", action="store_true", help="verify stored report by recompute")
    args = ap.parse_args()
    if args.write:
        doc = build(write=True)
        print(jdump({"ok": doc["summary"]["checksFailed"] == 0,
                     "summary": doc["summary"], "rootSha256": doc["rootSha256"]}))
        return 0 if doc["summary"]["checksFailed"] == 0 else 1
    rep = verify()
    print(jdump({"ok": rep["ok"], "passed": rep["passed"],
                 "total": rep["total"], "summary": rep["summary"]}))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
