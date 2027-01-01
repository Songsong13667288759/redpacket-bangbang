#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline release evidence attestation and cross-report drift detection (v2.14.0).

Purpose:
  * Bind every machine-verified local evidence report into one domain-separated
    SHA-256 Merkle root with independent single-report inclusion proofs.
  * Verify each report's canonical self-hash, release version alignment, honest
    boundary red-line parity, 7 public-release blocker parity and privacy key
    hygiene without trusting any single report or relaying on acceptance.json.
  * Provide a deterministic tamper -> detect -> restore drill inside a
    disposable temporary directory using synthetic bytes only.

Honest boundary:
  * Read-only with respect to user ledgers; no network, no PII, no salts, no
    QR originals and no rank bytes.
  * Attestation is not code signing, not external certification and never
    unlocks any blocked production or public-launch gate.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import durable_io as DURABLE  # noqa: E402
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/release-attestation/1"
ARTIFACT = "redpacket_bangbang_release_attestation"
REPORT_FILE = os.path.join(HERE, "release_attestation.json")
DOMAIN_LEAF = b"redpacket-bangbang/evidence/v1/leaf\x00"
DOMAIN_NODE = b"redpacket-bangbang/evidence/v1/node\x01"
ZERO = "0" * 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MAX_BYTES = 8 * 1024 * 1024

# Deterministic evidence reports only; runtime user ledgers and this report are
# excluded to avoid circular digests and user-data exposure.
EVIDENCE_FILES = (
    "acceptance.json", "ai_governance_proof.json", "api_spec.json",
    "artifact_verifier.json", "capability_sandbox.json",
    "chain_merkle.json", "compatibility_matrix.json", "consent_governance.json",
    "contract.json", "data_dictionary.json", "data_retention.json",
    "dev_standards_evidence.json", "distribution_readiness.json",
    "full_data_audit.json", "global_standards_matrix.json", "grade_report.json",
    "import_scanner.json", "ledger_integrity.json", "local_lifecycle.json",
    "market_analysis.json", "market_top100_research.json",
    "owner_backup_drill.json", "permission_audit.json", "plugin.json",
    "plugin_admission.json", "privacy_controls_report.json",
    "privacy_readiness.json", "property_fuzz.json", "provenance.json",
    "quality_audit.json", "receipt_appeal_spec.json", "release_grade.json",
    "release_manifest.json", "release_notes.json", "runtime_guard.json",
    "sbom.json", "scorecard_selfcheck.json", "security_policy.json",
    "signature_manifest.json", "signature_report.json", "slsa_provenance.json",
    "standards_traceability.json", "threat_model.json", "user_safety_posture.json",
)

# Module-level schema version intentionally distinct from the release version.
SCHEMA_VERSIONED = ("full_data_audit.json", "sbom.json")
PROSE_PARITY_FILES = ("contract.json", "plugin.json")
CORE_RED_LINE_LITERALS = (
    "publicLaunchAllowed=false",
    "productionReadinessGate=blocked",
    "productionCollectionEnabled=false",
)
GATE_RED_LINES = {
    "publicLaunchAllowed": False,
    "productionReadinessGate": "blocked",
    "productionCollectionEnabled": False,
    "externallyCertified": False,
    "ownerEvidenceCompleted": 0,
    "standardsMatrixIsGate": False,
    "realVendorPayoutReceiptsNow": 0,
    "assistantRevenueGenerated": 0,
}
BLOCKER_IDS = ("B01", "B02", "B03", "B04", "B05", "B06", "B07")
FORBIDDEN_KEYS = (
    "qrImage", "qrBase64", "qrData", "qrFile", "screenshot", "screenshotBase64",
    "account", "accountText", "nameText", "phoneText", "namePlain", "phonePlain",
    "salt", "saltHex", "saltBytes", "rankBytes", "rankByte", "signalByte",
    "byte1", "byte2", "byte3",
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def leaf_hash(name, digest):
    return sha_hex(DOMAIN_LEAF + name.encode("utf-8") + b"\x00" + digest.encode("ascii"))


def node_hash(left, right):
    return sha_hex(DOMAIN_NODE + left.encode("ascii") + right.encode("ascii"))


def merkle_levels(name_digests):
    """Domain-separated binary tree with zero-hash padding to power of two."""
    level = [leaf_hash(name, digest) for name, digest in name_digests]
    if not level:
        return [[ZERO]]
    size = 1
    while size < len(level):
        size *= 2
    while len(level) < size:
        level.append(ZERO)
    levels = [level]
    while len(levels[-1]) > 1:
        prev = levels[-1]
        levels.append([node_hash(prev[i], prev[i + 1])
                       for i in range(0, len(prev), 2)])
    return levels


def merkle_root(name_digests):
    return merkle_levels(name_digests)[-1][0]


def inclusion_proof(name_digests, index):
    """Return an offline-verifiable inclusion proof for one evidence report."""
    if not isinstance(index, int) or not (0 <= index < len(name_digests)):
        raise ValueError("evidence index out of range")
    name, digest = name_digests[index]
    levels = merkle_levels(name_digests)
    proof = []
    cursor = index
    for level in levels[:-1]:
        proof.append(level[cursor ^ 1])
        cursor //= 2
    return {
        "leaf": {"name": name, "sha256": digest, "leafHash": leaf_hash(name, digest)},
        "index": index,
        "count": len(name_digests),
        "proof": proof,
        "root": levels[-1][0],
    }


def verify_proof(leaf, index, count, proof, root):
    """Independently recompute a Merkle root from a single evidence leaf."""
    bad = {"ok": False, "recomputedRoot": None, "expectedRoot": root,
           "reason": "invalid_proof_shape"}
    if not isinstance(leaf, dict) or not isinstance(proof, list):
        return bad
    name, digest, leaf_hash_value = leaf.get("name"), leaf.get("sha256"), leaf.get("leafHash")
    if not isinstance(name, str) or not isinstance(digest, str) or not HEX64.match(digest):
        return bad
    if not isinstance(leaf_hash_value, str) or not HEX64.match(leaf_hash_value):
        return bad
    if leaf_hash_value != leaf_hash(name, digest):
        return dict(bad, reason="leaf_hash_mismatch")
    if not isinstance(index, int) or not isinstance(count, int) or count < 1:
        return bad
    if not (0 <= index < count) or not isinstance(root, str) or not HEX64.match(root):
        return bad
    if any(not isinstance(sib, str) or not HEX64.match(sib) for sib in proof):
        return bad
    depth = (count - 1).bit_length()
    if len(proof) != depth:
        return dict(bad, reason="proof_depth_mismatch")
    cursor, current = index, leaf_hash_value
    for sibling in proof:
        current = (node_hash(current, sibling) if cursor % 2 == 0
                   else node_hash(sibling, current))
        cursor //= 2
    return {"ok": current == root, "recomputedRoot": current,
            "expectedRoot": root, "reason": "ok" if current == root else "root_mismatch"}


def _read_doc(path):
    if not os.path.isfile(path):
        return None
    if os.path.getsize(path) > MAX_BYTES:
        raise ValueError("evidence file exceeds bound")
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc if isinstance(doc, dict) else None


TIMESTAMP_EXEMPT = tuple(DURABLE.VOLATILE_TIMESTAMP_KEYS) + ("liveProbe.observedHeaders.date",)
DERIVED_TIMESTAMP_FIELDS = ("rootSha256",)


def canonical_for_digest(name, doc):
    """Strip volatile timestamps and reciprocal verdicts; self-hash covers full doc."""
    return DURABLE.canonical_report(doc, name=name)


def load_evidence(directory, names=EVIDENCE_FILES, required=True):
    """Load canonical evidence declarations (name, digest, parsed doc)."""
    items = []
    for name in names:
        doc = _read_doc(os.path.join(directory, name))
        if doc is None:
            if required:
                return None
            continue
        canonical = canonical_for_digest(name, doc)
        items.append({
            "name": name,
            "sha256": sha_hex(canonical),
            "bytes": len(canonical.encode("utf-8")),
            "doc": doc,
        })
    return items


def _forbidden_keys(doc):
    found = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in FORBIDDEN_KEYS:
                    found.add(key)
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(doc)
    return sorted(found)


def _gate_values(doc):
    values = {}
    for key in GATE_RED_LINES:
        if key in doc:
            values[key] = doc[key]
        for section in ("honestBoundary", "gates", "blockerResolution"):
            sub = doc.get(section)
            if isinstance(sub, dict) and key in sub:
                values[key] = sub[key]
    return values


def _blocker_ids(doc):
    """Normalize blocker declarations (ID list, active count or resolved list)."""
    ids = set()
    count = None
    for key in ("publicReleaseBlockers", "activePublicReleaseBlockers"):
        value = doc.get(key)
        if isinstance(value, int):
            count = value
        elif isinstance(value, list):
            for entry in value:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                    ids.add(entry["id"])
                elif isinstance(entry, str):
                    ids.add(entry)
    if isinstance(doc.get("resolvedBlockers"), list):
        for entry in doc["resolvedBlockers"]:
            if isinstance(entry, str):
                ids.add(entry)
    if ids:
        return sorted(ids)
    if count is not None:
        return ["count:%d" % count]
    return []


def diagnose(items, version=None):
    """Pure recomputation of self-hashes, version, parity, hygiene and Merkle root."""
    version = version or REL.VERSION
    name_digests = [(item["name"], item["sha256"]) for item in items]
    self_checked, self_ok, drifted = 0, True, []
    version_checked, version_ok, misaligned = 0, True, []
    gate_checked, gate_ok, mismatched = 0, True, []
    prose_checked, prose_ok = 0, True
    blocker_checked, blocker_ok = 0, True
    forbidden_found = set()
    for item in items:
        name, doc = item["name"], item["doc"]
        declared = doc.get("rootSha256")
        if isinstance(declared, str):
            self_checked += 1
            expected = sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}))
            if declared != expected:
                self_ok = False
                drifted.append(name)
        if name not in SCHEMA_VERSIONED and isinstance(doc.get("version"), str):
            version_checked += 1
            if doc["version"] != version:
                version_ok = False
                misaligned.append(name)
        gates = _gate_values(doc)
        if gates:
            gate_checked += 1
            for key, value in gates.items():
                if GATE_RED_LINES.get(key) != value:
                    gate_ok = False
                    mismatched.append("%s:%s" % (name, key))
        if name in PROSE_PARITY_FILES:
            prose_checked += 1
            prose = jdump(doc.get("honestBoundary", {}))
            if not all(literal in prose for literal in CORE_RED_LINE_LITERALS):
                prose_ok = False
        ids = _blocker_ids(doc)
        if ids:
            blocker_checked += 1
            if ids != list(BLOCKER_IDS) and ids != ["count:7"]:
                blocker_ok = False
        forbidden_found.update(_forbidden_keys(doc))
    root = merkle_root(name_digests)
    return {
        "evidenceCount": len(items),
        "selfHashChecked": self_checked,
        "selfHashOk": self_ok,
        "driftedFiles": drifted,
        "versionChecked": version_checked,
        "versionAligned": version_ok,
        "misalignedFiles": misaligned,
        "gateSourcesChecked": gate_checked,
        "gateParityOk": gate_ok,
        "gateMismatches": mismatched,
        "proseSourcesChecked": prose_checked,
        "proseBoundaryOk": prose_ok,
        "blockerSourcesChecked": blocker_checked,
        "blockerParityOk": blocker_ok,
        "forbiddenKeysFound": sorted(forbidden_found),
        "privacyHygieneOk": not forbidden_found,
        "evidenceMerkleRoot": root,
        "nameDigests": name_digests,
    }


def _self_test(name_digests, root):
    count = len(name_digests)
    proofs_ok = True
    for idx in range(count):
        proof = inclusion_proof(name_digests, idx)
        check = verify_proof(proof["leaf"], proof["index"], proof["count"],
                             proof["proof"], proof["root"])
        proofs_ok = proofs_ok and check["ok"] and check["recomputedRoot"] == root
    first = inclusion_proof(name_digests, 0)
    tampered_leaf = dict(first["leaf"], sha256="f" * 64)
    tamper_rejected = not verify_proof(tampered_leaf, first["index"], first["count"],
                                       first["proof"], first["root"])["ok"]
    depth_rejected = not verify_proof(first["leaf"], first["index"], first["count"],
                                      first["proof"][:-1], first["root"])["ok"]
    return {
        "leafProofsChecked": count,
        "allLeafProofsOk": proofs_ok,
        "tamperRejected": tamper_rejected,
        "truncationRejected": depth_rejected,
        "deterministic": merkle_root(name_digests) == root,
    }


def isolated_drill():
    """Tamper -> detect -> restore using only synthetic bytes in a temp dir."""
    real_path = os.path.join(HERE, "release_grade.json")
    real_before = sha_hex(open(real_path, "rb").read())
    names = ("contract.json", "release_grade.json", "quality_audit.json")
    tmp = tempfile.mkdtemp(prefix="rbb-attestation-drill-")
    try:
        baseline = {}
        for name in names:
            doc = {
                "schema": "redpacket-bangbang/synthetic-drill/1",
                "version": REL.VERSION,
                "publicLaunchAllowed": False,
                "productionReadinessGate": "blocked",
                "productionCollectionEnabled": False,
                "publicReleaseBlockers": [{"id": bid} for bid in BLOCKER_IDS],
                "honestBoundary": {"en": " ".join(CORE_RED_LINE_LITERALS)},
                "marker": name,
            }
            doc["rootSha256"] = sha_hex(jdump(doc).encode("utf-8"))
            text = jdump(doc) + "\n"
            baseline[name] = text
            DURABLE.atomic_write_text(os.path.join(tmp, name), text)
        clean = diagnose(load_evidence(tmp, names, required=False), version=REL.VERSION)
        tampered_doc = json.loads(baseline["release_grade.json"])
        tampered_doc["publicLaunchAllowed"] = True
        DURABLE.atomic_write_text(os.path.join(tmp, "release_grade.json"),
                                  jdump(tampered_doc) + "\n")
        after_tamper = diagnose(load_evidence(tmp, names, required=False), version=REL.VERSION)
        DURABLE.atomic_write_text(os.path.join(tmp, "release_grade.json"),
                                  baseline["release_grade.json"])
        restored = diagnose(load_evidence(tmp, names, required=False), version=REL.VERSION)
        real_after = sha_hex(open(real_path, "rb").read())
        return {
            "ok": (clean["selfHashOk"] and clean["gateParityOk"] and clean["blockerParityOk"]
                   and not after_tamper["selfHashOk"] and not after_tamper["gateParityOk"]
                   and restored["selfHashOk"] and restored["gateParityOk"]
                   and real_before == real_after),
            "syntheticOnly": True,
            "tamperDetected": not after_tamper["selfHashOk"],
            "gateDriftDetected": not after_tamper["gateParityOk"],
            "restored": restored["selfHashOk"],
            "realEvidenceTouched": real_before != real_after,
            "names": list(names),
        }
    finally:
        for name in os.listdir(tmp):
            os.remove(os.path.join(tmp, name))
        os.rmdir(tmp)


def acyclic_binding_check(items):
    """Prove the attestation <-> lifecycle inventory digest graph is acyclic.

    Evidence reports are bound by this attestation's Merkle root and carry no
    local digest in local_lifecycle.json; every other disclosed file must match
    an independent recomputation of its exact digest.
    """
    import local_lifecycle as LIFE
    names = {item["name"] for item in items}
    bound = set(LIFE.ATTESTATION_BOUND_REPORTS)
    expected_bound = bound - {os.path.basename(REPORT_FILE)}
    inv = LIFE.inventory()
    file_map = {f["name"]: f for f in inv["files"]}
    declared = (expected_bound == names
                and inv.get("acyclicEvidenceBinding") is True
                and inv.get("attestationBoundReportCount") == len(bound)
                and inv.get("evidenceBinding") == LIFE.EVIDENCE_BINDING
                and all(n == os.path.basename(LIFE.REPORT_FILE)
                        or (file_map.get(n, {}).get("hashBasis") == "evidence_merkle_bound"
                            and file_map.get(n, {}).get("sha256") is None
                            and file_map.get(n, {}).get("bytes") is None)
                        for n in bound))
    # Terminal verifier reports are independently verified by their own engines
    # and are deliberately excluded from the evidence Merkle set. Excluding them
    # from this non-attested digest count keeps the attestation invariant under
    # their first creation (no presence-dependent self-reference).
    terminal_verifiers = frozenset(("offline_ci.json", "falsification_drill.json"))
    mismatches = []
    checked = 0
    for name, item in file_map.items():
        if name in bound or name in terminal_verifiers:
            continue
        checked += 1
        raw = open(os.path.join(HERE, name), "rb").read()
        digest, basis, size = LIFE.content_hash(name, raw)
        if (item.get("sha256"), item.get("hashBasis"), item.get("bytes")) != (digest, basis, size):
            mismatches.append(name)
    return {
        "ok": declared and not mismatches and checked > 0,
        "attestedReportsBound": len(expected_bound),
        "selfReportBound": os.path.basename(REPORT_FILE) in bound,
        "nonAttestedFilesChecked": checked,
        "digestMismatches": mismatches,
        "evidenceBinding": LIFE.EVIDENCE_BINDING,
        "unlocksNoGate": True,
    }


def build_report(write=False):
    """Build the deterministic offline evidence attestation report."""
    items = load_evidence(HERE)
    if items is None:
        missing = [name for name in EVIDENCE_FILES
                   if not os.path.isfile(os.path.join(HERE, name))]
        raise ValueError("missing evidence files: %s" % ",".join(missing))
    diag = diagnose(items)
    st = _self_test(diag["nameDigests"], diag["evidenceMerkleRoot"])
    drill = isolated_drill()
    acyclic = acyclic_binding_check(items)
    checks = [
        {"id": "evidence_complete", "name": "全部证据报告齐备且可解析",
         "ok": diag["evidenceCount"] == len(EVIDENCE_FILES)},
        {"id": "self_hash_integrity", "name": "全部报告规范自哈希一致且漂移可检出",
         "ok": diag["selfHashOk"] and diag["selfHashChecked"] >= 25
         and not diag["driftedFiles"]},
        {"id": "version_alignment", "name": "发行版本跨报告对齐",
         "ok": diag["versionAligned"] and diag["versionChecked"] >= 20
         and not diag["misalignedFiles"]},
        {"id": "red_line_parity", "name": "诚实红线门禁跨报告一致",
         "ok": diag["gateParityOk"] and diag["proseBoundaryOk"]
         and diag["gateSourcesChecked"] >= 8 and not diag["gateMismatches"]},
        {"id": "blocker_parity", "name": "7 项公开发布阻塞跨报告一致",
         "ok": diag["blockerParityOk"] and diag["blockerSourcesChecked"] >= 3},
        {"id": "privacy_hygiene", "name": "证据报告键名隐私卫生为零违例",
         "ok": diag["privacyHygieneOk"] and not diag["forbiddenKeysFound"]},
        {"id": "merkle_inclusion_proofs", "name": "证据集 Merkle 根与逐叶包含证明",
         "ok": all(st[k] is True for k in
                   ("allLeafProofsOk", "tamperRejected", "truncationRejected", "deterministic"))},
        {"id": "isolated_tamper_drill", "name": "隔离篡改→检测→恢复演练不触碰真实证据",
         "ok": drill["ok"] is True and drill["realEvidenceTouched"] is False},
        {"id": "acyclic_evidence_binding", "name": "证据集与生命周期清单无环绑定且非证据文件逐份复算一致",
         "ok": acyclic["ok"] is True},
    ]
    doc = {
        "schema": SCHEMA,
        "artifact": ARTIFACT,
        "version": REL.VERSION,
        "policy": {
            "evidenceFiles": list(EVIDENCE_FILES),
            "schemaVersionExempt": list(SCHEMA_VERSIONED),
            "redLineGates": GATE_RED_LINES,
            "coreRedLineLiterals": list(CORE_RED_LINE_LITERALS),
            "blockerIds": list(BLOCKER_IDS),
            "forbiddenKeys": list(FORBIDDEN_KEYS),
            "domainSeparated": True,
            "timestampExemptFields": list(TIMESTAMP_EXEMPT),
            "derivedTimestampFields": list(DERIVED_TIMESTAMP_FIELDS),
            "reciprocalVerdictExempt": sorted(DURABLE.RECIPROCAL_REPORTS),
            "fullDocumentSelfHashStillVerified": True,
            "canonicalByteBasis": True,
            "acyclicEvidenceBinding": True,
            "attestationBoundReports": acyclic["attestedReportsBound"],
            "nonAttestedFilesChecked": acyclic["nonAttestedFilesChecked"],
            "readsUserLedgers": False,
            "persistsInMemoryChains": False,
            "unlocksNoGate": True,
        },
        "evidence": [{"name": item["name"], "sha256": item["sha256"],
                      "bytes": item["bytes"],
                      "selfHashDeclared": isinstance(item["doc"].get("rootSha256"), str),
                      "version": item["doc"].get("version")}
                     for item in items],
        "summary": {
            "checksTotal": len(checks),
            "checksPassed": sum(1 for c in checks if c["ok"]),
            "checksFailed": sum(1 for c in checks if not c["ok"]),
            "failedIds": [c["id"] for c in checks if not c["ok"]],
            "evidenceCount": diag["evidenceCount"],
            "selfHashChecked": diag["selfHashChecked"],
            "versionChecked": diag["versionChecked"],
            "gateSourcesChecked": diag["gateSourcesChecked"],
            "blockerSourcesChecked": diag["blockerSourcesChecked"],
            "evidenceMerkleRoot": diag["evidenceMerkleRoot"],
            "acyclicBindingOk": acyclic["ok"],
            "acyclicNonAttestedFilesChecked": acyclic["nonAttestedFilesChecked"],
        },
        "checks": checks,
        "selfTest": st,
        "drill": drill,
        "acyclicBinding": acyclic,
        "honestBoundary": {
            "releaseAttestationCrossReportVerifiable": True,
            "releaseAttestationDetectsDrift": True,
            "releaseAttestationAcyclicEvidenceBinding": True,
            "releaseAttestationUnlocksNoGate": True,
            "attestationIsNotCodeSignature": True,
            "externallyCertified": False,
            "ownerEvidenceCompleted": 0,
            "activePublicReleaseBlockers": 7,
            "productionReadinessGate": "blocked",
            "productionCollectionEnabled": False,
            "publicLaunchAllowed": False,
        },
        "unlocksNoGate": True,
    }
    doc["rootSha256"] = sha_hex(jdump({k: v for k, v in doc.items() if k != "rootSha256"}).encode("utf-8"))
    if write:
        DURABLE.atomic_write_text(REPORT_FILE, jdump(doc) + "\n")
    return doc


def proof_for(name):
    """Return an inclusion proof for one named evidence report."""
    items = load_evidence(HERE)
    if items is None:
        raise ValueError("evidence set incomplete")
    names = [item["name"] for item in items]
    if name not in names:
        raise ValueError("unknown evidence name")
    return inclusion_proof([(item["name"], item["sha256"]) for item in items],
                           names.index(name))


def verify():
    doc = build_report(write=False)
    stored = _read_doc(REPORT_FILE)
    expected = doc["rootSha256"]
    ok = (stored is not None
          and stored.get("rootSha256") == expected
          and stored.get("summary") == doc["summary"]
          and stored.get("acyclicBinding") == doc["acyclicBinding"]
          and stored.get("selfTest") == doc["selfTest"]
          and stored.get("drill") == doc["drill"]
          and stored.get("honestBoundary") == doc["honestBoundary"])
    return {"ok": ok, "evidenceCount": doc["summary"]["evidenceCount"],
            "selfHashChecked": doc["summary"]["selfHashChecked"],
            "evidenceMerkleRoot": doc["summary"]["evidenceMerkleRoot"],
            "rootSha256": expected}


def main():
    ap = argparse.ArgumentParser(description="Offline release evidence attestation")
    ap.add_argument("--write", action="store_true", help="write release_attestation.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    ap.add_argument("--proof", help="print inclusion proof for one evidence file")
    args = ap.parse_args()
    if args.proof:
        print(jdump(proof_for(args.proof)))
        return 0
    result = verify()
    if args.write:
        doc = build_report(write=True)
        result = verify()
        print(jdump({"written": REPORT_FILE, "rootSha256": doc["rootSha256"],
                     "verify": result}))
    else:
        print(jdump(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
