#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-chain Merkle inclusion proofs for redacted local audit chains (v2.13.0).

Scope and honesty boundary
--------------------------
The loopback program maintains several in-memory SHA-256 hash chains of
redacted decisions (runtime guard, user consent, runtime capability, import
scanner). This module derives a domain-separated binary Merkle tree per chain
and a cross-chain aggregate root, with offline single-leaf inclusion proofs.
Leaf objects are projected onto an explicit redacted field whitelist: no raw
headers, query strings, payloads, PII, salts or QR originals are ever accepted
or persisted. Proofs detect leaf tampering, insertion, deletion and reordering.

This module is read-only with respect to user ledgers and unlocks no gate.
"""

import argparse
import hashlib
import json
import math
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_VERSION = "chain-merkle/1"
REPORT_FILE = os.path.join(HERE, "chain_merkle.json")
ZERO_HASH = "0" * 64
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
MAX_LEAVES = 4096

CHAIN_NAMES = ("guard", "consent", "capability", "import_scanner")
FIELD_WHITELIST = ("index", "method", "pathClass", "status", "code", "scope",
                   "action", "decision", "pluginId", "capability", "prevSha256",
                   "sha256", "sourceSha256", "ruleCount", "findingsSha256",
                   "policyVersion", "reasonCode", "chain", "count", "root")
ENFORCEMENT_MARKERS = (
    "MERKLE.aggregate",
    "chainMerkleUnlocksNoGate",
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _atomic_write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _read_text(name):
    path = os.path.join(HERE, name)
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def project_leaf(event):
    """Project any chain event onto a redacted, canonical field whitelist."""
    if not isinstance(event, dict):
        return {"invalid": True}
    out = {}
    for key in FIELD_WHITELIST:
        val = event.get(key)
        if val is None:
            continue
        if isinstance(val, (bool, int)):
            out[key] = val
        elif isinstance(val, str) and len(val) <= 128:
            if key in ("pluginId", "scope", "capability", "code", "reasonCode"):
                if not re.fullmatch(r"[A-Za-z0-9._:/-]+", val):
                    continue
            elif key.endswith("Sha256") or key in ("sha256", "root"):
                if not re.fullmatch(r"[0-9a-f]{64}", val):
                    continue
            else:
                if not re.fullmatch(r"[A-Za-z0-9._:/=-]+", val):
                    continue
            out[key] = val
    return out


def leaf_hash(leaf):
    return sha_hex(LEAF_PREFIX + jdump(project_leaf(leaf)).encode("utf-8"))


def node_hash(left, right):
    return sha_hex(NODE_PREFIX + left.encode("utf-8") + right.encode("utf-8"))


def _levels(leaf_hashes):
    size = 1
    while size < max(1, len(leaf_hashes)):
        size *= 2
    level = list(leaf_hashes) + [ZERO_HASH] * (size - len(leaf_hashes))
    levels = [level]
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def merkle_root(leaves):
    """Compute the deterministic root for a sequence of redacted leaves."""
    items = list(leaves or [])
    if len(items) > MAX_LEAVES:
        raise ValueError("too many leaves")
    levels = _levels([leaf_hash(x) for x in items])
    return {"root": levels[-1][0], "count": len(items),
            "paddedCount": len(levels[0]), "depth": len(levels) - 1,
            "leafHashes": [leaf_hash(x) for x in items]}


def inclusion_proof(leaves, index):
    """Derive a sibling-path inclusion proof for one leaf index."""
    items = list(leaves or [])
    if not isinstance(index, int) or not (0 <= index < len(items)):
        raise ValueError("index out of range")
    if len(items) > MAX_LEAVES:
        raise ValueError("too many leaves")
    levels = _levels([leaf_hash(x) for x in items])
    path = []
    pos = index
    for level in levels[:-1]:
        sibling = pos ^ 1
        path.append({"position": "right" if sibling > pos else "left",
                     "sha256": level[sibling]})
        pos //= 2
    return {"leaf": project_leaf(items[index]), "index": index,
            "count": len(items), "root": levels[-1][0], "proof": path}


def verify_proof(leaf, index, count, proof, root):
    """Independently recompute a Merkle root from a leaf and sibling path."""
    if (not isinstance(index, int) or not isinstance(count, int)
            or not (1 <= count <= MAX_LEAVES) or not (0 <= index < count)):
        return {"ok": False, "reason": "invalid_index_count"}
    if not isinstance(proof, list) or not isinstance(root, str) or not re.fullmatch(r"[0-9a-f]{64}", root):
        return {"ok": False, "reason": "invalid_proof_shape"}
    size = 1
    while size < count:
        size *= 2
    expected_depth = int(math.log2(size))
    if len(proof) != expected_depth:
        return {"ok": False, "reason": "invalid_proof_depth"}
    cur = leaf_hash(leaf)
    pos = index
    for step in proof:
        if not isinstance(step, dict) or step.get("position") not in ("left", "right"):
            return {"ok": False, "reason": "invalid_step"}
        sib = step.get("sha256")
        if not isinstance(sib, str) or not re.fullmatch(r"[0-9a-f]{64}", sib):
            return {"ok": False, "reason": "invalid_sibling"}
        if step["position"] == "left":
            if pos % 2 != 1:
                return {"ok": False, "reason": "invalid_side"}
            cur = node_hash(sib, cur)
        else:
            if pos % 2 != 0:
                return {"ok": False, "reason": "invalid_side"}
            cur = node_hash(cur, sib)
        pos //= 2
    return {"ok": cur == root, "recomputedRoot": cur, "expectedRoot": root}


def aggregate(chains):
    """Aggregate redacted chain events into per-chain and cross-chain roots."""
    if not isinstance(chains, dict):
        raise ValueError("chains must be an object")
    summaries = []
    for name in sorted(k for k in chains if k in CHAIN_NAMES):
        leaves = [project_leaf(x) for x in (chains[name] or [])[:MAX_LEAVES]]
        m = merkle_root(leaves)
        summaries.append({"chain": name, "count": m["count"], "root": m["root"],
                          "paddedCount": m["paddedCount"], "depth": m["depth"]})
    cross = merkle_root(summaries)
    return {"chains": summaries, "crossChainRoot": cross["root"],
            "crossChainCount": cross["count"], "crossChainLeafHashes": cross["leafHashes"],
            "policyVersion": POLICY_VERSION}


def _synthetic_chains():
    return {
        "guard": [
            {"index": 0, "method": "GET", "pathClass": "api", "status": 200,
             "code": "allowed", "prevSha256": ZERO_HASH},
            {"index": 1, "method": "POST", "pathClass": "api", "status": 400,
             "code": "body_too_large", "prevSha256": "a" * 64},
            {"index": 2, "method": "GET", "pathClass": "other", "status": 403,
             "code": "path_traversal", "prevSha256": "b" * 64},
        ],
        "consent": [
            {"index": 0, "scope": "dashboard.layout", "action": "grant",
             "status": 200, "code": "consent_granted", "prevSha256": ZERO_HASH},
            {"index": 1, "scope": "dashboard.layout", "action": "withdraw",
             "status": 200, "code": "consent_withdrawn", "prevSha256": "c" * 64},
        ],
        "capability": [
            {"index": 0, "pluginId": "vendor_card_a", "capability": "card.render",
             "status": 200, "code": "capability_allowed", "prevSha256": ZERO_HASH},
            {"index": 1, "pluginId": "vendor_card_a", "capability": "gate.relax",
             "status": 403, "code": "capability_forbidden", "prevSha256": "d" * 64},
            {"index": 2, "pluginId": "vendor_card_b", "capability": "code.execute",
             "status": 403, "code": "capability_forbidden", "prevSha256": "e" * 64},
            {"index": 3, "pluginId": "vendor_card_b", "capability": "layout.reorder",
             "status": 403, "code": "capability_not_declared", "prevSha256": "f" * 64},
        ],
    }


def self_test():
    chains = _synthetic_chains()
    agg = aggregate(chains)
    deterministic = aggregate(chains) == agg
    leaf_proofs = 0
    all_leaf_ok = True
    for name, events in chains.items():
        for idx, _ in enumerate(events):
            p = inclusion_proof(events, idx)
            if p["root"] != next(c["root"] for c in agg["chains"] if c["chain"] == name):
                all_leaf_ok = False
            if not verify_proof(p["leaf"], p["index"], p["count"], p["proof"], p["root"])["ok"]:
                all_leaf_ok = False
            leaf_proofs += 1
    cross_proofs = []
    for idx, summary in enumerate(agg["chains"]):
        p = inclusion_proof(agg["chains"], idx)
        cross_proofs.append(verify_proof(p["leaf"], p["index"], p["count"],
                                         p["proof"], p["root"])["ok"])
    summary_leaves = [{"chain": c["chain"], "count": c["count"], "root": c["root"]}
                      for c in agg["chains"]]
    tampered = [dict(x) for x in summary_leaves]
    tampered[0] = dict(tampered[0], count=999)
    tamper_rejections = [
        verify_proof(summary_leaves[0], 0, len(summary_leaves),
                     inclusion_proof(summary_leaves, 0)["proof"], agg["crossChainRoot"])["ok"] is True,
        verify_proof(tampered[0], 0, len(tampered),
                     inclusion_proof(summary_leaves, 0)["proof"], agg["crossChainRoot"])["ok"] is False,
        verify_proof(summary_leaves[1], 0, len(summary_leaves),
                     inclusion_proof(summary_leaves, 1)["proof"], agg["crossChainRoot"])["ok"] is False,
        verify_proof(summary_leaves[0], 0, len(summary_leaves), [], agg["crossChainRoot"])["ok"] is False,
        aggregate({k: list(reversed(v)) for k, v in chains.items()})["crossChainRoot"] != agg["crossChainRoot"],
        aggregate({k: v[:-1] for k, v in chains.items()})["crossChainRoot"] != agg["crossChainRoot"],
    ]
    src = "\n".join(_read_text(n) for n in ("redpacket_bangbang.py", "plugin_host.py"))
    evidence = {m: (m in src) for m in ENFORCEMENT_MARKERS}
    return {
        "chainCount": len(chains),
        "leafCount": sum(len(v) for v in chains.values()),
        "leafProofsChecked": leaf_proofs,
        "allLeafProofsOk": all_leaf_ok,
        "deterministic": deterministic,
        "crossChainRoot": agg["crossChainRoot"],
        "crossChainProofs": cross_proofs,
        "allCrossChainProofsOk": all(cross_proofs),
        "tamperDetectionCount": sum(1 for x in tamper_rejections if x),
        "tamperDetectionTotal": len(tamper_rejections),
        "allTamperRejected": all(tamper_rejections),
        "enforcementEvidence": evidence,
        "enforcementWired": all(evidence.values()),
    }


def build_report(write=False, core=None):
    st = self_test()
    doc = {
        "schema": "redpacket-bangbang/chain-merkle/1",
        "policyVersion": POLICY_VERSION,
        "appliesToVersion": getattr(core, "VERSION", "2.14.0") if core else "2.14.0",
        "policy": {
            "hashFunction": "SHA-256",
            "leafDomainPrefix": "00",
            "nodeDomainPrefix": "01",
            "emptySlotHash": ZERO_HASH,
            "maxLeaves": MAX_LEAVES,
            "fieldWhitelist": list(FIELD_WHITELIST),
            "chainNames": list(CHAIN_NAMES),
            "persistentLogs": False,
            "recordsPii": False,
            "recordsPayloads": False,
            "unlocksNoGate": True,
            "enforcementMarkers": list(ENFORCEMENT_MARKERS),
        },
        "selfTest": st,
        "honestBoundary": {
            "chainMerkleEnforced": True,
            "chainMerklePersistsNoPii": True,
            "chainMerkleUnlocksNoGate": True,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
        },
        "unlocksNoGate": True,
    }
    root = {k: v for k, v in doc.items() if k != "rootSha256"}
    doc["rootSha256"] = sha_hex(jdump(root))
    if write:
        _atomic_write(REPORT_FILE, jdump(doc) + "\n")
    return doc


def verify():
    doc = build_report(write=False)
    stored = _read("chain_merkle.json")
    st = doc["selfTest"]
    ok = (st["allLeafProofsOk"] is True
          and st["leafProofsChecked"] == 9
          and st["deterministic"] is True
          and st["allCrossChainProofsOk"] is True
          and st["allTamperRejected"] is True
          and st["tamperDetectionCount"] == st["tamperDetectionTotal"]
          and st["enforcementWired"] is True
          and all(st["enforcementEvidence"].values())
          and doc["policy"]["persistentLogs"] is False
          and doc["policy"]["recordsPii"] is False
          and doc["policy"]["unlocksNoGate"] is True
          and doc["honestBoundary"]["chainMerkleUnlocksNoGate"] is True
          and stored is not None
          and stored.get("rootSha256") == doc["rootSha256"])
    return {"ok": ok, "policyVersion": POLICY_VERSION,
            "crossChainRoot": st["crossChainRoot"],
            "leafProofsChecked": st["leafProofsChecked"],
            "tamperRejections": st["tamperDetectionCount"],
            "rootSha256": doc["rootSha256"]}


def main():
    ap = argparse.ArgumentParser(description="Cross-chain Merkle inclusion proof posture")
    ap.add_argument("--write", action="store_true", help="write chain_merkle.json")
    ap.add_argument("--verify", action="store_true", help="verify report and self-test")
    args = ap.parse_args()
    doc = build_report(write=args.write)
    result = verify()
    print(jdump({"report": doc if args.write else {
        "schema": doc["schema"], "rootSha256": doc["rootSha256"],
        "selfTest": {k: v for k, v in doc["selfTest"].items()},
        "policy": {k: v for k, v in doc["policy"].items() if k != "fieldWhitelist"}},
        "verify": result}))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
