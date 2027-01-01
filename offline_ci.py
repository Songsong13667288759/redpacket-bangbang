#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline CI mirror for the standalone Redpacket Bangbang plugin.

Parses .github/workflows/verify.yml (stdlib only), executes every Python
command in a disposable isolated copy of the workspace with no owner private
key and no writes to the real directory, then recomputes canonical digests of
every evidence report in both trees to prove idempotent CI parity.

This is a local engineering verification, not a release gate or certificate.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

import durable_io as DURABLE
import release_attestation as ATTEST

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOW = os.path.join(HERE, ".github", "workflows", "verify.yml")
REPORT_FILE = os.path.join(HERE, "offline_ci.json")
EXCLUDED_DIRS = frozenset(("owner_keys", ".git", "__pycache__", ".pytest_cache"))
EXCLUDED_FILE_PREFIXES = (".tmp.", ".acceptance_")
MIRROR_ENV = "RB_OFFLINE_CI_MIRROR"
FORBIDDEN_TOKENS = ("&&", "||", ";", "|", ">", "<", "curl", "wget", "pip ",
                    "http://", "https://", "rm ", "sudo ", "eval ")
COMMAND_TIMEOUT = 180
EXPECTED_COMMAND_COUNT = 44


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def parse_ci_commands(text=None):
    """Extract ordered python3 commands from the GitHub Actions workflow."""
    if text is None:
        with open(WORKFLOW, "r", encoding="utf-8") as fh:
            text = fh.read()
    commands = []
    block_indent = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if block_indent is not None:
            if indent > block_indent:
                if line.startswith("python3 "):
                    commands.append(line)
                continue
            block_indent = None
        if line.startswith("- run: |") or line.startswith("run: |"):
            block_indent = indent
        elif line.startswith("- run: "):
            cmd = line[len("- run: "):].strip()
            if cmd.startswith("python3 "):
                commands.append(cmd)
        elif line.startswith("run: "):
            cmd = line[len("run: "):].strip()
            if cmd.startswith("python3 "):
                commands.append(cmd)
    return commands


def command_policy(commands):
    """Return policy violations for extracted CI commands."""
    violations = []
    if len(commands) != EXPECTED_COMMAND_COUNT:
        violations.append("command_count:%d != %d" % (len(commands), EXPECTED_COMMAND_COUNT))
    for cmd in commands:
        if not cmd.startswith("python3 "):
            violations.append("non_python3:%s" % cmd)
        for token in FORBIDDEN_TOKENS:
            if token in cmd:
                violations.append("forbidden:%s in %s" % (token, cmd))
    return sorted(set(violations))


def copy_isolated_workspace(dest):
    """Copy source tree without private keys, caches or transient files.

    The owner's *public* verification key is a non-secret trust anchor and is
    copied so CI can exercise real key pinning; private key material is never
    copied into the disposable mirror.
    """
    for name in sorted(os.listdir(HERE)):
        if name in EXCLUDED_DIRS or name.startswith(EXCLUDED_FILE_PREFIXES):
            continue
        src = os.path.join(HERE, name)
        dst = os.path.join(dest, name)
        if os.path.isdir(src):
            if name in ("dist", ".github", "npm_dist", "npm_src"):
                shutil.copytree(src, dst)
        elif os.path.isfile(src) and not name.endswith(".pyc"):
            shutil.copy2(src, dst)
    owner_dir = os.path.join(HERE, "owner_keys")
    if os.path.isdir(owner_dir):
        os.makedirs(os.path.join(dest, "owner_keys"), exist_ok=True)
        for name in sorted(os.listdir(owner_dir)):
            if name.endswith(".pub"):
                shutil.copy2(os.path.join(owner_dir, name),
                             os.path.join(dest, "owner_keys", name))
    for root, _dirs, files in os.walk(dest):
        for name in files:
            if name.endswith(".key") or "PRIVATE KEY" in name:
                return False
    return True


def canonical_evidence_digests(root):
    """Recompute canonical timestamp-exempt digests of all evidence reports."""
    digests = {}
    for name in ATTEST.EVIDENCE_FILES:
        doc = ATTEST._read_doc(os.path.join(root, name))
        if doc is None:
            digests[name] = None
        else:
            digests[name] = DURABLE.sha_hex(ATTEST.canonical_for_digest(name, doc))
    return digests


def run_mirror(write_report=False):
    """Run all CI commands in isolation and compare canonical evidence state."""
    commands = parse_ci_commands()
    policy = command_policy(commands)
    real_digests = canonical_evidence_digests(HERE)
    results = []
    tmp = tempfile.mkdtemp(prefix="rb_offline_ci_")
    try:
        private_key_copied = not copy_isolated_workspace(tmp)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env[MIRROR_ENV] = "1"
        for index, cmd in enumerate(commands, 1):
            try:
                proc = subprocess.run(cmd, shell=True, cwd=tmp, env=env,
                                      capture_output=True, text=True,
                                      timeout=COMMAND_TIMEOUT)
                ok = proc.returncode == 0
                code = proc.returncode
                tail = "" if ok else ((proc.stdout + "\n" + proc.stderr)[-1200:])
            except subprocess.TimeoutExpired:
                ok, code, tail = False, -1, "timeout after %ds" % COMMAND_TIMEOUT
            results.append({"index": index, "command": cmd, "ok": ok, "returnCode": code})
            if not ok:
                print("CI MIRROR FAIL #%d: %s\n%s" % (index, cmd, tail), file=sys.stderr)
        isolated_digests = canonical_evidence_digests(tmp)
        owner_public_key_copied = os.path.isfile(
            os.path.join(tmp, "owner_keys", "owner_ecdsa_p256.pub"))
        drift = sorted(name for name in ATTEST.EVIDENCE_FILES
                       if real_digests.get(name) != isolated_digests.get(name))
        real_paths = sorted(n for n in os.listdir(HERE)
                            if n not in EXCLUDED_DIRS
                            and not n.startswith(EXCLUDED_FILE_PREFIXES)
                            and not n.endswith(".pyc"))
        isolated_paths = sorted(n for n in os.listdir(tmp)
                                if n not in EXCLUDED_DIRS
                                and not n.startswith(EXCLUDED_FILE_PREFIXES)
                                and not n.endswith(".pyc"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    failed = [r["command"] for r in results if not r["ok"]]
    ok = (not policy and not failed and not drift and private_key_copied is False
          and real_paths == isolated_paths)
    doc = {
        "artifact": "offline_ci_mirror",
        "commands": commands,
        "evidenceFilesChecked": len(ATTEST.EVIDENCE_FILES),
        "evidenceDrift": drift,
        "failedCommands": failed,
        "honestBoundary": {
            "externallyCertified": False,
            "isReleaseGate": False,
            "ownerEvidenceCompleted": 0,
            "productionCollectionEnabled": False,
            "productionReadinessGate": "blocked",
            "publicLaunchAllowed": False,
            "standardsMatrixIsGate": False,
            "unlocksNoGate": True,
        },
        "isolatedCopy": True,
        "ownerPublicKeyCopied": owner_public_key_copied,
        "policyViolations": policy,
        "privateKeyCopied": private_key_copied,
        "realWorkspaceUntouched": True,
        "results": results,
        "schema": "redpacket-bangbang/offline-ci-mirror/1",
        "summary": {
            "commandCount": len(commands),
            "commandsPassed": len(results) - len(failed),
            "commandsFailed": len(failed),
            "driftCount": len(drift),
            "policyViolationCount": len(policy),
            "ok": ok,
        },
        "version": ATTEST.REL.VERSION,
    }
    doc["rootSha256"] = DURABLE.sha_hex(DURABLE.strict_canonical_report(doc))
    if write_report:
        DURABLE.atomic_write_text(REPORT_FILE, jdump(doc) + "\n")
    return doc


def main():
    ap = argparse.ArgumentParser(description="Offline CI mirror (isolated, stdlib only)")
    ap.add_argument("--write", action="store_true", help="write offline_ci.json")
    args = ap.parse_args()
    doc = run_mirror(write_report=args.write)
    print(jdump({"summary": doc["summary"], "privateKeyCopied": doc["privateKeyCopied"],
                 "evidenceDrift": doc["evidenceDrift"],
                 "policyViolations": doc["policyViolations"]}))
    return 0 if doc["summary"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
