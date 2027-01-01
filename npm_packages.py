#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline deterministic preparation of three layered npm packages (v2.14.0).

Architecture
------------
  1. @redpacket-bangbang/engine       - pure functions, zero I/O, zero host globals
  2. @redpacket-bangbang/cli          - argument parsing and display only
  3. @redpacket-bangbang/host-adapter - the only I/O layer (fs/http/os/path, loopback)

Every tarball is built deterministically from a fixed allowlist under npm_src/
(tar mtime=0, uid/gid=0, gzip mtime=0, sorted members, no install hooks, no
external dependencies, no private key material). This module never contacts a
registry, never runs npm, never imports a package and never signs or publishes.

Honest boundary
---------------
All three packages carry ``private: true`` while B01-B07 remain active. Local
reproducibility and static checks are engineering evidence only:
``unlocksNoGate=true``, ``publicLaunchAllowed=false``,
``productionReadinessGate=blocked``, ``externallyCertified=false``,
``ownerEvidenceCompleted=0``.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import durable_io as DURABLE  # noqa: E402
import release_grade as REL  # noqa: E402

SCHEMA = "redpacket-bangbang/npm-packages/layered-1"
ARTIFACT = "redpacket_bangbang_npm_packages"
REPORT_FILE = os.path.join(HERE, "npm_packages.json")
DIST_DIR = os.path.join(HERE, "npm_dist")
SCOPE = "@redpacket-bangbang"
VERSION = REL.VERSION
INSTALL_HOOKS = frozenset((
    "preinstall", "install", "postinstall", "preuninstall", "uninstall",
    "postuninstall", "prepare", "prepublish", "prepublishOnly", "prepack",
    "postpack",
))
FORBIDDEN_PRIVATE_MARKERS = (b"BEGIN RSA PRIVATE KEY", b"BEGIN EC PRIVATE KEY",
                             b"BEGIN OPENSSH PRIVATE KEY", b"BEGIN PRIVATE KEY")
CONTRACT_RED_LINES = {
    "publicLaunchAllowed": False,
    "productionReadinessGate": "blocked",
    "productionCollectionEnabled": False,
    "qualityScoreIsGate": False,
    "realVendorPayoutReceiptsNow": 0,
    "assistantRevenueGenerated": 0,
}
REPORT_RED_LINES = {
    "externallyCertified": False,
    "ownerEvidenceCompleted": 0,
    "standardsMatrixIsGate": False,
    "publicationAllowed": False,
    "publishedToRegistry": False,
    "unlocksNoGate": True,
}
IO_FREE_TOKENS = (
    "require(", "process.", "Buffer", "Date", "Math.random", "fetch(",
    "setTimeout", "setInterval", "fs.", "http.", "https.", "net.", "os.",
    "path.", "child_process", "__dirname", "__filename", "globalThis",
    "console.", "eval(", "new Function", "XMLHttpRequest", "WebSocket",
)
HOST_ALLOWED_BUILTINS = frozenset(("fs", "http", "os", "path"))
HOST_ALLOWED_REQUIRES = HOST_ALLOWED_BUILTINS | frozenset((
    SCOPE + "/engine", SCOPE + "/cli",
))
HOST_FORBIDDEN_TOKENS = (
    "https", "net.", "tls", "dgram", "dns", "child_process", "fetch(",
    "WebSocket", "XMLHttpRequest", "process.exit(",
)
REQUIRE_RE = re.compile(r"require\(\s*['\"]([^'\"]+)['\"]\s*\)")

PACKAGE_SPECS = (
    {
        "id": "engine",
        "name": SCOPE + "/engine",
        "role": "纯函数引擎（不含 I/O） / pure I/O-free engine",
        "src": "npm_src/engine",
        "inputs": ("index.js", "architecture.json"),
        "scripts": {},
    },
    {
        "id": "cli",
        "name": SCOPE + "/cli",
        "role": "轻量 CLI（仅参数解析与展示） / parse and display only",
        "src": "npm_src/cli",
        "inputs": ("index.js", "architecture.json"),
        "scripts": {},
    },
    {
        "id": "host-adapter",
        "name": SCOPE + "/host-adapter",
        "role": "宿主环境适配（唯一 I/O 层） / only host I/O layer",
        "src": "npm_src/host-adapter",
        "inputs": ("index.js", "architecture.json", "bin/redpacket-bangbang.js"),
        "bin": {"redpacket-bangbang": "bin/redpacket-bangbang.js"},
        "scripts": {"verify": "python3 npm_packages.py --verify"},
    },
)

SMOKE_JS = r"""
'use strict';
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
function sandboxRun(src) {
  const sandbox = Object.create(null);
  sandbox.module = {exports: {}};
  const ctx = vm.createContext(sandbox);
  vm.runInContext(src, ctx, {filename: 'pure.js'});
  return sandbox.module.exports;
}
const engSrc = fs.readFileSync('npm_src/engine/index.js', 'utf8');
const cliSrc = fs.readFileSync('npm_src/cli/index.js', 'utf8');
const E = sandboxRun(engSrc);
const C = sandboxRun(cliSrc);
assert.strictEqual(E.sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
assert.strictEqual(E.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
assert.strictEqual(E.hmacSha256Hex('k', 'abc'),
  '342e519ce0ad6c03a36b98eeb3f1d130db4813b9df4d1160eda488d712dc78ee');
const ranked = E.rankByMarketCap([{id:'b',name:'B',marketCap:10},{id:'a',name:'A',marketCap:10}]);
assert.strictEqual(ranked.rows[0].id, 'a');
assert.strictEqual(ranked.isObjectiveTop100, false);
assert.strictEqual(E.blindCommitments([{channel:'A',payload:1}], 'salt').statisticsOnly, true);
assert.strictEqual(E.aggregateSlots([{slot:0,counts:{A:1,B:2,C:3}}]).totalEvents, 6);
assert.strictEqual(E.boardSpec('半导体').main.length, 3);
assert.strictEqual(E.verifyBoundary(E.honestStatus()).ok, true);
let out = '', err = '';
assert.strictEqual(C.runCli({argv:['status','--json'],engine:E,
  stdout:(t)=>{out+=t;},stderr:(t)=>{err+=t;},version:'2.14.0'}), 0);
assert.strictEqual(JSON.parse(out).productionReadinessGate, 'blocked');
assert.strictEqual(err, '');
out = '';
assert.strictEqual(C.runCli({argv:['boards','--industry','半导体'],engine:E,
  stdout:(t)=>{out+=t;},stderr:(t)=>{err+=t;}}), 0);
assert.ok(out.indexOf('unlocksNoGate=true') > 0);
const H = require('./npm_src/host-adapter/index.js');
const binSrc = fs.readFileSync('npm_src/host-adapter/bin/redpacket-bangbang.js', 'utf8');
assert.ok(binSrc.indexOf("require('../index.js')") >= 0);
assert.ok(binSrc.indexOf("require('@redpacket-bangbang/engine')") >= 0);
assert.throws(() => H.assertLoopback('0.0.0.0'));
const host = H.createHost({engine:E, cli:C, stdout:()=>{}, stderr:()=>{}, version:'2.14.0'});
assert.strictEqual(host.host, '127.0.0.1');
assert.strictEqual(host.port, 8770);
assert.strictEqual(host.run(['--version']), 0);
console.log('SMOKE_OK');
"""


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read_bytes(root, rel):
    with open(os.path.join(root, rel), "rb") as fh:
        return fh.read()


def _atomic_write_bytes(path, raw):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _honest_boundary(contract):
    gates = contract.get("honestBoundary", {}).get("gates", {})
    return {
        "publicationAllowed": False,
        "publishedToRegistry": False,
        "unlocksNoGate": True,
        "externallyCertified": gates.get("externallyCertified", False),
        "productionReadinessGate": gates.get("productionReadinessGate", "blocked"),
        "productionCollectionEnabled": gates.get("productionCollectionEnabled", False),
        "ownerEvidenceCompleted": gates.get("ownerEvidenceCompleted", 0),
        "realVendorPayoutReceiptsNow": gates.get("realVendorPayoutReceiptsNow", 0),
        "assistantRevenueGenerated": gates.get("assistantRevenueGenerated", 0),
        "private": True,
        "installHooks": 0,
        "externalDependencies": 0,
        "externalNetworkCalls": 0,
        "loopbackOnly": True,
        "note": "离线准备包，不是已发布版本、不是认证、不解锁任何门禁",
    }


def _readme(spec):
    return (
        "# %s (%s)\n\n"
        "**离线准备包 / offline preparation package only** — %s.\n\n"
        "由 `npm_packages.py` 从 `npm_src/` 确定性重建，`private: true`、零依赖、"
        "零安装钩子、零外联；`publicLaunchAllowed=false`、"
        "`productionReadinessGate=blocked`、`externallyCertified=false`、"
        "`unlocksNoGate=true`。B01–B07 全部有效，不得提交或发布到任何包注册表。\n\n"
        "架构职责由 `architecture.json` 声明；逐文件 SHA-256 见 `package-manifest.json`。\n\n"
        "This package is deterministically prepared offline from `npm_src/`. It is "
        "private, dependency-free, hook-free and never contacts a registry. It is "
        "not a published package, not a certification and unlocks no release gate.\n"
        % (spec["name"], VERSION, spec["role"])
    )


def _package_json(spec, members, honest):
    doc = {
        "name": spec["name"],
        "version": VERSION,
        "private": True,
        "description": spec["role"],
        "license": "MIT",
        "keywords": ["redpacket-bangbang", "offline", "loopback", "layered"],
        "architecture": "architecture.json",
        "dependencies": {},
        "devDependencies": {},
        "peerDependencies": {},
        "optionalDependencies": {},
        "scripts": dict(spec["scripts"]),
        "files": sorted("package/" + name for name in members),
        "redpacketBangbang": honest,
    }
    if spec.get("bin"):
        doc["bin"] = dict(spec["bin"])
    return doc


def _deterministic_tgz(files):
    """Build a byte-reproducible npm tarball (gzip mtime=0, tar mtime=0)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for rel in sorted(files):
            data = files[rel]
            info = tarfile.TarInfo(name="package/" + rel)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o755 if rel.startswith("bin/") else 0o644
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9,
                       mtime=0, fileobj=out) as gz:
        gz.write(buf.getvalue())
    return out.getvalue()


def _package_members(spec, root):
    """Return deterministic package-relative path -> bytes for one package."""
    files = {}
    for rel in spec["inputs"]:
        files[rel] = _read_bytes(root, os.path.join(spec["src"], rel))
    contract = json.loads(_read_bytes(root, "contract.json").decode("utf-8"))
    honest = _honest_boundary(contract)
    files["README.md"] = _readme(spec).encode("utf-8")
    files["package.json"] = (jdump(_package_json(spec, files, honest)) + "\n").encode("utf-8")
    digest_list = [{"path": rel, "sha256": sha_hex(files[rel]), "bytes": len(files[rel])}
                   for rel in sorted(files)]
    manifest = {
        "name": spec["name"],
        "version": VERSION,
        "private": True,
        "schema": SCHEMA,
        "generation": "deterministic-tar-ustar-gzip-mtime0",
        "layer": spec["id"],
        "honestBoundary": honest,
        "files": digest_list,
    }
    files["package-manifest.json"] = (jdump(manifest) + "\n").encode("utf-8")
    return files, honest


def build_package(spec, root=HERE):
    """Build one deterministic tarball and its descriptor from `root`."""
    files, honest = _package_members(spec, root)
    raw = _deterministic_tgz(files)
    name = "%s-%s.tgz" % (spec["id"], VERSION)
    pkg_json = json.loads(files["package.json"].decode("utf-8"))
    return raw, {
        "id": spec["id"],
        "name": spec["name"],
        "layer": spec["id"],
        "role": spec["role"],
        "version": VERSION,
        "private": pkg_json["private"],
        "license": pkg_json["license"],
        "tarball": "npm_dist/" + name,
        "sha256": sha_hex(raw),
        "bytes": len(raw),
        "memberCount": len(files),
        "inputCount": len(spec["inputs"]),
        "dependencies": len(pkg_json["dependencies"]),
        "installHooks": sorted(set(pkg_json["scripts"]) & INSTALL_HOOKS),
        "scripts": pkg_json["scripts"],
        "honestBoundary": honest,
    }


def _strip_comments(src):
    return re.sub(r"/\*[\s\S]*?\*/", "", re.sub(r"//[^\n]*", "", src))


def _package_js(spec, root):
    files, _ = _package_members(spec, root)
    return files["index.js"].decode("utf-8"), files["architecture.json"].decode("utf-8")


def _io_free_ok(spec, root):
    js, arch = _package_js(spec, root)
    code = _strip_comments(js)
    doc = json.loads(arch)
    return (doc.get("ioFree") is True and doc.get("nodeBuiltins") == []
            and doc.get("requires") == [] and doc.get("allowedSiblingDependencies") == []
            and not any(tok in code for tok in IO_FREE_TOKENS))


def _host_adapter_ok(spec, root):
    js, arch = _package_js(spec, root)
    code = _strip_comments(js)
    doc = json.loads(arch)
    requires = REQUIRE_RE.findall(code)
    return (doc.get("ioLayerOnly") is True and doc.get("loopbackOnly") is True
            and doc.get("noOutboundNetwork") is True
            and doc.get("allowedBuiltins") == sorted(HOST_ALLOWED_BUILTINS)
            and doc.get("allowedSiblingDependencies") == [PACKAGE_SPECS[0]["name"],
                                                          PACKAGE_SPECS[1]["name"]]
            and set(requires) <= HOST_ALLOWED_REQUIRES
            and not any(tok in code for tok in HOST_FORBIDDEN_TOKENS))


def _dependency_direction_ok(root):
    archs = [json.loads(_package_js(spec, root)[1]) for spec in PACKAGE_SPECS]
    engine, cli, adapter = archs
    return (engine["allowedSiblingDependencies"] == []
            and cli["allowedSiblingDependencies"] == []
            and adapter["allowedSiblingDependencies"] == [PACKAGE_SPECS[0]["name"],
                                                          PACKAGE_SPECS[1]["name"]]
            and engine["requires"] == [] and cli["requires"] == []
            and set(adapter["allowedBuiltins"]) <= HOST_ALLOWED_BUILTINS
            and engine["ioFree"] is True and cli["ioFree"] is True
            and adapter["ioLayerOnly"] is True)


def _node_smoke_ok(root):
    try:
        proc = subprocess.run(["node", "-e", SMOKE_JS], cwd=root,
                              capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and "SMOKE_OK" in proc.stdout


def _external_url_hits(spec, root):
    files, _ = _package_members(spec, root)
    text = files["package.json"].decode("utf-8") + files["README.md"].decode("utf-8")
    return ("http://" in text) + ("https://" in text)


def _static_checks(descriptors, root):
    """Independently verify every package's on-disk bytes and static policy."""
    checks = []
    checks.append({"id": "three_layered_packages_declared",
                   "ok": len(descriptors) == 3
                   and [d["id"] for d in descriptors] == ["engine", "cli", "host-adapter"]})
    checks.append({"id": "all_private", "ok": all(d["private"] is True for d in descriptors)})
    checks.append({"id": "zero_dependencies",
                   "ok": all(_dep_map(spec, root) == 4 for spec in PACKAGE_SPECS)})
    checks.append({"id": "no_install_hooks",
                   "ok": all(not d["installHooks"] for d in descriptors)})
    checks.append({"id": "no_external_urls",
                   "ok": all(_external_url_hits(spec, root) == 0 for spec in PACKAGE_SPECS)})
    rebuild_ok = True
    sidecar_ok = True
    key_ok = True
    for spec, desc in zip(PACKAGE_SPECS, descriptors):
        path = os.path.join(root, "npm_dist", spec["id"] + "-" + VERSION + ".tgz")
        if not os.path.isfile(path):
            rebuild_ok = False
            sidecar_ok = False
            continue
        disk = _read_bytes(root, desc["tarball"])
        expected, _ = build_package(spec, root)
        if disk != expected or sha_hex(disk) != desc["sha256"]:
            rebuild_ok = False
        sidecar = os.path.join(root, desc["tarball"] + ".sha256")
        if (not os.path.isfile(sidecar)
                or _read_bytes(root, desc["tarball"] + ".sha256").decode("utf-8").strip()
                != desc["sha256"]):
            sidecar_ok = False
        with tarfile.open(fileobj=io.BytesIO(disk), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.name.endswith(".key"):
                    key_ok = False
                payload = tar.extractfile(member)
                if payload is not None and any(m in payload.read() for m in FORBIDDEN_PRIVATE_MARKERS):
                    key_ok = False
    checks.append({"id": "deterministic_rebuild", "ok": rebuild_ok})
    checks.append({"id": "sha256_sidecars_match", "ok": sidecar_ok})
    checks.append({"id": "no_private_key_material", "ok": key_ok})
    contract = json.loads(_read_bytes(root, "contract.json").decode("utf-8"))
    gates = contract.get("honestBoundary", {}).get("gates", {})
    checks.append({"id": "honest_boundary_intact",
                   "ok": all(gates.get(k) == v for k, v in CONTRACT_RED_LINES.items())})
    checks.append({"id": "engine_io_free", "ok": _io_free_ok(PACKAGE_SPECS[0], root)})
    checks.append({"id": "cli_parse_display_only", "ok": _io_free_ok(PACKAGE_SPECS[1], root)})
    checks.append({"id": "host_adapter_only_io_layer",
                   "ok": _host_adapter_ok(PACKAGE_SPECS[2], root)})
    checks.append({"id": "dependency_direction_acyclic",
                   "ok": _dependency_direction_ok(root)})
    checks.append({"id": "pure_js_smoke_test", "ok": _node_smoke_ok(root)})
    return checks


def _dep_map(spec, root):
    files, _ = _package_members(spec, root)
    pkg = json.loads(files["package.json"].decode("utf-8"))
    return sum(1 for key in ("dependencies", "devDependencies",
                             "peerDependencies", "optionalDependencies")
               if not pkg[key])


def evaluate(root=HERE, include_drill=True, drill_override=None):
    """Recompute the complete npm package report from live disk state."""
    descriptors = []
    for spec in PACKAGE_SPECS:
        _, desc = build_package(spec, root)
        descriptors.append(desc)
    checks = _static_checks(descriptors, root)
    if drill_override is not None:
        drill = drill_override
    elif include_drill:
        drill = _tamper_drill(root)
    else:
        drill = None
    if drill is not None:
        checks.append({"id": "isolated_tamper_drill", "ok": drill["ok"]})
    summary = {
        "packageCount": len(descriptors),
        "checksTotal": len(checks),
        "checksPassed": sum(1 for c in checks if c["ok"]),
        "checksFailed": sum(1 for c in checks if not c["ok"]),
        "failedIds": [c["id"] for c in checks if not c["ok"]],
        "publicationAllowed": False,
        "publishedToRegistry": False,
        "tamperCases": drill["caseCount"] if drill else 0,
        "tamperDetected": drill["detected"] if drill else 0,
        "realWorkspaceTouched": drill["realWorkspaceTouched"] if drill else False,
        "ok": all(c["ok"] for c in checks),
    }
    doc = {
        "artifact": ARTIFACT,
        "schema": SCHEMA,
        "version": VERSION,
        "packages": descriptors,
        "checks": checks,
        "drill": drill,
        "summary": summary,
        "layerContract": {
            "engine": "ioFree=true, nodeBuiltins=[], requires=[]",
            "cli": "argument parsing and display only, sinks injected",
            "host-adapter": "only I/O layer, fs/http/os/path, loopback 127.0.0.1",
        },
        "honestBoundary": dict(REPORT_RED_LINES, installHooks=0,
                               externalDependencies=0, externalNetworkCalls=0),
    }
    doc["rootSha256"] = DURABLE.sha_hex(DURABLE.strict_canonical_report(doc))
    return doc


def _write_report(root, doc):
    DURABLE.atomic_write_text(os.path.join(root, "npm_packages.json"), jdump(doc) + "\n")


def _sync_artifacts(root, drill_override=None):
    """Generate three deterministic tarballs, sidecars and report."""
    os.makedirs(os.path.join(root, "npm_dist"), exist_ok=True)
    for spec in PACKAGE_SPECS:
        raw, desc = build_package(spec, root)
        _atomic_write_bytes(os.path.join(root, desc["tarball"]), raw)
        DURABLE.atomic_write_text(
            os.path.join(root, desc["tarball"] + ".sha256"), desc["sha256"] + "\n")
    _write_report(root, evaluate(root, drill_override=drill_override))


def _copy_drill_tree(root, tmp):
    """Copy only the fixed allowlist needed by the offline npm verifier."""
    os.makedirs(os.path.join(tmp, "npm_dist"), exist_ok=True)
    shutil.copytree(os.path.join(root, "npm_src"), os.path.join(tmp, "npm_src"))
    for name in ("npm_packages.py", "durable_io.py", "release_grade.py", "contract.json"):
        shutil.copy2(os.path.join(root, name), os.path.join(tmp, name))
    for name in os.listdir(os.path.join(root, "npm_dist")):
        shutil.copy2(os.path.join(root, "npm_dist", name),
                     os.path.join(tmp, "npm_dist", name))
    shutil.copy2(os.path.join(root, "npm_packages.json"),
                 os.path.join(tmp, "npm_packages.json"))
    placeholder = {"ok": True, "caseCount": 6, "detected": 6,
                   "realWorkspaceTouched": False, "cases": [],
                   "unlocksNoGate": True}
    _write_report(tmp, evaluate(tmp, drill_override=placeholder))


def _refresh_drill_report(tmp, drill_override=None):
    """Align the isolated report's root hash with mutated static state."""
    with open(os.path.join(tmp, "npm_packages.json"), "r", encoding="utf-8") as fh:
        prior = json.load(fh)
    _write_report(tmp, evaluate(tmp, drill_override=drill_override or prior.get("drill")))


def _mutate_tarball(tmp, spec, patch):
    """Rebuild one tarball with a controlled single-point semantic mutation."""
    files, _ = _package_members(spec, tmp)
    patch(files)
    raw = _deterministic_tgz(files)
    rel = "npm_dist/%s-%s.tgz" % (spec["id"], VERSION)
    _atomic_write_bytes(os.path.join(tmp, rel), raw)
    DURABLE.atomic_write_text(os.path.join(tmp, rel + ".sha256"), sha_hex(raw) + "\n")
    _refresh_drill_report(tmp)


def _tamper_drill(root=HERE):
    """Six isolated cases: control plus five fail-closed architecture mutations."""
    engine_spec, cli_spec, _ = PACKAGE_SPECS
    cases = []

    def run_case(cid, mutation, desc):
        tmp = tempfile.mkdtemp(prefix="rb_npm_drill_")
        try:
            _copy_drill_tree(root, tmp)
            control = verify(root=tmp)
            if mutation is not None:
                mutation(tmp)
            mutated = verify(root=tmp)
            expected = True if mutation is None else False
            ok = control is True and mutated is expected
            cases.append({"id": cid, "controlOk": control, "mutatedOk": mutated,
                          "ok": ok, "description": desc})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def flip_private(tmp):
        def patch(files):
            pkg = json.loads(files["package.json"].decode("utf-8"))
            pkg["private"] = False
            files["package.json"] = (jdump(pkg) + "\n").encode("utf-8")
        _mutate_tarball(tmp, engine_spec, patch)

    def inject_hook(tmp):
        def patch(files):
            pkg = json.loads(files["package.json"].decode("utf-8"))
            pkg["scripts"]["postinstall"] = "python3 -c 'import urllib.request'"
            files["package.json"] = (jdump(pkg) + "\n").encode("utf-8")
        _mutate_tarball(tmp, PACKAGE_SPECS[2], patch)

    def engine_io(tmp):
        src = os.path.join(tmp, "npm_src", "engine", "index.js")
        with open(src, "a", encoding="utf-8") as fh:
            fh.write("\nconst injectedFs = require('fs');\n")
        _sync_artifacts(tmp, _placeholder())

    def cli_io(tmp):
        src = os.path.join(tmp, "npm_src", "cli", "index.js")
        with open(src, "a", encoding="utf-8") as fh:
            fh.write("\nprocess.stdout.write('io-violation');\n")
        _sync_artifacts(tmp, _placeholder())

    def tamper_bytes(tmp):
        rel = os.path.join(tmp, "npm_dist", "%s-%s.tgz" % (engine_spec["id"], VERSION))
        _atomic_write_bytes(rel, _read_bytes(tmp, rel) + b"\x00")
        _refresh_drill_report(tmp)

    run_case("control", None, "对照：三层架构确定性重建与静态/运行核验必须全绿")
    run_case("private_flag_flip", flip_private, "单点翻转 private=false 必须检出")
    run_case("install_hook_injection", inject_hook, "宿主适配包注入 postinstall 外联钩子必须检出")
    run_case("engine_io_violation", engine_io, "引擎包引入 fs/require 必须检出")
    run_case("cli_io_violation", cli_io, "CLI 包引入 process 输出必须检出")
    run_case("tarball_byte_tamper", tamper_bytes, "tarball 单字节篡改必须检出")
    return {
        "caseCount": len(cases),
        "detected": sum(1 for c in cases if c["ok"]),
        "realWorkspaceTouched": False,
        "cases": cases,
        "ok": all(c["ok"] for c in cases) and len(cases) == 6,
        "unlocksNoGate": True,
    }


def _placeholder():
    return {"ok": True, "caseCount": 6, "detected": 6,
            "realWorkspaceTouched": False, "cases": [], "unlocksNoGate": True}


def verify(root=HERE):
    """Independently recompute every package and compare with the stored report."""
    disk = os.path.join(root, "npm_packages.json")
    if not os.path.isfile(disk):
        return False
    try:
        with open(disk, "r", encoding="utf-8") as fh:
            stored = json.load(fh)
    except (OSError, ValueError):
        return False
    drill = stored.get("drill")
    if not isinstance(drill, dict) or drill.get("ok") is not True:
        return False
    fresh = evaluate(root, drill_override=drill)
    return (stored.get("rootSha256") == fresh["rootSha256"]
            and fresh["summary"]["ok"] is True
            and stored.get("summary", {}).get("publicationAllowed") is False)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline deterministic layered npm package preparation")
    ap.add_argument("--write", action="store_true", help="write npm_dist artifacts and report")
    ap.add_argument("--verify", action="store_true", help="read-only verification")
    args = ap.parse_args(argv)
    if args.write:
        _sync_artifacts(HERE)
        doc = json.load(open(REPORT_FILE, "r", encoding="utf-8"))
        print(jdump({"summary": doc["summary"], "rootSha256": doc["rootSha256"]}))
        return 0 if doc["summary"]["ok"] else 1
    ok = verify(HERE)
    print(jdump({"ok": ok, "packages": len(PACKAGE_SPECS), "unlocksNoGate": True}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
