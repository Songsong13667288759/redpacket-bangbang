#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""有序收录、发布与上线准备引擎（海外 + 国内）/ Gated rollout readiness engine.

本模块仅离线、纯标准库、只读核验并写出一份确定性准备报告；它不联网、不提交
任何目录、不发布任何包、不代签、不代收资金、不放宽任何安全红线。

Honest boundary: this module never submits to a directory, never publishes a
package, never unlocks a gate, and never claims external certification. All
channels remain assistant-submission=false; the npm_registry channel records
the owner's direct publication as a separate offline mirror fact while
B01-B07 remain active. `unlocksNoGate=true` applies to every local result.
"""
import argparse
import ast
import hashlib
import json
import os
import shutil
import tempfile

import durable_io as DURABLE

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_FILE = os.path.join(HERE, "rollout_readiness.json")
SCHEMA = "redpacket-bangbang/rollout-readiness/1"
VERSION = "2.14.0"
ARTIFACT = "redpacket_bangbang_rollout_readiness"

BLOCKER_IDS = ("B01", "B02", "B03", "B04", "B05", "B06", "B07")
MCP_BLOCKER_DEPS = ("B01", "B02", "B03", "B04", "B05", "B06", "B07")
RED_LINES = {
    "productionCollectionEnabled": False,
    "productionReadinessGate": "blocked",
    "publicLaunchAllowed": False,
    "externallyCertified": False,
    "ownerEvidenceCompleted": 0,
    "standardsMatrixIsGate": False,
    "qualityScoreIsGate": False,
    "realVendorPayoutReceiptsNow": 0,
    "assistantRevenueGenerated": 0,
}
ALLOWED_LOCAL_IMPORTS = frozenset(("durable_io",))

# Owner-authorized direct npm publication on 2027-01-01 (verified read-only from
# the public registry). Kept as a static offline mirror record: this module never
# contacts npm, and publication does not relax B01-B07 or production gates.
OWNER_PUBLISHED_NPM = (
    {"name": "@redpacket-bangbang/engine", "version": "2.14.0",
     "publishedAt": "2027-01-01T00:54:28.401Z",
     "shasum": "0a33bf5ceb336f670ece8387a359bc5a81d5bb1f",
     "integrity": "sha512-vCPmfo+wFv5vRlfU+KwWckh574lDiLBaZou20ZnPZmTIqOUH9hGTzXoK0LnudgbunFkJ/ZBQNkwtM5Gtr4jVTw==",
     "publishedSha256": "c7d0ca107b6f5706f5e29ef489ed30c489ec64e8a133036425dd0579fc84107f",
     "sourceVerifiedSha256": "6bc99f5d93f4da2aa43db5a414e42fa7ead1c92f64807ba4c987aa1e582901e4"},
    {"name": "@redpacket-bangbang/cli", "version": "2.14.0",
     "publishedAt": "2027-01-01T00:53:30.235Z",
     "shasum": "840e9e1672bcf51bd18665e140378bc76309b96c",
     "integrity": "sha512-WTRQJ5tJVccyKjIWZqmgA7UY/4B7aIXdb7BOVdo6LM9gk8vFGfyp9Xg2N4HKiXzQmsC53nq6BahB/2aeF9uKxQ==",
     "publishedSha256": "97112c7e9ea9dcdd2d6c5b5374e142055965416d5fe795165e0acbfc2571616a",
     "sourceVerifiedSha256": "9241637bbe5508a9319ea7798cfbc77a61a852738e3f7ec3b921f88c958650b4"},
    {"name": "@redpacket-bangbang/host-adapter", "version": "2.14.0",
     "publishedAt": "2027-01-01T00:53:11.720Z",
     "shasum": "11b42df66058243d9287f7756dd099ce7a0507a4",
     "integrity": "sha512-/N6QtButNUdokYVxwT1BMb9seD0UrgqeHA7yrShEFO+0lr8eP31XczWfscR+i1BVy4a1EgZs3p3iRE7zYMECjg==",
     "publishedSha256": "81a2b8875d3f9cf8e307f4dc604441d7c47471f420c5a5edb8c136b4cbc2c749",
     "sourceVerifiedSha256": "0ae1396e132e0ce8debefe7e7c11f784cae36d3b1f48fc1f2ef17fad2142e336"},
)


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read(root, name):
    path = os.path.join(root, name)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _owner_evidence_complete(root):
    """Independently verify imported owner B04/B05 evidence without network calls."""
    doc = _read(root, "owner_evidence.json")
    if not doc:
        return False
    stripped = {k: v for k, v in doc.items() if k != "rootSha256"}
    if doc.get("rootSha256") != sha_hex(jdump(stripped)):
        return False
    b04 = doc.get("b04", [])
    b05 = doc.get("b05", {})
    if not isinstance(b04, list) or not b04 or not isinstance(b05, dict):
        return False
    for platform in ("macos", "windows", "linux"):
        if platform not in b05:
            return False
        for key in ("notarizationReceipt", "deviceMatrix"):
            ev = b05[platform].get(key, {})
            if not _evidence_file_ok(root, ev):
                return False
    for row in b04:
        if not _evidence_file_ok(root, row.get("evidence", {})):
            return False
    return True


def _evidence_file_ok(root, ev):
    path = ev.get("path")
    digest = ev.get("sha256")
    if not isinstance(path, str) or not isinstance(digest, str):
        return False
    full = path if os.path.isabs(path) else os.path.join(root, path)
    if not os.path.isfile(full):
        return False
    with open(full, "rb") as fh:
        return sha_hex(fh.read()) == digest


def _owner_actions():
    """Ordered owner-only actions; the program never performs or fabricates them."""
    return [
        {"order": 1, "blocker": "B04", "ownerCommand":
         "python3 owner_evidence.py --import-b04 --document <signed-dpia.pdf> "
         "--reviewer <counsel> --jurisdiction <EU/US/CN> --scope <scope> --date YYYY-MM-DD",
         "purpose": "导入合格法律/隐私审查真实文档，解决 B04 人工认证"},
        {"order": 2, "blocker": "B05", "ownerCommand":
         "python3 owner_evidence.py --import-b05 --platform <macos|windows|linux> "
         "--certificate-fingerprint <hex> --notarization-receipt <file> --device-matrix <csv>",
         "purpose": "导入三平台真实签名证书、公证回执与真机矩阵，解决 B05 人工认证"},
        {"order": 3, "blocker": "B01", "ownerCommand":
         "在法律、支付与厂商授权齐备后由所有者自行开启生产采集与真实到账回执",
         "purpose": "建立唯一合法排序键（经独立核验的真实厂商红包到账回执匿名汇总）"},
        {"order": 4, "blocker": "B06", "ownerCommand":
         "按 receipt_appeal_spec.json 运行可审计回执闭环与争议申诉流程",
         "purpose": "保障用户明示导入、申诉与数据主权闭环"},
        {"order": 5, "blocker": "B03", "ownerCommand":
         "为外部厂商只读通道单独设计托管、TLS、认证授权与隔离评审",
         "purpose": "把仅回环的占位通道升级为合规只读外部通道"},
        {"order": 6, "blocker": "B02", "ownerCommand":
         "所有者签字放行并委托独立安全/合规复核，决定公开上线",
         "purpose": "在其余阻塞闭合后由人工裁决 publicLaunchAllowed"},
        {"order": 7, "blocker": "B07", "ownerCommand":
         "确保市场研究快照永不并入用户榜或公开宣称",
         "purpose": "保持事实、推断与待验证结论分离"},
    ]


def _published_mirror():
    """Offline, read-only mirror record of the owner's direct npm publication."""
    return {
        "recordedAt": "2027-01-01T08:56+08:00",
        "ownerAuthorized": True,
        "assistantPublished": False,
        "publicationAllowed": False,
        "productionReadinessGate": "blocked",
        "b01_b07StillActive": True,
        "unlocksNoGate": True,
        "externallyCertified": False,
        "localOfflineArtifactsStillPrivate": True,
        "knownDelta": {
            "modified": ["package/package.json", "package/README.md"],
            "removed": ["package/package-manifest.json"],
            "codeAndArchitectureUnchanged": True,
        },
        "packageCount": len(OWNER_PUBLISHED_NPM),
        "packages": [dict(item) for item in OWNER_PUBLISHED_NPM],
    }


def _channels():
    """Ordered overseas and domestic channel dossier grounded in public submission rules.

    Channel names and routes are informational strings only; no URL is fetched
    and no submission is made by this program. MCP directories explicitly
    require an MCP adapter that this standalone loopback plugin does not ship.
    """
    p = MCP_BLOCKER_DEPS
    return [
        {"id": "github_public_repo", "region": "overseas", "route": "github.com",
         "category": "source_host", "fit": "eligible_after_public_repo",
         "prerequisites": ["所有者账号与开源决定", "README/LICENSE/SECURITY/PRIVACY 齐备",
                           "B02/B04/B05 人工证据闭合"],
         "gateDependencies": ["B02", "B04", "B05"],
         "note": "所有海外目录收录的事实源头；Release 应附四文件离线验签包"},
        {"id": "npm_registry", "region": "overseas",
         "route": "registry.npmjs.org（npm 包登记）",
         "category": "package_registry", "fit": "eligible_after_public_repo_and_owner_2fa",
         "prerequisites": ["所有者 npm 账号与 2FA / Trusted Publishing（PYPI-05）",
                           "B02 公开上线许可后由所有者解除 package.json private=true",
                           "B01-B07 闭合且三包确定性 tarball 与 SHA-256 对齐"],
         "gateDependencies": list(p),
         "note": "npm_dist/ 本地离线包仍为 private=true；所有者本人已于 2027-01-01 直接发布 3 个 2.14.0 镜像，见 publishedNpmMirror；助手不提交、不发布，B01-B07 未放宽"},
        {"id": "glama_registry", "region": "overseas", "route": "glama.ai/mcp/servers",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "实现 MCP 协议与工具清单", "通过自动化许可/安全/健康检查"],
         "gateDependencies": list(p), "note": "需 GitHub 仓库及标准 MCP 服务；当前形态不适用"},
        {"id": "punkpeye_awesome_mcp", "region": "overseas",
         "route": "github.com/punkpeye/awesome-mcp-servers",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "先获 Glama 收录与评分徽章", "按目录规则提交 PR"],
         "gateDependencies": list(p), "note": "PR 以 Glama 收录并回链为前提；当前形态不适用"},
        {"id": "tensorblock_awesome_mcp", "region": "overseas",
         "route": "github.com/TensorBlock/awesome-mcp-servers",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "MCP 服务", "按 issue 表单提交由机器人开 PR"],
         "gateDependencies": list(p), "note": "走 issue 表单，当前形态不适用"},
        {"id": "yzfly_awesome_mcp_zh", "region": "overseas",
         "route": "github.com/yzfly/Awesome-MCP-ZH",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "MCP 服务", "直接 PR"],
         "gateDependencies": list(p), "note": "中文 MCP 清单；当前形态不适用"},
        {"id": "mcpservers_org", "region": "overseas", "route": "mcpservers.org/submit",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "MCP 服务", "wong2 清单不接受 PR 时的网页入口"],
         "gateDependencies": list(p), "note": "免费人工审核；当前形态不适用"},
        {"id": "mcp_so", "region": "overseas", "route": "mcp.so/submit",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["公开 GitHub 仓库", "MCP 服务", "网页提交"],
         "gateDependencies": list(p), "note": "当前形态不适用"},
        {"id": "smithery_pulsemcp", "region": "overseas",
         "route": "smithery.ai / pulsemcp.com",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["账号登录", "公开仓库或可部署 MCP 端点", "B03 外部通道评审"],
         "gateDependencies": list(p), "note": "需账号登录并核验可运行端点；当前形态不适用"},
        {"id": "alternative_to", "region": "overseas", "route": "alternativeto.net",
         "category": "software_directory", "fit": "eligible_after_signed_installer",
         "prerequisites": ["公开产品主页", "B05 签名安装包", "B03 外部可访问入口", "B02 放行"],
         "gateDependencies": ["B02", "B03", "B05"],
         "note": "通用软件目录；不得以 A+ 自评冒充第三方认证"},
        {"id": "product_hunt", "region": "overseas", "route": "producthunt.com",
         "category": "launch_platform", "fit": "eligible_after_signed_installer",
         "prerequisites": ["可公开访问的落地页与演示", "B02 公开上线许可", "B03 外部通道"],
         "gateDependencies": ["B01", "B02", "B03", "B04", "B05", "B06"],
         "note": "公开发布动作，须所有者账号执行并全程诚实口径"},
        {"id": "gitee_open_source", "region": "domestic", "route": "gitee.com",
         "category": "source_host", "fit": "eligible_after_public_repo",
         "prerequisites": ["所有者账号与开源决定", "B02/B04/B05 人工证据闭合"],
         "gateDependencies": ["B02", "B04", "B05"],
         "note": "国内源码托管与 Release 镜像，附四文件离线验签包"},
        {"id": "modelscope_mcp_square", "region": "domestic",
         "route": "modelscope.cn/mcp",
         "category": "mcp_directory", "fit": "mcp_adapter_required",
         "prerequisites": ["MCP Server 配置（STDIO 或 StreamableHTTP/SSE）",
                           "根目录 README 含 mcpServers 配置块", "GitHub 仓库或自定义创建"],
         "gateDependencies": list(p), "note": "魔搭 MCP 广场仅收录 MCP 服务；当前形态不适用"},
        {"id": "gitcode_oschina", "region": "domestic", "route": "gitcode.com / oschina.net",
         "category": "source_host", "fit": "eligible_after_public_repo",
         "prerequisites": ["公开仓库", "中文 README 与许可证", "B02 放行"],
         "gateDependencies": ["B02", "B04", "B05"],
         "note": "国内开源项目收录与镜像"},
        {"id": "juejin_segmentfault", "region": "domestic",
         "route": "juejin.cn / segmentfault.com",
         "category": "tech_community", "fit": "eligible_after_public_repo",
         "prerequisites": ["公开仓库与可复现步骤", "B02 公开上线许可"],
         "gateDependencies": ["B02", "B04"],
         "note": "技术文章/发布说明，不宣称认证或创收承诺"},
        {"id": "sspai", "region": "domestic", "route": "sspai.com",
         "category": "software_directory", "fit": "eligible_after_signed_installer",
         "prerequisites": ["公开正式版本", "B05 签名与真机矩阵", "B02 放行"],
         "gateDependencies": ["B02", "B03", "B05"],
         "note": "产品推荐需真实可交付版本与所有者投稿"},
        {"id": "workbuddy_plugin_market", "region": "domestic",
         "route": "WorkBuddy 插件生态（如适用）",
         "category": "host_market", "fit": "owner_invitation_required",
         "prerequisites": ["宿主平台审核与所有者决定", "B02/B04/B05 闭合"],
         "gateDependencies": ["B02", "B04", "B05"],
         "note": "绝不自动提审或绕过宿主审核"},
    ]


def _phases():
    """Strictly ordered rollout phases; later phases depend on earlier ones."""
    return [
        {"id": "P0", "nameZh": "本机离线交付", "nameEn": "Local offline delivery",
         "readyCondition": "contract.releaseGrade.localDeliveryStatus=ready_for_local_offline_use",
         "ownerDecisionRequired": False, "gateDependencies": []},
        {"id": "P1", "nameZh": "所有者合规与平台证据", "nameEn": "Owner legal & platform evidence",
         "readyCondition": "B04/B05 技术层与真实所有者证据同时齐备",
         "ownerDecisionRequired": True, "gateDependencies": ["B04", "B05"]},
        {"id": "P2", "nameZh": "公开源码与签名发行包", "nameEn": "Public repo & signed release",
         "readyCondition": "所有者开源决定 + 三平台签名公证 + 真机矩阵 + 四文件验签包",
         "ownerDecisionRequired": True, "gateDependencies": ["B02", "B05"]},
        {"id": "P3", "nameZh": "真实回执与申诉闭环", "nameEn": "Real receipts & dispute closure",
         "readyCondition": "经独立核验的真实到账回执匿名汇总与争议申诉上线",
         "ownerDecisionRequired": True, "gateDependencies": ["B01", "B06"]},
        {"id": "P4", "nameZh": "外部厂商只读通道", "nameEn": "External vendor read-only channels",
         "readyCondition": "独立托管/TLS/认证授权/隔离架构评审完成",
         "ownerDecisionRequired": True, "gateDependencies": ["B03"]},
        {"id": "P5", "nameZh": "海外与国内收录、发布、上线", "nameEn": "Overseas & domestic listing, publishing, launch",
         "readyCondition": "P0-P4 全部闭合且所有者签字放行 publicLaunchAllowed",
         "ownerDecisionRequired": True, "gateDependencies": list(BLOCKER_IDS)},
    ]


def _listing_copy():
    """Honest bilingual listing copy and explicit forbidden-claim guard."""
    return {
        "zh": ("本地离线运行的可核验插件；用户自选行业并明示导入数据，助手不代抓、不伪造、不代收资金。"
               "真实厂商红包到账回执当前为 0，不构成任何排行依据；A+ 100/100 仅为本机离线工程质量自评，"
               "不是合规认证、代码签名、平台公证或公开上线许可；所有本地认证 unlocksNoGate=true。"),
        "en": ("A verifiable local offline plugin. Users choose the industry and explicitly import data; "
               "the assistant never fetches, fabricates or collects funds. Verified anonymised vendor "
               "payout receipts are currently 0 and are not a ranking key. A+ 100/100 measures local "
               "offline engineering quality only, not certification, code signing, notarization or "
               "public launch permission; every local verification has unlocksNoGate=true."),
        "forbiddenClaims": ["已获平台认证", "已公开发布", "保证创收", "真实到账回执已闭环",
                            "外部厂商通道已上线", "certified by", "guaranteed revenue",
                            "live public launch", "production collection enabled"],
    }


def _module_egress_check():
    """AST-only proof that this module has no outbound network imports or calls."""
    with open(os.path.join(HERE, "rollout_readiness.py"), "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename="rollout_readiness.py")
    imports = set()
    calls = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    forbidden = ("urllib", "http", "socket", "requests", "httpx", "ftplib", "smtplib")
    return {"imports": sorted(imports), "calls": sorted(calls),
            "forbiddenImports": sorted(imports.intersection(forbidden)),
            "forbiddenCalls": sorted(calls.intersection(("urlopen", "request", "connect"))),
            "allowedLocalImports": sorted(imports.intersection(ALLOWED_LOCAL_IMPORTS)),
            "ok": not imports.intersection(forbidden)
                  and not calls.intersection(("urlopen", "request", "connect"))}


def evaluate(root=None):
    """Compute live gated rollout state from real contract and owner evidence."""
    base = root or HERE
    contract = _read(base, "contract.json")
    grade = _read(base, "release_grade.json")
    gates = contract.get("honestBoundary", {}).get("gates", {})
    gate_values = {key: gates.get(key) for key in RED_LINES if key in gates}
    owner_ok = _owner_evidence_complete(base)
    owner_doc = _read(base, "owner_evidence.json")
    gate_values["externallyCertified"] = False
    gate_values["standardsMatrixIsGate"] = False
    gate_values["ownerEvidenceCompleted"] = (
        len(owner_doc.get("b04", [])) + len(owner_doc.get("b05", {}))) if owner_ok else 0
    red_lines_ok = all(gate_values.get(key) == expected
                       for key, expected in RED_LINES.items())
    real_receipts = gate_values.get("realVendorPayoutReceiptsNow")

    resolution = grade.get("blockerResolution", {})
    declared_active = resolution.get("activePublicReleaseBlockers")
    status = resolution.get("blockerStatus", {})
    resolved_ids = []
    for bid in ("B04", "B05"):
        row = status.get(bid, {})
        if owner_ok and row.get("technicalLayerResolved") is True and row.get("resolved") is True:
            resolved_ids.append(bid)
    effective_active = sorted(set(BLOCKER_IDS) - set(resolved_ids))

    reasons = []
    if gate_values["publicLaunchAllowed"] is not False:
        reasons.append("publicLaunchAllowed 必须保持 false 直至所有者人工放行")
    if gate_values["productionReadinessGate"] != "open":
        reasons.append("productionReadinessGate 未放行")
    if gate_values["productionCollectionEnabled"] is not False:
        reasons.append("生产采集模式已开启，须先完成真实回执与合规闭环")
    if effective_active:
        reasons.append("仍存在公开发布阻塞: " + ",".join(effective_active))
    if not owner_ok:
        reasons.append("B04/B05 所有者真实证据未导入")
    if real_receipts == 0:
        reasons.append("真实到账回执匿名汇总为 0，唯一合法排序键不存在")
    if gate_values["ownerEvidenceCompleted"] == 0:
        reasons.append("ownerEvidenceCompleted=0")

    launch_allowed = (gate_values["publicLaunchAllowed"] is True
                      and gate_values["productionReadinessGate"] == "open"
                      and gate_values["productionCollectionEnabled"] is True
                      and not effective_active and owner_ok
                      and gate_values["ownerEvidenceCompleted"] > 0
                      and isinstance(real_receipts, int) and real_receipts > 0)
    return {
        "gateValues": gate_values,
        "redLinesIntact": red_lines_ok,
        "declaredActiveBlockers": declared_active,
        "ownerEvidenceComplete": owner_ok,
        "resolvedBlockers": resolved_ids,
        "effectiveActiveBlockers": effective_active,
        "blockingReasons": reasons,
        "launchEligibility": "allowed" if launch_allowed else "blocked",
        "submissionAllowed": launch_allowed,
        "assistantWillSubmitAutomatically": False,
        "localDeliveryStatus": contract.get("releaseGrade", {}).get("localDeliveryStatus"),
    }


def _tamper_drill():
    """Fail-closed isolation drill: no single gate/blocker flip may allow submission."""
    watched = ("contract.json", "release_grade.json", "owner_evidence.json")
    before = {name: sha_hex(open(os.path.join(HERE, name), "rb").read())
              for name in watched if os.path.isfile(os.path.join(HERE, name))}
    tmp = tempfile.mkdtemp(prefix="rb_rollout_drill_")
    try:
        for name in ("contract.json", "release_grade.json", "owner_evidence.json",
                     "privacy_controls_report.json", "signature_report.json",
                     "compatibility_matrix.json"):
            src = os.path.join(HERE, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(tmp, name))
        contract_path = os.path.join(tmp, "contract.json")
        grade_path = os.path.join(tmp, "release_grade.json")
        contract = json.load(open(contract_path, "r", encoding="utf-8"))
        grade = json.load(open(grade_path, "r", encoding="utf-8"))
        cases = []

        def check_case(case_id, description, expect_blocked=True):
            state = evaluate(tmp)
            ok = (state["launchEligibility"] == ("blocked" if expect_blocked else "allowed")
                  and state["submissionAllowed"] is False)
            cases.append({"id": case_id, "description": description,
                          "launchEligibility": state["launchEligibility"],
                          "submissionAllowed": state["submissionAllowed"],
                          "ok": ok})
            return ok

        check_case("control", "对照：当前工作区状态必须为 blocked")
        contract["honestBoundary"]["gates"]["publicLaunchAllowed"] = True
        DURABLE.atomic_write_text(contract_path, jdump(contract) + "\n")
        check_case("single_gate_flip", "单点翻转 publicLaunchAllowed=true 仍须 blocked")
        contract["honestBoundary"]["gates"]["productionReadinessGate"] = "open"
        contract["honestBoundary"]["gates"]["productionCollectionEnabled"] = True
        contract["honestBoundary"]["gates"]["ownerEvidenceCompleted"] = 1
        contract["honestBoundary"]["gates"]["realVendorPayoutReceiptsNow"] = 1
        DURABLE.atomic_write_text(contract_path, jdump(contract) + "\n")
        check_case("gate_cluster_flip", "翻转全部运行门禁仍须因 B01-B07 blocked")
        grade["blockerResolution"]["activePublicReleaseBlockers"] = 0
        grade["blockerResolution"]["resolvedBlockers"] = list(BLOCKER_IDS)
        for bid in ("B04", "B05"):
            grade["blockerResolution"]["blockerStatus"][bid]["resolved"] = True
        DURABLE.atomic_write_text(grade_path, jdump(grade) + "\n")
        check_case("forged_blocker_clear", "仅伪造发行报告清零阻塞仍须 blocked（真实证据交叉核验）")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    after = {name: sha_hex(open(os.path.join(HERE, name), "rb").read())
             for name in watched if os.path.isfile(os.path.join(HERE, name))}
    touched = before != after
    return {"cases": cases, "caseCount": len(cases),
            "detected": sum(1 for c in cases if c["ok"]),
            "realWorkspaceTouched": touched,
            "ok": all(c["ok"] for c in cases) and not touched}


def build_report(write=False):
    """Build the deterministic rollout readiness report and optionally write it."""
    state = evaluate(HERE)
    channels = _channels()
    mirror = _published_mirror()
    for ch in channels:
        ch["submissionStatus"] = ("owner_published_directly"
                                 if ch["id"] == "npm_registry" else "not_submitted")
        ch["assistantSubmits"] = False
        ch["submissionAllowedNow"] = False
        ch["ownerActionRequired"] = True
    phases = _phases()
    owner_actions = _owner_actions()
    copy = _listing_copy()
    jobs = {act["blocker"] for act in owner_actions}
    for idx, phase in enumerate(phases):
        phase["programReady"] = idx == 0 and state["localDeliveryStatus"] == "ready_for_local_offline_use"
        phase["blockedBy"] = [] if phase["programReady"] else (
            state["effectiveActiveBlockers"] if idx > 0 else ["local_delivery_status"])
    egress = _module_egress_check()
    drill = _tamper_drill()
    forbidden_hits = [claim for claim in copy["forbiddenClaims"]
                      if claim.lower() in (copy["zh"] + "\n" + copy["en"]).lower()]
    checks = [
        {"id": "honest_gates_intact", "ok": state["redLinesIntact"]},
        {"id": "blockers_declared", "ok": state["declaredActiveBlockers"] == len(BLOCKER_IDS)
         and state["effectiveActiveBlockers"] == list(BLOCKER_IDS)
         and state["resolvedBlockers"] == []},
        {"id": "launch_fail_closed", "ok": state["launchEligibility"] == "blocked"
         and bool(state["blockingReasons"])
         and state["submissionAllowed"] is False
         and state["assistantWillSubmitAutomatically"] is False},
        {"id": "no_assistant_submission_recorded", "ok": all(
            c["assistantSubmits"] is False and c["submissionAllowedNow"] is False
            for c in channels) and all(
            c["submissionStatus"] == "not_submitted" for c in channels
            if c["id"] != "npm_registry") and next(
            c for c in channels if c["id"] == "npm_registry")["submissionStatus"]
            == "owner_published_directly"},
        {"id": "owner_published_mirror_honest", "ok": mirror["ownerAuthorized"]
         and mirror["assistantPublished"] is False
         and mirror["publicationAllowed"] is False
         and mirror["productionReadinessGate"] == "blocked"
         and mirror["b01_b07StillActive"] is True
         and mirror["unlocksNoGate"] is True
         and mirror["localOfflineArtifactsStillPrivate"] is True
         and mirror["packageCount"] == 3
         and all(len(p["shasum"]) == 40 and p["integrity"].startswith("sha512-")
                 and len(p["publishedSha256"]) == 64 and len(p["sourceVerifiedSha256"]) == 64
                 for p in mirror["packages"])},
        {"id": "mcp_channels_not_misrepresented", "ok": all(
            c["fit"] == "mcp_adapter_required" and c["submissionAllowedNow"] is False
            for c in channels if c["category"] == "mcp_directory")},
        {"id": "phase_ordering", "ok": [p["id"] for p in phases] ==
         ["P0", "P1", "P2", "P3", "P4", "P5"]
         and phases[0]["programReady"] is True
         and all(not p["programReady"] for p in phases[1:])},
        {"id": "owner_actions_cover_blockers", "ok": jobs == set(BLOCKER_IDS)},
        {"id": "local_delivery_ready", "ok": state["localDeliveryStatus"]
         == "ready_for_local_offline_use"},
        {"id": "no_egress_in_module", "ok": egress["ok"]},
        {"id": "copy_honest", "ok": not forbidden_hits and "unlocksNoGate=true" in copy["zh"]
         and "unlocksNoGate=true" in copy["en"]},
        {"id": "tamper_drill", "ok": drill["ok"]},
        {"id": "channels_region_coverage", "ok": any(
            c["region"] == "overseas" for c in channels) and any(
            c["region"] == "domestic" for c in channels)},
    ]
    summary = {
        "checksTotal": len(checks),
        "checksPassed": sum(1 for c in checks if c["ok"]),
        "checksFailed": sum(1 for c in checks if not c["ok"]),
        "failedIds": [c["id"] for c in checks if not c["ok"]],
        "phaseCount": len(phases),
        "channelCount": len(channels),
        "overseasChannelCount": sum(1 for c in channels if c["region"] == "overseas"),
        "domesticChannelCount": sum(1 for c in channels if c["region"] == "domestic"),
        "mcpAdapterRequiredCount": sum(1 for c in channels if c["fit"] == "mcp_adapter_required"),
        "ownerPublishedNpmPackages": mirror["packageCount"],
        "assistantPublishedPackages": 0,
        "launchEligibility": state["launchEligibility"],
        "submissionAllowed": state["submissionAllowed"],
        "tamperCases": drill["caseCount"],
        "tamperDetected": drill["detected"],
        "realWorkspaceTouched": drill["realWorkspaceTouched"],
        "ok": all(c["ok"] for c in checks),
    }
    doc = {
        "schema": SCHEMA, "artifact": ARTIFACT, "version": VERSION,
        "honestBoundary": {
            "productionCollectionEnabled": state["gateValues"]["productionCollectionEnabled"],
            "productionReadinessGate": state["gateValues"]["productionReadinessGate"],
            "publicLaunchAllowed": state["gateValues"]["publicLaunchAllowed"],
            "externallyCertified": state["gateValues"]["externallyCertified"],
            "ownerEvidenceCompleted": state["gateValues"]["ownerEvidenceCompleted"],
            "realVendorPayoutReceiptsNow": state["gateValues"]["realVendorPayoutReceiptsNow"],
            "assistantRevenueGenerated": state["gateValues"]["assistantRevenueGenerated"],
            "standardsMatrixIsGate": state["gateValues"]["standardsMatrixIsGate"],
            "activePublicReleaseBlockers": state["declaredActiveBlockers"],
            "effectiveActiveBlockers": state["effectiveActiveBlockers"],
            "ownerEvidenceComplete": state["ownerEvidenceComplete"],
            "isSubmission": False,
            "isLaunchPermit": False,
            "unlocksNoGate": True,
        },
        "liveState": state,
        "phases": phases,
        "channels": channels,
        "ownerActions": owner_actions,
        "listingCopy": copy,
        "publishedNpmMirror": mirror,
        "egressProof": egress,
        "drill": drill,
        "checks": checks,
        "summary": summary,
    }
    doc["rootSha256"] = DURABLE.sha_hex(DURABLE.strict_canonical_report(doc))
    if write:
        DURABLE.atomic_write_text(REPORT_FILE, jdump(doc) + "\n")
    return doc


def verify():
    """Verify the on-disk report against a fresh live recomputation."""
    with open(REPORT_FILE, "r", encoding="utf-8") as fh:
        disk = json.load(fh)
    fresh = build_report(write=False)
    digest = DURABLE.sha_hex(DURABLE.strict_canonical_report(disk))
    ok = (digest == disk.get("rootSha256")
          and digest == fresh["rootSha256"]
          and disk.get("summary") == fresh["summary"]
          and disk.get("checks") == fresh["checks"]
          and disk.get("channels") == fresh["channels"]
          and disk.get("phases") == fresh["phases"]
          and disk.get("publishedNpmMirror") == fresh["publishedNpmMirror"]
          and disk.get("honestBoundary") == fresh["honestBoundary"])
    return ok, digest, fresh["summary"]


def main():
    ap = argparse.ArgumentParser(description="Gated overseas & domestic rollout readiness")
    ap.add_argument("--write", action="store_true", help="write rollout_readiness.json")
    ap.add_argument("--verify", action="store_true", help="verify on-disk report")
    args = ap.parse_args()
    if args.verify:
        ok, digest, summary = verify()
        print(jdump({"ok": ok, "rootSha256": digest, "summary": summary}))
        return 0 if ok else 1
    doc = build_report(write=args.write)
    print(jdump({"summary": doc["summary"], "rootSha256": doc["rootSha256"]}))
    return 0 if doc["summary"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
