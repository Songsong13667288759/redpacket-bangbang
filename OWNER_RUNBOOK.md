# Owner Runbook / 所有者运维手册 (v2.14.0)

> **诚实边界 / Honest boundary**: 本手册所有命令均为**本机离线**操作，不上传、不联网、不解锁任何门禁。
> `backupUnlocksNoGate=true`、`reproducibilityUnlocksNoGate=true`、`unlocksNoGate=true`。
> A+ 工程评级、备份恢复与可复现验证**不是**代码签名、公证、合规认证或公开上线许可；7 项公开发布阻塞（B01–B07）保持不变。

## 1. 所有者账本备份与恢复 / Owner ledger backup & restore

仅白名单用户账本（`plugins.json`、`layout.json`、`vendor_channels.json`、`ai_vendor_revenue.json`、`industry_top100_store.json`、`leaderboard_*.json`）会被打包；不含程序源码、市场研究快照、盐、二维码原图或排行信号字节。备份为确定性 JSON（无时间戳），先全量验签再原子写恢复，绝不删除已有文件。

```bash
python3 owner_backup.py --backup /path/to/owner-backup.json
python3 owner_backup.py --verify  /path/to/owner-backup.json
python3 owner_backup.py --restore /path/to/owner-backup.json --target /path/to/install-dir
python3 owner_backup.py --write-drill-report   # 隔离临时目录合成演练，不触碰真实账本
```

**禁止 / Never**: 不要把备份包上传到第三方云、不要手工修改备份包内容、不要用备份包绕过用户确认导入或生产门禁。

**Never**: do not upload backup packages to third-party clouds, do not hand-edit package contents, and do not use restore to bypass owner confirmation or production gates.

## 2. 端到端可复现验证 / End-to-end reproducibility

```bash
python3 release_pack.py --verify      # 源目录 → 归档、校验和、清单一致
python3 release_pack.py --reproduce   # 归档自身 → 提取成员 → 逐字节重建比对
```

`reproduce_report.json` 记录 `archiveSha256` 与 `rebuiltArchiveSha256` 逐字节相等；这证明本机离线可复现性，`signed=false`，**不是**代码签名或平台公证。

### 2.1 接收端离线独立验签 / Air-gapped recipient verification

分发时把以下四个文件一同交付给接收方（并建议单独固定所有者公钥指纹）：

- `dist/redpacket-bangbang-2.14.0.tar.gz`
- `dist/redpacket-bangbang-2.14.0.tar.gz.sig`
- `checksums.sha256`
- `signature_manifest.json`

```bash
python3 artifact_verifier.py --verify --pubkey owner_keys/owner_ecdsa_p256.pub
# 或在仅含上述四文件的隔离目录中：
python3 /path/to/artifact_verifier.py \
  --archive ./redpacket-bangbang-2.14.0.tar.gz \
  --signature ./redpacket-bangbang-2.14.0.tar.gz.sig \
  --checksums ./checksums.sha256 \
  --manifest ./signature_manifest.json \
  --pubkey /path/to/owner_ecdsa_p256.pub
```

`artifact_verifier.json` 记录 12/12 检查（规范签名载荷、openssl ECDSA P-256 验签、gzip/tar 确定性与路径安全、62 成员逐份 SHA-256、归档内诚实红线、6 类隔离篡改演练）。接收方**无需源码工作区或私钥**；该检查只证明分发完整性与所有者密钥来源，不是代码签名、平台公证或上线许可，`unlocksNoGate=true`。

### 2.2 离线 CI 镜像 / Isolated offline CI mirror

```bash
python3 offline_ci.py           # 隔离副本执行 .github/workflows/verify.yml 全部 44 条命令并核验零漂移
python3 offline_ci.py --write   # 将镜像结果写入 offline_ci.json
```

镜像在一次性临时目录复制工作区（**排除私钥与缓存，仅复制所有者公钥信任锚及 npm_dist 离线包**），逐条执行工作流的 44 条 `python3` 命令，并比较运行前后 44 份证据报告的规范摘要；用于证明本地与 CI 同构、命令幂等且私钥不出本机。镜像报告自身为确定性文件且不进入隔离副本，避免自指。任何命令失败、证据漂移或违反命令策略（禁止 shell 串联、网络客户端、包安装、破坏性命令）均返回非零。`unlocksNoGate=true`，不是认证或上线许可。

## 3. 分发签名与真机矩阵（B05，未执行）/ Distribution signing & device matrix (B05, not executed)

`distribution_readiness.json` 提供 macOS `codesign/notarytool`、Windows `signtool/SmartScreen`、Linux `gpg` 的命令模板与真机兼容矩阵模板。所有条目 `status=not_executed`、`requiresHumanOwner=true`、`signingExecutionCompleted=false`、`notarizationCompleted=false`、`deviceMatrixCompleted=false`。

必须由所有者在自有证书、私钥、开发者账号与真机环境上自行执行并留存证据；本程序不持有凭据、不代签、不代替平台审核。

### 3.1 B04/B05 技术层已闭环（v2.13.0）/ Technical layer resolved

```bash
python3 privacy_controls.py --write           # B04 技术可控 7/7 自动验证
python3 privacy_controls.py --verify          # 校验磁盘报告与实时检查一致
python3 release_signing.py --generate-key      # 仅所有者执行一次，私钥存 owner_keys/（不入归档）
python3 release_signing.py --sign              # 真实 ECDSA P-256 分离签名归档 + 校验和
python3 release_signing.py --verify            # 密码学验签 + 篡改拒绝验证
python3 compatibility_matrix.py --write      # 3.8 语法/标准库/编码/归档/签名/本机回环服务实测
python3 compatibility_matrix.py --verify     # 校验磁盘报告与实时检查一致
python3 owner_evidence.py --status             # 查看 B04/B05 技术层与人工认证状态
```

`signature_manifest.json` 的信任锚为 `owner_self_hosted_ecdsa_p256`，只证明归档完整性与私钥持有，不是平台证书或公证。

### 3.2 导入真实证据以解除 B04/B05 人工认证 / Import owner evidence

先查看 B01–B07 全量证据缺口与精确导入命令，再对自有真实文件执行**只读预检**（不写工作区、不导入），
预检通过后再正式导入：

```bash
python3 owner_evidence_intake.py --status           # 只读输出 B01-B07 技术层/所有者证据缺口与命令
python3 owner_evidence_intake.py --verify           # 20 项检查：红线、字段规格、6 类失效闭合预检
python3 owner_evidence_intake.py --preflight-b04 \
  --document /path/to/signed-dpia.pdf --reviewer "Qualified Counsel Name" \
  --jurisdiction "EU/US/CN" --scope "local offline + future vendor viewer" \
  --date YYYY-MM-DD
python3 owner_evidence_intake.py --preflight-b05 --platform macos \
  --certificate-fingerprint <64-hex-cert-sha256> \
  --notarization-receipt /path/to/notary-receipt.txt \
  --device-matrix /path/to/macos-device-qa.csv
```

真机矩阵 CSV 必须含 `os,version,arch,deviceIdHash,result,executedAt,reviewer` 七列；
预检拒绝自引用程序报告、软链、空文件、无效日期、非 32–128 位十六进制指纹、SHA-256 不匹配与缺列 CSV。
`owner_evidence_intake.py` 只声明字段规格与缺口（`fabricatedEvidenceCount=0`），不生成任何 DPIA、证书、回执或真机数据。

```bash
python3 owner_evidence.py --import-b04 \
  --document /path/to/signed-dpia.pdf --reviewer "Qualified Counsel Name" \
  --jurisdiction "EU/US/CN" --scope "local offline + future vendor viewer" \
  --date 2026-12-29

python3 owner_evidence.py --import-b05 --platform macos \
  --certificate-fingerprint <64-hex-cert-sha256> \
  --notarization-receipt /path/to/notary-receipt.txt \
  --device-matrix /path/to/macos-device-qa.csv
# 对 windows、linux 重复上述命令
python3 owner_evidence.py --verify
```

程序只校验文件真实存在、非空、SHA-256 匹配与字段完整，拒绝自引用程序报告；不生成、不伪造法律意见或平台证书，也不验证审查人资质与平台证书链。技术层与所有者证据同时齐备后，`activePublicReleaseBlockers` 从 7 降至 5（B01/B02/B03/B06/B07 仍阻塞，`publicLaunchAllowed=false` 不变）。

### 3.3 用户主动安全与应急擦除（v2.13.0）/ Proactive user safety & emergency erase

```bash
python3 user_safety.py --status              # 只读用户安全态势与本机数据暴露面（仅哈希，不回显内容）
python3 user_safety.py --verify              # 13 项用户安全不变量（解析限制/预检/白名单/红线）
python3 user_safety.py --preflight <file.json> # 导入前预检，只读，不执行导入
python3 user_safety.py --write-posture       # 写出 user_safety_posture.json（本地运行时报告，不入归档）
```

当用户要求立即清除本机导入数据时（双因素确认，缺一不可）：

```bash
python3 user_safety.py --erase --confirm "ERASE MY LOCAL USER DATA"
# 或同源 HTTP：POST /api/bangbang/user-safety/erase
# {"scope":"user_data","confirmPhrase":"ERASE MY LOCAL USER DATA","userConfirmed":true}
```

该操作仅删除与 `owner_backup.py` 一致的白名单用户账本，并重置运行进程内存态；输出 `user_safety_erase_receipt.json` 含擦除前 SHA-256 与剩余残留计数。绝不触碰程序源码、签名密钥、审计报告或 T0Buddy 主目录。`eraseUnlocksNoGate=true`：不会放宽任何门禁，也不会解除 B01–B07。

## 4. 真实到账回执与争议申诉闭环（B06，未上线）/ Real receipt & dispute closure (B06, not live)

`receipt_appeal_spec.json` 仅定义匿名汇总字段 schema、禁止字段与 6 状态争议申诉状态机。当前 `realReceiptRowsNow=0`、`receiptLoopLive=false`、`disputeChannelLive=false`、`rankingKeyEligible=false`。

唯一合法排序键是**经独立核验的真实厂商红包到账回执匿名汇总**，且须用户明示导入与确认；助手不代抓、不伪造、不代收资金、不自动判责。

## 5. 完整离线验证链 / Full offline verification chain

```bash
python3 test_suite.py --junit /tmp/redpacket-bangbang-junit.xml
python3 redpacket_bangbang.py --verify && python3 redpacket_bangbang.py --audit
python3 redpacket_bangbang.py --market-analysis && python3 redpacket_bangbang.py --permission-audit
python3 full_data_audit.py --analyze --verify
python3 compliance_kit.py --verify && python3 owner_prep_kit.py --verify
python3 owner_backup.py --write-drill-report && python3 property_fuzz.py --write-report
python3 release_grade.py --audit && python3 grade_rubric.py --grade --verify
python3 release_pack.py --verify && python3 release_pack.py --reproduce
python3 privacy_controls.py --verify && python3 release_signing.py --verify
python3 compatibility_matrix.py --verify && python3 owner_evidence.py --verify
python3 user_safety.py --verify
python3 global_standards.py --write && python3 global_standards.py --verify
python3 ai_governance_proof.py --write && python3 ai_governance_proof.py --verify
python3 standards_traceability.py --write && python3 standards_traceability.py --verify
python3 release_attestation.py --write && python3 release_attestation.py --verify
python3 offline_ci.py --write && python3 offline_ci.py
python3 ledger_integrity.py --write && python3 ledger_integrity.py --verify
python3 falsification_drill.py --write && python3 falsification_drill.py --verify
```

## 6. 全球市场标准 A+ 100/100 与外部认证清单 / Global standards A+ 100/100 & owner external evidence

`global_standards.py` 覆盖 **75 个全球市场与国际标准体系、524 条条款**，其中 466 条本机技术条款（429 机器验证 + 37 架构不适用）全部达 **A+ / 100.0**；58 条外部认证条款刻意不由代码自证，详见 `GLOBAL_STANDARDS.md` 与 `global_standards_matrix.json`。`ai_governance_proof.py` 对 EU AI Act、ISO/IEC 42001、OWASP LLM Top 10 2025、NIST AI RMF 1.0 做 15 条实时断言 + 8 场景隔离突变演练（失败闭合、真实工作区零改动），并由 `standards_traceability.py` 第 13 组独立重算；`falsification_drill.py` 再做 12 场景 / 9 个独立验证器的全链可证伪性红队演练（控制组绿 → 语义突变红 → 恢复绿 + 真实工作区 SHA-256 零改动），作为终端验证器不入证据 Merkle 以保持无环；所有本地技术证据均 `unlocksNoGate=true`。

```bash
python3 global_standards.py --status      # 只读摘要 / read-only summary
GET /api/bangbang/global-standards/report  # 本机回环只读端点 / loopback read-only endpoint
```

所有者外部证据仍按第 3.2 节通过 `owner_evidence.py` 导入真实 DPIA、平台证书指纹、公证回执与真机矩阵；`slsa_provenance.json` 诚实自评 L0（本机离线构建，非托管 L3 构建器），`scorecard_selfcheck.json` 不伪造综合分数。`standardsMatrixIsGate=false`、`unlocksNoGate=true`，全部生产与公开上线红线不变。

## 7. 海外与国内收录、发布、上线门控准备 / Gated rollout readiness

`ROLLOUT_ROADMAP.md` 与 `rollout_readiness.py` / `rollout_readiness.json` 给出有序 P0–P5 阶段、17 个海外/国内渠道清单
（11 海外 + 6 国内，其中 `npm_registry` 为 `owner_published_directly`，其余 16 个 `not_submitted`）与 7 项所有者人工动作。本程序不联网、不提交目录、不发布包、不代签、不放宽门禁。

```bash
python3 rollout_readiness.py --write    # 确定性生成门控准备报告（13 检查 + 4 场景隔离突变演练）
python3 rollout_readiness.py --verify   # 只读核验
python3 npm_packages.py --write         # 确定性生成 npm_dist/ 三个分层离线 npm 包（15 检查 + 6 场景突变演练）
python3 npm_packages.py --verify        # 只读逐字节重建比对、架构分层与 Node 纯函数沙箱核验
python3 owner_evidence_intake.py --status # 只读输出 B01-B07 所有者真实证据缺口与精确导入命令
```

离线 npm 三包按职责分层（源码在 `npm_src/`）：`@redpacket-bangbang/engine`（不含 I/O 的纯函数引擎）、
`@redpacket-bangbang/cli`（仅参数解析与展示）、`@redpacket-bangbang/host-adapter`（唯一宿主机 I/O 适配层，
强制 `127.0.0.1` 回环），对应 `npm_dist/engine-2.14.0.tgz`、`cli-2.14.0.tgz`、`host-adapter-2.14.0.tgz`
与 `.sha256` 旁路摘要。一律 `private=true`、零依赖、零安装钩子、零外联、不含私钥。三包为**本地离线门控准备件**。
2027-01-01 所有者本人已通过 2FA 直接发布 3 个 `2.14.0` 公开镜像（`@redpacket-bangbang/*`，见
`rollout_readiness.json#publishedNpmMirror`）；这属于所有者授权发布，**不放宽 B01–B07、不构成认证或上线许可**。
线上镜像相对本地包为「3 改 1 删」（`package.json` 与 `README.md` 修改、`package-manifest.json` 移除），
源码与架构文件零差异；线上 README 与 `publishedToRegistry=false` 等元数据仍有自相矛盾，建议所有者发布修订版修正，
并 `npm deprecate` 三包 `0.0.0-stage` 占位版、配置 Trusted Publisher 后清理 `~/.npmrc` 令牌。

关键事实：本程序为**本机回环插件**，非 MCP Server，因此 8 个 MCP 目录渠道标记 `mcp_adapter_required`
（当前形态不适用）；通用开源/软件目录（除已由所有者直接发布的 `npm_registry` 外）亦须等 P1–P2 与公开上线许可完成后由所有者账号自行提交。
`launchEligibility=blocked`、`submissionAllowed=false`、`assistantWillSubmitAutomatically=false`、`unlocksNoGate=true`。
