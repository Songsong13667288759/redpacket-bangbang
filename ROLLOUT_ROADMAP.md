# 海外与国内收录 · 发布 · 上线有序推进路线图 (v2.14.0)
# Overseas & Domestic Listing, Publishing and Launch Roadmap

> **诚实边界 / Honest boundary**：本文件与 `rollout_readiness.py` / `rollout_readiness.json` 只做**门控准备与只读核验**。
> 不联网、不提交任何目录、不发布任何包、不代签、不代收资金、不放宽任何红线。
> 当前 `publicLaunchAllowed=false`、`productionReadinessGate=blocked`、`productionCollectionEnabled=false`、
> `ownerEvidenceCompleted=0`、`externallyCertified=false`、B01–B07 全部有效；17 个渠道中
> `npm_registry` 为 `owner_published_directly`（所有者本人于 2027-01-01 直接发布的 3 个 2.14.0 镜像，
> 见 `publishedNpmMirror`），其余 16 个均为 `not_submitted`；全部渠道 `assistantSubmits=false`。
> 所有本地工程证据（含 A+ 100/100、离线 CI、证据集认证、AI 治理与红队演练）均 `unlocksNoGate=true`。

## 1. 有序阶段 / Ordered phases

| 阶段 | 名称 | 就绪条件 | 当前状态 |
|---|---|---|---|
| P0 | 本机离线交付 | `localDeliveryStatus=ready_for_local_offline_use`，四文件离线验签、离线 CI、证据集认证全绿 | **已就绪（仅本机离线）** |
| P1 | 所有者合规与平台证据 | B04/B05 技术层 + 所有者真实法律审查与平台签名/公证/真机矩阵 | 阻塞，需所有者导入真实证据 |
| P2 | 公开源码与签名发行包 | 所有者开源决定 + 三平台签名公证 + 真机矩阵 + Release 附四文件验签包 | 阻塞（B02/B05） |
| P3 | 真实回执与申诉闭环 | 经独立核验的真实厂商到账回执匿名汇总 + `receipt_appeal_spec.json` 争议申诉 | 阻塞（B01/B06，真实回执 0） |
| P4 | 外部厂商只读通道 | 独立托管、TLS、认证授权与隔离架构评审 | 阻塞（B03，仅回环可服务） |
| P5 | 海外与国内收录、发布、上线 | P0–P4 全部闭合且所有者签字放行 `publicLaunchAllowed` | 阻塞（B01–B07） |

**关键判断 / Key finding**：本程序是**本机回环插件**，不是 MCP Server。因此 8 个 MCP 目录渠道
明确标记 `mcp_adapter_required`（当前形态不适用），不得把非 MCP 应用冒充 MCP 服务提交；通用开源/软件目录也必须等
P1–P2 与公开上线许可完成后，由所有者账号自行提交。所有者已自建 `Songsong13667288759/redpacket-bangbang-npm`
用于三包发布，但程序本体未公开上线，B01–B07 未放宽。

## 2. 海外渠道清单 / Overseas channel dossier（11 个，10 `not_submitted` + 1 `owner_published_directly`）

| 渠道 | 入口 | 适配 | 前置条件 | 阻塞依赖 |
|---|---|---|---|---|
| `github_public_repo` | github.com | `eligible_after_public_repo` | 所有者开源决定、README/LICENSE/SECURITY/PRIVACY、四文件验签包 | B02/B04/B05 |
| `npm_registry` | registry.npmjs.org | `owner_published_directly` | 所有者本人 2FA 发布 3 个 2.14.0 镜像（非助手发布，B01–B07 未放宽）；待修 README/元数据矛盾、清理 `0.0.0-stage` 占位版并配置 Trusted Publisher | B01–B07 |
| `glama_registry` | glama.ai/mcp/servers | `mcp_adapter_required` | 公开 GitHub 仓库 + MCP 协议 + 自动许可/安全/健康检查 | B01–B07 |
| `punkpeye_awesome_mcp` | github.com/punkpeye/awesome-mcp-servers | `mcp_adapter_required` | 先有通过检查的 Glama 收录与评分徽章，再按规则 PR | B01–B07 |
| `tensorblock_awesome_mcp` | github.com/TensorBlock/awesome-mcp-servers | `mcp_adapter_required` | issue 表单提交，机器人自动开 PR | B01–B07 |
| `yzfly_awesome_mcp_zh` | github.com/yzfly/Awesome-MCP-ZH | `mcp_adapter_required` | MCP 服务 + 直接 PR | B01–B07 |
| `mcpservers_org` | mcpservers.org/submit | `mcp_adapter_required` | wong2 清单不接受 PR 时的网页提交入口（免费人工审阅） | B01–B07 |
| `mcp_so` | mcp.so/submit | `mcp_adapter_required` | 公开仓库 + MCP 服务 | B01–B07 |
| `smithery_pulsemcp` | smithery.ai / pulsemcp.com | `mcp_adapter_required` | 账号登录 + 可运行端点 + B03 评审 | B01–B07 |
| `alternative_to` | alternativeto.net | `eligible_after_signed_installer` | 公开主页 + B05 签名安装包 + B03 外部入口 | B02/B03/B05 |
| `product_hunt` | producthunt.com | `eligible_after_signed_installer` | 可公开访问落地页与演示 + B02 放行 | B01–B06 |

## 3. 国内渠道清单 / Domestic channel dossier（6 个，全部 `not_submitted`）

| 渠道 | 入口 | 适配 | 前置条件 | 阻塞依赖 |
|---|---|---|---|---|
| `gitee_open_source` | gitee.com | `eligible_after_public_repo` | 所有者账号与开源决定、四文件验签包 | B02/B04/B05 |
| `modelscope_mcp_square` | modelscope.cn/mcp | `mcp_adapter_required` | MCP Server 配置（STDIO/StreamableHTTP/SSE）+ README 含 `mcpServers` 块 | B01–B07 |
| `gitcode_oschina` | gitcode.com / oschina.net | `eligible_after_public_repo` | 公开仓库、中文 README 与许可证 | B02/B04/B05 |
| `juejin_segmentfault` | juejin.cn / segmentfault.com | `eligible_after_public_repo` | 公开仓库与可复现步骤、B02 放行 | B02/B04 |
| `sspai` | sspai.com | `eligible_after_signed_installer` | 正式公开版本、B05 签名与真机矩阵 | B02/B03/B05 |
| `workbuddy_plugin_market` | WorkBuddy 插件生态（如适用） | `owner_invitation_required` | 宿主平台审核与所有者决定，绝不自动提审 | B02/B04/B05 |

> 渠道提交规则来自 2026-12-31 公开目录说明与历史提交经验；实际受理政策以各平台当期审核为准，
> 本程序不代替平台审核，也不保证任何渠道必然收录。

## 4. 所有者执行清单 / Owner action checklist（按顺序）

```bash
# P1：导入真实 B04/B05 证据（仅所有者执行，程序不生成、不伪造）
python3 owner_evidence.py --import-b04 --document <signed-dpia.pdf> \
  --reviewer <counsel> --jurisdiction <EU/US/CN> --scope <scope> --date YYYY-MM-DD
python3 owner_evidence.py --import-b05 --platform macos \
  --certificate-fingerprint <hex> --notarization-receipt <file> --device-matrix <csv>
# 对 windows、linux 重复；随后：
python3 owner_evidence.py --verify && python3 owner_evidence.py --status

# P2：所有者自行完成平台签名/公证，再发布公开仓库与 Release
python3 release_pack.py --build && python3 release_signing.py --sign
python3 artifact_verifier.py --verify --pubkey owner_keys/owner_ecdsa_p256.pub

# P5：任一发布/收录动作之前，运行门控核验
python3 rollout_readiness.py --verify
```

详见 `OWNER_RUNBOOK.md` 第 3.2、7 节与 `distribution_readiness.json`。

## 5. 本地核验 / Local verification

```bash
python3 rollout_readiness.py --write    # 确定性生成 rollout_readiness.json（13 项检查 + 4 场景隔离突变演练）
python3 rollout_readiness.py --verify   # 只读比对磁盘报告与实时重算
python3 npm_packages.py --write         # 确定性生成 npm_dist/ 三个离线包与 npm_packages.json
python3 npm_packages.py --verify        # 只读逐字节重建比对与静态卫生核验
sh converge_fixpoint.sh                 # 改动后恢复证据链不动点（168/168 + A+ 100.0）
```

`rollout_readiness.json` 是终端门控报告：不进入证据 Merkle 集，由 `local_lifecycle.json` 逐份哈希绑定，
保持无环；4 场景突变演练（单点翻转 `publicLaunchAllowed`、门禁簇翻转、伪造阻塞清零、对照）全部失效闭合，真实工作区零改动。

## 6. 离线 npm 三包准备 / Offline npm package set（不发布）

`npm_packages.py` 从 `npm_src/` 固定白名单确定性构建 3 个分层 npm 包至 `npm_dist/`，`package.json` 一律
`private=true`、零依赖、零安装钩子、零外联、不含私钥：

| 包 | 归档 | 层级职责 |
|---|---|---|
| `@redpacket-bangbang/engine` | `npm_dist/engine-2.14.0.tgz` | 不含 I/O 的纯函数引擎：规范 JSON、纯 JS SHA-256/HMAC、行业 TOP100 排序、A/B/C 盲化承诺、槽位聚合、三主榜+3 备用榜、诚实边界 |
| `@redpacket-bangbang/cli` | `npm_dist/cli-2.14.0.tgz` | 轻量 CLI：仅参数解析与展示，所有输出/退出通过注入 sink，不读写文件与网络 |
| `@redpacket-bangbang/host-adapter` | `npm_dist/host-adapter-2.14.0.tgz` | 唯一 I/O 层：仅 `fs/http/os/path`，强制 `127.0.0.1` 回环、原子 JSON 写、本地 CLI/HTTP 入口 |

每包附 `.tgz.sha256`、`architecture.json` 与 `package-manifest.json`（逐文件 SHA-256）；`npm_packages.json`
给出 15 项静态/运行核验（含 Node `vm` 无宿主全局沙箱执行与 SHA-256/HMAC 向量对照）与 6 场景隔离突变演练
（对照、`private=false` 翻转、`postinstall` 钩子注入、引擎引入 `fs`、CLI 引入 `process`、tarball 单字节篡改）结果。
三包均为**本地离线准备件**，本程序不执行 `npm publish`、不联网、不代签、不放宽 B01–B07。
2027-01-01 所有者本人已直接发布 3 个 `2.14.0` 公开镜像（`@redpacket-bangbang/*`），与本地离线包分轨记录于
`rollout_readiness.json#publishedNpmMirror`；线上镜像相对本地包为「3 改 1 删」（`package.json`、`README.md` 修改，
`package-manifest.json` 移除），源码与架构文件零差异。线上 README 与元数据存在自相矛盾，建议所有者发布修订版
修正；公开可下载不构成认证或上线许可。
