# Threat Model / 威胁模型

Applies to **v2.14.0** · Local offline delivery on `127.0.0.1` only · Machine-readable companion: `threat_model.json`

本威胁模型仅覆盖本机回环离线交付，采用 STRIDE + 信任边界/攻击面矩阵。它是工程准备件，**不是**渗透测试报告、合规认证、代码签名或门禁解锁；B01–B07 公开发布阻塞项全部保持开放（`complianceReviewCompleted=false`，`unlocksNoGate=true`）。

## Assets & Trust Boundaries / 资产与信任边界

- **A1** A/B/C 盲化承诺与 SHA-256 链（无 PII/盐/二维码原图）；**A2** 8760 小时槽聚合计数；**A3** 用户明示导入的行业 TOP100 与三主榜/备用榜行；**A4** 声明式插件清单与拖拽布局；**A5** 厂商只读通道元数据与用户确认收入记录；**A6** 仅内存脱敏计数器；**A7** 确定性发行工件。
- **TB1** 本机浏览器 ↔ 回环服务（同源 + Host/Origin/Sec-Fetch-Site 守卫）；**TB2** 回环/CLI ↔ 本地账本（原子写 + 哈希链 + 用户确认标志）；**TB3** 用户文件选择/粘贴 JSON ↔ 解析器（最小权限审计）；**TB4** 程序 ↔ 外网（硬关闭，零 `urlopen` 外联，CSP 禁止外部来源）。

## STRIDE Matrix / STRIDE 矩阵

| ID | STRIDE | Surface | Mitigation / 缓解措施 | Status |
|---|---|---|---|---|
| T01 | Spoofing | S1 HTTP ingress | 仅回环绑定；Host/Origin/Sec-Fetch-Site 三守卫，拒绝跨站与 DNS rebinding | mitigated |
| T02 | Tampering | S3 Ledger | SHA-256 哈希链 + `os.replace` 原子写，篡改可检测 | mitigated |
| T03 | Tampering | S2 HTML | 逐块 SHA-256 哈希锁定 CSP、无 `unsafe-inline`、零外链 | mitigated |
| T04 | Repudiation | S3 Ledger | 导入强制 `userConfirmed=true` + `source` + `asOf` 并入链 | mitigated |
| T05 | Information Disclosure | S1 HTTP | 拒绝明文 PII/盐/二维码原图/排行字节；盲化承诺与哈希链 | mitigated |
| T06 | Information Disclosure | S6 Observability | 禁用访问日志；仅内存固定键计数器，不记录头/查询/请求体/PII | mitigated |
| T07 | Denial of Service | S1 HTTP | 64 KiB 请求体上限、显式 Content-Length、拒绝 chunked、5s 读超时、1200/60s 滑动窗口限流 | mitigated |
| T08 | Elevation of Privilege | S4 Plugins | 原始清单 34 项高危权限键审计；仅声明式卡片，无第三方代码执行 | mitigated |
| T09 | Elevation of Privilege | S5 Build | 逐文件 SHA-256 清单、确定性归档、校验和、无签名溯源（仅防漂移；B05 签名公证仍开放） | mitigated_local_integrity_only |
| T10 | Tampering | S3 Isolation | 市场研究快照、行业 TOP100 与三主榜均不得作为红包排序键，URL 永不抓取 | mitigated |
| T11 | Information Disclosure | TB4 External | 外部/公网厂商通道仅占位只读；生产放行与法务审查由所有者另行完成 | owner_action_required (B03/B04) |
| T12 | Spoofing | TB4 Semantics | 三通道同一性 ≠ 支付有效性/到账证明；`isPaymentValidityProof=false`、`isSettlementProof=false`、`isRankingKey=false` | mitigated |
| T13 | Denial of Service | S1 JSON ingress | `parse_safe_json` 深度 24 / 键 512 / 数组 2048 / 字符串 16384 / 节点 8192 上限，拒绝重复键与 NaN/Infinity，统一 400 | mitigated (SEC-19) |
| T14 | Information Disclosure | S3 User erasure | 导入前预检拦截明文 PII/盐/二维码原图/排行字节；双因素白名单应急擦除同时清除磁盘账本与运行内存态并输出 SHA-256 回执；`eraseUnlocksNoGate=true` | mitigated (SEC-20) |

## Verification / 验证

```bash
python3 compliance_kit.py --verify
python3 test_suite.py
python3 redpacket_bangbang.py --verify
python3 release_grade.py --audit
python3 release_pack.py --verify
```

## Honest Boundary / 诚实边界

`unmitigatedHighLocal=0` 仅指本机离线交付范围内的已识别威胁均有对应控制与可复现验证；不代表公网部署安全，也不解锁 `productionReadinessGate=blocked` 或 `publicLaunchAllowed=false`。`T11` 与 B01–B07 需所有者完成真实合规、签名、真机与回执闭环后方可评估。
