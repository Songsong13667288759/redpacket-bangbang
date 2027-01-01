# Privacy & Data Sovereignty / 隐私与数据主权

Applies to **v2.14.0** · Local offline delivery only.

## Data Minimization / 数据最小化
The program **does not accept or store** plaintext names, phone numbers, payment account text, QR original images or their base64, local salts, or `0x31/0x32/0x33` rank bytes as ranking inputs.

本程序**不接收也不存储**明文姓名、手机号、收款账号文本、二维码原图或 base64、本地盐，以及作为排序输入的 `0x31/0x32/0x33` 排行字节。

What *is* stored locally (only when the user explicitly imports or confirms):
- HMAC-SHA256 commitments and SHA-256 hash chains for A/B/C blinded attestation.
- Aggregated hourly slot counters (8760 slots) for the 1/2/3 display-rank statistics signal.
- User-imported industry TOP100 rows, leaderboard rows, plugin manifests and drag layout.
- Owner-confirmed vendor channel metadata and AI vendor revenue records.
- Exportable local user ledger bundle (`GET /api/bangbang/release/bundle`), which excludes salts, QR originals, account text and rank bytes.

仅在用户明示导入或确认后，本机才会保存上述盲化承诺、哈希链、聚合计数与用户数据行。

## User Rights / 用户权利
- **Access**: read `dashboard.html`, `GET /api/bangbang/release/bundle`, or inspect local JSON ledgers directly.
- **Export**: download a self-contained JSON bundle with per-file SHA-256 hashes; verify locally with `release_grade.verify_bundle_doc()`.
- **Delete / Correct**: edit or delete local JSON ledgers directly; the program never syncs them anywhere.
- **Consent**: every import requires `userConfirmed=true` + `source` + `asOf`; every industry selection requires `userSelected=true`; every reserve board requires `ownerAuthorized=true`.

## External Transfer / 对外传输
**Zero external network requests.** No telemetry, analytics, crash reporting, font CDN, auto-update check, or cloud sync. `Content-Security-Policy` blocks all external origins at the browser layer; source-level checks confirm zero direct outbound `urlopen` calls.

**零外联**：无遥测、分析、崩溃上报、字体 CDN、自动更新或云同步；CSP 在浏览器层阻断外部来源，源码级检查确认零直连外网调用。

## Observability & Compliance Kit / 可观测与合规准备

Runtime metrics are **in-memory counters only** (`GET /api/bangbang/release/observability`): no persistent logs, no headers, query strings, request bodies or personal data. `data_dictionary.json` inventories every local field; `threat_model.json` and `THREAT_MODEL.md` document STRIDE risks and mitigations; `privacy_readiness.json` provides GDPR/CCPA/PIPL preparation templates with `complianceReviewCompleted=false` and `unlocksNoGate=true`. These are engineering preparation artifacts, not legal advice or compliance certification (B04).

运行时指标**仅存于内存计数器**（`GET /api/bangbang/release/observability`）：不落盘日志、不记录请求头、查询串、请求体或个人数据。`data_dictionary.json` 逐字段盘点；`threat_model.json` 与 `THREAT_MODEL.md` 记录 STRIDE 风险与缓解；`privacy_readiness.json` 提供 GDPR/CCPA/PIPL 准备模板，`complianceReviewCompleted=false`、`unlocksNoGate=true`，不是法律意见或合规认证（B04）。

## Owner Backup & Preparation Kits / 所有者备份与准备件

`owner_backup.py` packs only the strict allowlist of local user ledgers into a deterministic offline file (`--backup`), verifies allowlist/root/per-file SHA-256 (`--verify`) and atomically restores (`--restore`) without deleting existing files or making any network call. `distribution_readiness.json` (B05) and `receipt_appeal_spec.json` (B06) are preparation specifications only: no signing, notarization, real receipt or dispute handling is executed. See `OWNER_RUNBOOK.md`.

`owner_backup.py` 仅打包白名单本机用户账本为确定性离线文件（--backup），先验签后原子恢复（--restore），不删除已有文件、不联网。`distribution_readiness.json`（B05）与 `receipt_appeal_spec.json`（B06）仅为准备规范，未执行签名、公证或真实回执申诉流程；详见 `OWNER_RUNBOOK.md`。

## Research Snapshot / 研究快照
`market_top100_research.json` contains public web research with source links and as-of dates. It contains no user personal data and is never merged with user ledgers.

## Cross-Border & Compliance / 跨境与合规
No cross-border data transfer is performed by the program. `privacy_controls.py` machine-verifies 7/7 technically controllable B04 controls into `privacy_controls_report.json` (`technicalControlsResolved=true`, `legalReviewCompleted=false`, `unlocksNoGate=true`). Privacy impact assessment by qualified counsel, cross-border rules, taxation and platform compliance for any future public deployment remain the owner's responsibility; `owner_evidence.py` resolves the B04 owner-attestation portion only when a real review document is imported with matching SHA-256.

本程序不执行任何跨境数据传输。`privacy_controls.py` 将 B04 技术可控部分以 7/7 自动化证据闭环（`technicalControlsResolved=true`、`legalReviewCompleted=false`、`unlocksNoGate=true`）；合格律师隐私影响评估、跨境合规、税务与平台合规仍由所有者完成，仅当通过 `owner_evidence.py` 导入真实审查文件且 SHA-256 匹配时才解除 B04 人工认证部分。

User-controlled erasure (v2.13.0): `user_safety.py` exposes a read-only posture report, a non-mutating import preflight (`POST /api/bangbang/user-safety/preflight`) that rejects plaintext PII, salts, QR originals, 1/2/3 rank bytes, remote URLs and dangerous permission keys, and a two-factor allowlisted emergency erase (`POST /api/bangbang/user-safety/erase` or `python3 user_safety.py --erase --confirm "ERASE MY LOCAL USER DATA"`). Erasure requires both the exact phrase and `userConfirmed=true`, deletes only allowlisted local user ledgers, resets in-memory stores of the running process and writes a verifiable receipt with pre-erase SHA-256 hashes. It never touches program source, signing keys, audit reports or the T0Buddy main directory, and `eraseUnlocksNoGate=true` keeps all production and public-launch red lines unchanged.

全球隐私条款映射（v2.13.0）：`global_standards.py` / `GLOBAL_STANDARDS.md` 将 GDPR（Art.5/15/16/17/20/25/44-49）、CCPA/CPRA（告知/知情/删除/更正/不出售共享）与 PIPL（最小必要/单独同意/本地存储/主体权利）的技术可控条款逐条机器核验并达 A+ 100/100；合格法律意见、DPIA、DPO 具名与跨境评估仍属所有者外部证据，不由技术得分替代，且 `unlocksNoGate=true`。

用户自主擦除（v2.13.0）：`user_safety.py` 提供只读用户安全态势、导入前安全预检（拦截明文 PII、盐、二维码原图、1/2/3 排行字节、外链与高危权限键）及双因素白名单应急擦除（需精确确认短语 `ERASE MY LOCAL USER DATA` 且 `userConfirmed=true`）。擦除仅删除白名单本机用户账本并重置运行进程内存态，输出含擦除前 SHA-256 的可核验回执；不触碰程序源码、签名密钥、审计报告与 T0Buddy 主目录，`eraseUnlocksNoGate=true` 不放宽任何生产或公开上线红线。
