# Redpacket Bangbang · Standalone Plugin Program / 红包霸榜 · 独立插件程序

[![npm version](https://img.shields.io/npm/v/@redpacket-bangbang/engine.svg)](https://www.npmjs.com/package/@redpacket-bangbang/engine)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](sbom.json)
[![Loopback 127.0.0.1 only](https://img.shields.io/badge/network-loopback--only-brightgreen.svg)](SECURITY.md)
[![OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Songsong13667288759/redpacket-bangbang)](https://scorecard.dev/viewer/?uri=github.com/Songsong13667288759/redpacket-bangbang)

> OpenSSF Scorecard official measurement (v5.7.0, 2027-01-01): **4.6 / 10** via Scorecard Action (`24d1123`); real hosted scan, not passing or certification. Zero-score checks: Code-Review, Branch-Protection, CII-Best-Practices, SAST, Dependency-Update-Tool, Fuzzing, Contributors, Maintained.
> OpenSSF Best Practices Badge (Baseline-1 / Passing): **application prepared (not yet submitted, not awarded)**.
> See [BADGE_APPLICATION.md](BADGE_APPLICATION.md) for the owner application pack and evidence map.
> No badge is self-awarded; all local grades are `local / self-verified`, `unlocksNoGate=true`, and 7 public-release blockers remain OPEN.


> Version **2.14.0** · A+ local offline engineering grade · Zero third-party dependencies · Loopback `127.0.0.1` only
> **This is NOT a publicly launchable production service.** See [Honest Boundary](#honest-boundary--诚实边界) below.
> **本程序不是可公开发布的生产服务。** 见下方[诚实边界](#honest-boundary--诚实边界)。

---

## What It Is / 它是什么

An independently extracted plugin program for the "红包霸榜" (redpacket leaderboard) business line, originally derived from T0Buddy. It provides a verifiable, offline, user-controlled local workbench for:

1. **Three-channel blinded attestation (A/B/C)** — HMAC-SHA256 commitments + SHA-256 hash chain, proving *only* that A/B/C refer to the same user-managed QR material. No salt, no QR original image, no plaintext PII, no account text is accepted or stored.
2. **1/2/3 single-byte display-rank statistics signal** — strictly `0x31` / `0x32` / `0x33` over `365 × 24 = 8760` hourly slots with a hash chain. These are display-rank statistics triggers only: **not** settlement proof, **not** a ranking key, **not** a gate unlock.
3. **Three main leaderboards + three reserve slots** — exact titles `全球Top100` · `国内Top100` · `资讯Top100` (all three user-selected industry), plus `reserve_1/2/3` inert until owner-authorized configuration.
4. **User-selected industry TOP100** — 12 industry groups / 107 industry catalog entries + custom industries, full value-chain stages, user-imported market-cap TOP100 with SHA-256 audit chain.
5. **Declarative plugin host with drag-and-drop layout** — 17 built-in draggable cards, arbitrary minimal-manifest local plugins, least-privilege manifest audit, layout persistence.
6. **Vendor T0 read-only multi-channel viewer** — 7 reserved channels, local URL + offline QR code, read-only `/vendor/t0-board` (bilingual, accessible, hash-locked CSP).
7. **AI vendor self-directed revenue channels** — 6 channels, zero default ledger, user-confirmed records only, assistant revenue generated = 0.
8. **Auditability** — quality audit (11 hash chains), release-grade audit (25 checks), A+ grade rubric (8 dimensions / 100 points), full-data audit, reproducible build manifest, isolated non-empty closed-loop acceptance, OpenAPI 3.1 spec, SBOM, deterministic unsigned build provenance, offline zero-dependency CI workflow, standalone unittest suite, STRIDE threat model, field-level data dictionary, privacy readiness kit, 245-case deterministic property/recovery drill, redacted in-memory observability, owner-controlled deterministic ledger backup/restore, byte-exact archive reproduction proof, real owner-held ECDSA P-256 detached signature verification + tamper rejection, 7/7 automated privacy controls, executable compatibility matrix, owner real-evidence resolution channel, proactive user-safety console (bounded JSON parsing, read-only import preflight, two-factor allowlisted emergency erase with disk + in-memory reset and verifiable receipt) and B05/B06 preparation kits. B04/B05 technical layers are resolved; qualified human legal review, platform signing/notarization and real-device QA remain owner-only and are never fabricated (`unlocksNoGate=true`).

三条主榜精确命名为「全球Top100·国内Top100·资讯Top100（用户选择行业）」，备用榜预留 +3（需所有者授权方可启用）。

---

## Honest Boundary / 诚实边界

These flags are **protocol invariants**, never relaxed by any local audit, quality score, release evidence, or market research:

| Flag | Value |
|---|---|
| `productionCollectionEnabled` | `false` |
| `productionReadinessGate` | `blocked` |
| `publicLaunchAllowed` | `false` |
| `realVendorPayoutReceiptsNow` | `0` |
| `assistantRevenueGenerated` | `0` |
| `qualityScoreIsGate` | `false` |
| `releaseEvidenceIsGate` | `false` |
| `fullDataAuditIsGate` | `false` |
| `marketResearchIsRankingKey` | `false` |
| `trustSignalsUnlockNoGate` | `false` |

**The only legitimate future ranking key is anonymized, verified real vendor payout receipts**, which do not exist yet (count = 0). The assistant never crawls, imports automatically, fabricates user data, touches funds, or unlocks gates. Vendor decides redpacket grants at its own discretion within 365 days.

The deterministic unsigned build provenance (`provenance.json`) and offline CI workflow declare `provenanceUnlocksNoGate=true`: they prove local offline reproducibility only, not code signing, notarization or public-launch permission.

**唯一合法的未来排序键是真实、匿名汇总的厂商红包到账回执**，当前为 0。助手不代抓、不伪造、不触碰资金、不放宽门禁。

See `security_policy.json` for the full threat model and `release_grade.json` for the 7 public-release blockers.

---

## Quick Start / 快速开始

Requirements: **Python 3.8+ standard library only**. No `pip install`, no network access required.
环境要求：仅 Python 3.8+ 标准库，无需安装依赖，无需联网。

```bash
# 1. Start the local loopback service (127.0.0.1:8770)
python3 redpacket_bangbang.py --serve

# 2. Open the offline dashboard in a browser
open http://127.0.0.1:8770/

# 3. Render / refresh the standalone offline dashboard HTML
python3 redpacket_bangbang.py --render-dashboard

# 4. Run full integration acceptance (114+ checks)
python3 redpacket_bangbang.py --verify

# 5. Run standalone unit tests (optional JUnit XML for CI)
python3 test_suite.py
python3 test_suite.py --junit /tmp/junit.xml

# 6. Run all audits
python3 redpacket_bangbang.py --audit
python3 release_grade.py --audit
python3 full_data_audit.py --analyze --verify
python3 redpacket_bangbang.py --market-analysis
python3 redpacket_bangbang.py --permission-audit

# 7. Verify reproducible build manifest and release package
python3 release_grade.py --verify-manifest
python3 plugin.py --smoke
python3 release_pack.py --build
python3 release_pack.py --verify
```

Never bind the service to `0.0.0.0` or expose it to a public network. / 切勿将服务绑定到 `0.0.0.0` 或暴露到公网。

---

## Documentation / 文档索引

| File | Purpose |
|---|---|
| `README.md` | This bilingual overview / 本双语总览 |
| `LICENSE` | MIT license / MIT 许可 |
| `SECURITY.md` | Security policy, threat model, disclosure / 安全策略、威胁模型与漏洞披露 |
| `PRIVACY.md` | Data handling & user sovereignty / 数据处理与用户数据主权 |
| `CHANGELOG.md` | Version history / 版本变更记录 |
| `CONTRIBUTING.md` | Contribution & review rules / 贡献与评审规则 |
| `security_policy.json` | Machine-readable security controls / 机器可读安全控制 |
| `release_notes.json` / `release_grade.json` | Release notes & audit findings / 发行说明与体检结论 |
| `release_manifest.json` | Per-file SHA-256 reproducible build manifest / 逐文件哈希清单 |
| `sbom.json` | CycloneDX-style software bill of materials / 软件物料清单 |
| `checksums.sha256` | Release archive checksums / 发行归档校验和 |
| `api_spec.json` | OpenAPI 3.1 machine-readable API spec / 机器可读 API 规格 |
| `contract.json` / `plugin.json` | Runtime contract & plugin manifest / 运行时契约与插件清单 |
| `market_top100_research.json` | Isolated, read-only public market research snapshot / 隔离的公开市场研究快照 |

---

## Architecture / 架构

```
redpacket_bangbang.py      Core runtime, HTTP server, CSP, same-origin guard, integration acceptance
plugin.py / plugin.json    Plugin adapter (create_plugin/mount/start/invoke/status/stop/unmount), manifest
plugin_host.py             Declarative plugin host, built-in cards, drag layout, least-privilege gate
industry_top100.py         12 industry groups, 107 industries, user-imported market-cap TOP100
three_leaderboards.py      3 main boards + 3 owner-authorized reserve slots, chain verification
vendor_channels.py         7 read-only vendor T0 channels, offline QR encoder, bilingual viewer
ai_vendor_revenue.py       6 AI vendor revenue channels, user-confirmed ledger
quality_audit.py           9 hard checks, 11 hash chains, evidence-density notices
release_grade.py           15 release checks, 7 public-release blockers, reproducible manifest
full_data_audit.py         Read-only full-data inventory, consistency & fact/inference/unverified split
market_analysis.py         Read-only Top100 analysis, 34-key least-privilege audit, trust signals
test_suite.py              Standalone unittest suite + JUnit XML output
release_pack.py            Reproducible release archive builder & verifier
release_signing.py         Real owner-held ECDSA P-256 detached signing / verification / tamper rejection
privacy_controls.py        B04 technical privacy controls (7/7 machine-verified)
compatibility_matrix.py    B05 executable compatibility, archive, signature & loopback smoke matrix
owner_evidence.py          Owner real-evidence registry resolving B04/B05 human attestation
user_safety.py             User-safety posture, import preflight and two-factor allowlisted emergency erase
global_standards.py        Global marketplace & software development standards matrix (51 frameworks, A+ 100/100 technical)
standards_traceability.py    Bidirectional clause-to-evidence traceability with independent recomputation
dev_standards.py            AST + artifact development-standards evidence engine (complexity, traceability, hygiene)
GLOBAL_STANDARDS.md        Bilingual standards matrix and owner-only external evidence checklist
dashboard_template.html → dashboard.html   Self-contained offline draggable bilingual dashboard
```

All HTTP responses carry 8 security headers, per-inline-block SHA-256 hash-locked CSP (no `unsafe-inline`), Host / Origin / `Sec-Fetch-Site` same-origin checks, path traversal blocking, method and content-type whitelists, 64 KiB body cap, bounded safe JSON parsing (depth/key/array/string/node limits, no duplicate keys or NaN/Infinity), and sanitized instance metrics. All user ledgers and reports are written atomically via `os.replace`. User safety endpoints provide a read-only posture report, a non-mutating import preflight and a two-factor allowlisted emergency erase that clears disk ledgers and running in-memory stores while leaving every production/public-launch red line unchanged.

---

## Research Snapshot Isolation / 研究快照隔离

`market_top100_research.json` and `market_analysis.json` are read-only public research (14 cited sources, Chrome Web Store Top100 + Shopify Shoplist 100 + five ecosystem head samples). They are **not user business data**, **never auto-merged into user leaderboards**, **never a ranking key**, and **unlock no gate**. Facts, inferences and unverified items are separated explicitly.

---

## Compatibility & Rollback / 兼容性与回滚

- Python 3.8+ (macOS / Linux / Windows), no external dependencies, no compiled binaries.
- User ledgers are plain UTF-8 JSON with SHA-256 hash chains; upgrading preserves existing ledgers.
- To roll back, replace the source directory with the previous release archive and re-run `python3 release_pack.py --verify` on the restored copy. User-owned ledger files are never deleted by the program.

---

## Contact / 联系

No public support channel, telemetry endpoint, or external account is configured. Security issues should follow `SECURITY.md`. Do not send PII, QR images, salts or payment account text to any channel.
本程序未配置公开支持渠道、遥测端点或外部账号；安全问题见 `SECURITY.md`。请勿向任何渠道发送个人信息、二维码原图、盐或收款账号文本。
