# Security Policy / 安全策略

Applies to **v2.14.0** · Machine-readable companion: `security_policy.json`

## Scope / 适用范围
Local offline delivery of the standalone plugin program on `127.0.0.1`. This policy explicitly does **not** authorize public hosting, LAN exposure, OAuth integration, external telemetry, automatic updates, or fund handling.

本策略仅适用于仅回环的本机离线交付，**不**授权公网托管、局域网暴露、OAuth、外部遥测、自动更新或资金处理。

## Trust Model / 信任模型
- Operator controls the local machine and all user-confirmed imports.
- The program never fetches external resources; all HTML is self-contained.
- Declarative plugin manifests are audited before registration (34 high-risk permission keys).
- Every user ledger and audit report is a SHA-256 hash chain; mutation is detectable.

## Controls / 安全控制
| ID | Control |
|---|---|
| SEC-01 | Loopback-only bind (`127.0.0.1`), zero external network calls |
| SEC-02 | 8 security headers on every response (CSP, Referrer-Policy, X-Frame-Options, nosniff, CORP, COOP, Permissions-Policy, no-store) |
| SEC-03 | Per-inline-block SHA-256 hash-locked CSP on HTML; `script-src 'none'` on non-HTML; zero `unsafe-inline` |
| SEC-04 | Host / Origin / `Sec-Fetch-Site` same-origin checks, path traversal blocking, GET/POST whitelist, 64 KiB body cap |
| SEC-05 | No PII, QR originals, salts, account text, or `0x31/0x32/0x33` rank bytes accepted as inputs |
| SEC-06 | Three-channel attestation uses HMAC-SHA256 commitments + SHA-256 chain; proves same-identity only |
| SEC-07 | Least-privilege declarative manifest audit before plugin registration |
| SEC-08 | Reproducible per-file SHA-256 build manifest + release archive checksums + SBOM |
| SEC-09 | Market research snapshot strictly isolated; not user data, not a ranking key |
| SEC-10 | Hash-locked CSP, dashboard meta CSP parity with HTTP header |
| SEC-11 | Atomic ledger/report persistence via temp file + `os.replace` |
| SEC-12 | CLI/HTTP audit parity (11 hash chains) and gate isolation |
| SEC-13 | Bilingual accessible vendor read-only view with CSP meta parity |
| SEC-14 | Standalone unittest suite + JUnit XML for repeatable CI verification |
| SEC-15 | 100% bilingual chrome, WCAG 2.2 accessibility, unsigned deterministic provenance and offline CI |
| SEC-16 | Explicit body framing, chunked rejection, 5s read timeout, 1200/60s loopback rate limit, redacted in-memory observability |
| SEC-17 | STRIDE threat model, field-level data dictionary, privacy readiness kit and A+ grade isolation (`gradeUnlocksNoGate=true`) |
| SEC-18 | Owner allowlisted ledger backup/verify/atomic restore, byte-exact archive reproduction, real owner-held ECDSA P-256 detached signing/verification with tamper rejection, 7/7 automated privacy controls, executable compatibility matrix and owner real-evidence resolution channel (`backupUnlocksNoGate=true`, `reproducibilityUnlocksNoGate=true`, `unlocksNoGate=true`; platform certificates/notarization/human legal review never fabricated) |
| SEC-19 | Bounded safe JSON parsing (depth/keys/array/string/nodes, duplicate-key and NaN rejection) plus read-only import preflight with PII/salt/QR/rank-byte/permission screening (`unlocksNoGate=true`) |
| SEC-20 | Two-factor allowlisted emergency erase of local user ledgers + in-memory store reset + verifiable pre-erase hash receipt; never touches source, signing keys, audit reports or T0Buddy main directory (`eraseUnlocksNoGate=true`, `userSafetyRedLinesNeverRelaxed=true`) |
| SEC-21 | Global market & development standards conformance matrix (`global_standards.py`, 75 frameworks / 524 clauses / 466 technical A+ 100/100), bidirectional clause-to-evidence traceability with independent recomputation (`standards_traceability.py`, 129 assertion keys, 429/429 machine clauses consistent), in-toto v1 / SLSA v1.0 provenance (self-assessed L0) and honest OpenSSF Scorecard self-check; no marketplace approval, certification or gate unlocked (`standardsMatrixIsGate=false`, `unlocksNoGate=true`) |
| SEC-22 | User-controlled static plugin admission guard (`plugin_admission.py`: no third-party code execution, HTML/script/PII/salt/QR/rank-byte/gate-relax denial, explicit `userConsented=true` SHA-256 receipt chain with revocation) and verifiable local data lifecycle (`local_lifecycle.py`: file-level disclosure with key-material exclusion, isolated temporary-directory allowlisted erase drill that never touches real ledgers); `admissionUnlocksNoGate=true`, `localLifecycleDrillUnlocksNoGate=true` |
| SEC-23 | Declarative runtime request guard (`runtime_guard.py`: loopback/Host/origin/Sec-Fetch-Site/method/content-type enforcement on every live request, redacted in-memory SHA-256 deny chain with zero persistent logs and offline replay) and read-only field-level data retention & erase preview (`data_retention.py`: key-material exclusion, receipt protection, no deletion); `runtimeGuardReplayUnlocksNoGate=true`, `dataRetentionPolicyUnlocksNoGate=true` |
| SEC-24 | User consent governance (`consent_governance.py`: declared explicit-consent surfaces, blocked honesty gates derived live from `HONEST_GATES` and never consentable, redacted SHA-256 grant/withdraw chain with independent offline replay proving zero residual active grant after withdrawal, no persistent logs/PII/raw phrases); `consentNeverUnlocksBlockedGate=true`, `consentGovernanceUnlocksNoGate=true` |
| SEC-27 | Offline release evidence attestation (`release_attestation.py`: domain-separated SHA-256 Merkle root binding 44 machine-verified evidence reports, single-report inclusion proofs, canonical self-hash, version/red-line/7-blocker parity and forbidden-key hygiene checks, timestamp-exempt content addressing with full self-hash coverage, isolated synthetic tamper→detect→restore drill); `releaseAttestationUnlocksNoGate=true`, not a code signature or external certification |
| SEC-26 | AST static import scanner (`import_scanner.py`: parse-only AST deny-by-default inspection of user-supplied local plugin source, 20+ forbidden imports, 20+ forbidden calls, redacted rule findings bound to SHA-256 commitments, enforced on plugin import with 403 rejection and no source persisted in manifests) and cross-chain Merkle inclusion proofs (`chain_merkle.py`: domain-separated SHA-256 trees over four redacted in-memory chains, offline single-leaf proofs, redacted field whitelist, tamper/insert/delete/reorder rejection); `importScannerUnlocksNoGate=true`, `chainMerkleUnlocksNoGate=true` |
| SEC-28 | Air-gapped recipient artifact verifier (`artifact_verifier.py`: four-file offline verification of archive + `checksums.sha256` + `signature_manifest.json` + detached ECDSA P-256 `.sig`, canonical payload binding, openssl signature verification, deterministic gzip/tar metadata, path-safe regular members, per-member SHA-256 parity, packed honest-boundary gates and six-case isolated tamper drill; no source workspace or private key needed; `unlocksNoGate=true`) |
| SEC-29 | Independent AI-governance proof with fail-closed mutation drill (`ai_governance_proof.py`: 15 live assertions over EU AI Act Arts.5/12/14/50, ISO/IEC 42001, OWASP LLM Top 10 2025 and NIST AI RMF 1.0, covering no autonomous fund custody, no fabricated revenue, no prompt/LLM runtime, loopback-bound network clients, redacted chains, human oversight and strictly read-only vendor T0 channels; eight isolated mutations prove fail-closed detection with zero real-workspace mutation; `unlocksNoGate=true`, `externallyCertified=false`) |
| SEC-30 | Full-chain fail-closed falsification drill (`falsification_drill.py`: 12 single-point controlled mutations across 9 independent verifiers — contract gates, static hygiene, AI-governance proof root, bidirectional traceability root, evidence Merkle root, offline CI mirror report/policy, lifecycle digest inventory, grade fixed point, live honesty gate literals, manifest version and release archive bytes. Every scenario runs a no-semantic-change serialization control, then invokes the corresponding verifier's pure recompute on a disposable isolated copy and requires control green → mutated red → restored green with real-workspace SHA-256 parity. Terminal red-team verifier excluded from the Merkle evidence set to remain acyclic; `unlocksNoGate=true`, `externallyCertified=false`) |
| SEC-25 | Deny-by-default runtime capability sandbox (`capability_sandbox.py`: 7 declarative intents vs 10 hard-denied capabilities, blocked gates never delegable, runtime enforcement on plugin register/layout/enable/unregister, redacted SHA-256 capability chain with offline replay) and fsync-durable ledger integrity (`durable_io.py`, 36/36 atomic writes fd-fsynced + directory fsync, `ledger_integrity.py` canonical state digest inventory and disposable tamper→detect→restore drill); `capabilitySandboxUnlocksNoGate=true`, `ledgerIntegrityUnlocksNoGate=true` |

## Forbidden Capabilities / 禁止能力
Broad host permissions, remote hosted code, OAuth / cookie / scripting privileges, external telemetry, fund handling, third-party code execution, `unsafe-inline` CSP, non-atomic ledger overwrites, rank bytes as sorting keys.

## Reporting a Vulnerability / 漏洞报告与安全联系人

**Security contact / 安全联系人：3515039@qq.com** · GitHub Private vulnerability reporting: https://github.com/Songsong13667288759/redpacket-bangbang/security/advisories/new

- Report privately via GitHub Security Advisories (preferred) or e-mail **3515039@qq.com**. Do not open public GitHub issues for suspected vulnerabilities.
- Do not include PII, QR images, salts, or payment account text in reports.
- **Coordinated vulnerability disclosure (CVD) policy / 协同披露承诺：** reports are acknowledged within **3 business days**; an initial assessment (valid / invalid / needs more information) is provided within **7 business days**; a fix or documented mitigation is targeted within **90 days** of confirmation. After a fix is released, a GitHub Security Advisory is published with credit (unless the reporter asks not to be named).
- 中文：请通过 GitHub Security Advisories（首选）或邮件 3515039@qq.com 私下报告，勿在公开 issue 披露未修复漏洞细节。承诺：3 个工作日内确认收到，7 个工作日内给出初步评估，确认后原则上 90 天内提供修复或已记录的缓解措施；修复发布后通过 GitHub Security Advisory 公开（报告人可要求不署名）。

Fixes must be verified with:

```bash
python3 test_suite.py
python3 redpacket_bangbang.py --verify
python3 redpacket_bangbang.py --audit
python3 release_grade.py --audit
python3 release_pack.py --verify
python3 compliance_kit.py --verify
python3 property_fuzz.py
python3 grade_rubric.py --grade --verify
python3 owner_backup.py --write-drill-report
python3 owner_prep_kit.py --verify
python3 release_pack.py --reproduce
python3 privacy_controls.py --verify
python3 release_signing.py --verify
python3 artifact_verifier.py --verify
python3 compatibility_matrix.py --verify
python3 owner_evidence.py --verify
python3 user_safety.py --verify
python3 global_standards.py --verify
```

本项目不设资金悬赏；报告请走上方“漏洞报告与安全联系人”一节的渠道（GitHub Security Advisories 或 3515039@qq.com），勿附个人信息、二维码原图、盐或收款账号。

## References / 参考链接
Informational links only — these are documentation references, **not** the vulnerability reporting channel. Use the channel listed under “Reporting a Vulnerability” above (GitHub Security Advisories / 3515039@qq.com):
- Repository security policy: https://github.com/Songsong13667288759/redpacket-bangbang/blob/main/SECURITY.md
- OpenSSF Scorecard public results: https://scorecard.dev/viewer/?uri=github.com/Songsong13667288759/redpacket-bangbang
- Project official site: https://red-and-blue-official.app.workbuddy.host/

以上均为说明性参考链接，不构成漏洞受理渠道；报告请使用上方“漏洞报告与安全联系人”一节的渠道。

## Honest Boundary / 诚实边界
Local release-grade evidence (`localDeliveryStatus=ready_for_local_offline_use`) never unlocks `productionReadinessGate=blocked` or `publicLaunchAllowed=false`. Seven public-release blockers remain declared in `release_grade.json`. An A+ engineering grade (`grade_report.json`), `threat_model.json` and the global standards matrix (`global_standards_matrix.json`, A+ 100/100 on 436 locally machine-verified/not-applicable technical clauses across 70 frameworks) are local engineering evidence only, not marketplace approval, compliance certification, pentest report, code signature or public launch permission. The 52 owner-only external evidence clauses (store review, platform notarization, DPIA, ISMS/SOC 2 attestation, hosted SLSA L3 builder) remain explicitly pending.
