# Global Market & Software Development Standards Conformance Matrix / 全球市场与软件开发标准符合性矩阵

**Version / 版本:** `2.14.0` · **Local technical grade / 本机技术评级:** `A+ (100.0/100)`

> **Honest boundary / 诚实边界:** A+ / 100.0 仅覆盖全球标准中本机可机器验证及架构不适用的技术条款；外部审核、平台证书公证、DPIA 与真机 QA 仍须所有者提供真实证据，且不放宽任何门禁。
>
> `publicLaunchAllowed=False` · `productionReadinessGate=blocked` · `isMarketplaceApproval=false` · `isComplianceCertification=false` · `unlocksNoGate=true`

## Coverage / 覆盖范围

- 75 frameworks / 个全球市场与标准体系
- 524 clauses total / 项条款（429 机器验证 + 37 架构不适用 + 58 所有者外部证据）
- Local technical conformance / 本机技术符合性: **466/466 (100.0/100, A+)**
- All frameworks at A+ / 全部框架达 A+: **true**
- Externally certified / 外部认证: **false** (owner evidence pending / 待所有者提供真实证据)

## Framework Matrix / 框架矩阵

| Framework / 标准 | Clauses / 条款 | Technical / 技术项 | Score / 得分 | Grade / 评级 | Owner evidence / 外部证据 |
|---|---:|---:|---:|---|---:|
| Chrome Web Store Program Policies + Manifest V3 (`CWS`) | 8 | 7/7 | 100.0 | A+ | 1 pending |
| Mozilla Firefox Add-ons Review Policy (`AMO`) | 6 | 5/5 | 100.0 | A+ | 1 pending |
| Microsoft Edge Add-ons Program Policies (`EDGE`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| Apple App Store / Mac App Store Review Guidelines (`APPLE`) | 7 | 5/5 | 100.0 | A+ | 2 pending |
| Google Play Data Safety & Device Compatibility (`GPLAY`) | 6 | 4/4 | 100.0 | A+ | 2 pending |
| Shopify App Store Requirements / Protected Customer Data (`SHOPIFY`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| PyPI / npm Package Publishing Standards (`PYPI_NPM`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| OWASP ASVS 4.0 (`OWASP_ASVS`) | 14 | 14/14 | 100.0 | A+ | 0 pending |
| OWASP MASVS (`OWASP_MASVS`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| WCAG 2.2 Level AA / ISO 40500 (`WCAG22`) | 14 | 14/14 | 100.0 | A+ | 0 pending |
| ISO/IEC 27001:2022 Annex A (technical) (`ISO27001`) | 11 | 10/10 | 100.0 | A+ | 1 pending |
| ISO/IEC 27701:2019 Privacy Information Management (`ISO27701`) | 6 | 5/5 | 100.0 | A+ | 1 pending |
| AICPA SOC 2 Trust Services Criteria (`SOC2`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| GDPR / CCPA-CPRA / PIPL technical clauses (`PRIVACY`) | 12 | 11/11 | 100.0 | A+ | 1 pending |
| SLSA v1.0 + in-toto Provenance (`SLSA`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| OpenSSF Scorecard + CII Best Practices (`OPENSSF`) | 11 | 10/10 | 100.0 | A+ | 1 pending |
| NIST SP 800-218 Secure Software Development Framework (`NIST_SSDF`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| PCI DSS v4.0 (scope & exclusion) (`PCI_DSS`) | 3 | 2/2 | 100.0 | A+ | 1 pending |
| SemVer 2.0.0 / CycloneDX 1.5 / OpenAPI 3.1 (`SEMVER_CDX`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| ISO/IEC 25010:2023 Software Product Quality Model (`ISO25010`) | 8 | 8/8 | 100.0 | A+ | 0 pending |
| ISO/IEC 12207:2017 Software Lifecycle Processes (`ISO12207`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| ISO/IEC 15288:2023 Systems Lifecycle Processes (`ISO15288`) | 4 | 4/4 | 100.0 | A+ | 0 pending |
| ISO/IEC 5055:2021 Automated Software Quality & Code Quality (`ISO5055`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| ISO 9001:2015 Quality Management (technical clauses) (`ISO9001`) | 6 | 5/5 | 100.0 | A+ | 1 pending |
| CMMI 3.0 for Development (technical practices) (`CMMI3`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| OWASP SAMM 2.0 Software Assurance Maturity (`OWASP_SAMM`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| OWASP Top 10 2021 Web Application Security Risks (`OWASP_TOP10`) | 10 | 10/10 | 100.0 | A+ | 0 pending |
| NIST SP 800-53 Rev.5 Technical Security Baseline (`NIST80053`) | 9 | 9/9 | 100.0 | A+ | 0 pending |
| ISO/IEC 27002:2022 Information Security Controls (`ISO27002`) | 8 | 8/8 | 100.0 | A+ | 0 pending |
| ISO/IEC 27034-1 Application Security (`ISO27034`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| IEEE 730-2014 Software Quality Assurance (`IEEE730`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| ISO/IEC 5230:2020 OpenChain + ISO/IEC 19770-2 SBOM (`OPENCHAIN`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| ISO/IEC 42010:2011 Architecture Description (`ISO42010`) | 4 | 4/4 | 100.0 | A+ | 0 pending |
| EU Cyber Resilience Act 2024/2847 + UK PSTI Act 2023 (`EU_CRA`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| Python PEP 8 / PEP 257 / PEP 621 + 12-Factor App (`PEP8`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| DORA / Accelerate Engineering Performance Practices (`DORA`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| ISO 22301:2019 Business Continuity (technical recovery) (`ISO22301`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| ISO/IEC 20000-1:2018 Service Management (technical clauses) (`ISO20000`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| CIS Controls v8 (IG1/IG2 technical safeguards) (`CIS8`) | 13 | 12/12 | 100.0 | A+ | 1 pending |
| OWASP API Security Top 10 2023 (`APISEC`) | 10 | 10/10 | 100.0 | A+ | 0 pending |
| ISO/IEC 29110:2017 Very Small Entities Software Lifecycle (`ISO29110`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| ISO/IEC 14764:2006 Software Maintenance (`ISO14764`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| ISO/IEC 15939:2007 Software Measurement Process (`ISO15939`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| IEEE 1012-2016 Software Verification and Validation (`IEEE1012`) | 6 | 6/6 | 100.0 | A+ | 0 pending |
| IEEE 1028-2008 Software Reviews and Audits (`IEEE1028`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| EN 301 549 v3.2.1 / Section 508 ICT Accessibility (`EN301549`) | 8 | 7/7 | 100.0 | A+ | 1 pending |
| ACSC Essential Eight + Singapore Cyber Essentials (`ESSENTIAL8`) | 10 | 9/9 | 100.0 | A+ | 1 pending |
| GB/T 8566 / GB/T 22239 等保2.0 / GB/T 35273 technical clauses (`GB_STD`) | 9 | 8/8 | 100.0 | A+ | 1 pending |
| COBIT 2019 / ITIL 4 technical governance and release clauses (`COBIT_ITIL`) | 8 | 7/7 | 100.0 | A+ | 1 pending |
| SPDX 2.3 / REUSE 3.0 / ISO/IEC 29147 & 30111 (`SPDX_REUSE`) | 5 | 5/5 | 100.0 | A+ | 0 pending |
| NIST SP 800-207 Zero Trust + SP 800-161 C-SCRM (`NIST_ZT`) | 8 | 7/7 | 100.0 | A+ | 1 pending |
| NIST Privacy Framework 1.0 + ISO/IEC 27017 / 27018 technical clauses (`NIST_PF`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| CWE Top 25 (2024) + SEI CERT Python + OWASP Cheat Sheet Series (`CWE_CERT`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| ISO/IEC 40500:2012 / WCAG 2.0 + WAI-ARIA 1.2 accessibility (`ISO40500`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| NIST SP 800-92 Log Management + ISO/IEC 27001 A.8.15 / A.8.16 (`LOG_MGMT`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| GDPR Art.5(1)(e) Storage Limitation + ISO/IEC 27701 + NIST PF PR.DP (`DATA_LIFE`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| OWASP API Security Top 10 (API4/API6/API8) + NIST SP 800-53 SC-7 / SI-4 (`API_GUARD`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| GDPR Art.7 Consent Conditions / Art.7(3) Withdrawal + ISO/IEC 31700 Privacy by Design (`CONSENT_GDPR`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| PIPL Art.14-16 + CCPA/CPRA §1798.120 Consent and Withdrawal (`CONSENT_PIPL`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| NIST SP 800-53 PL-4 / CA-7 + ISO/IEC 27001 A.5.34 + NIST PF GV.RM Gate Governance (`GATE_ETHICS`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| NIST SP 800-53 AC-6 / SC-39 + CWE-250 + OWASP MASVS Least Privilege Capability Sandbox (`CAP_SANDBOX`) | 8 | 7/7 | 100.0 | A+ | 1 pending |
| NIST SP 800-53 CP-9 / SI-12 + ISO/IEC 27001 A.8.13 / A.8.14 fsync Crash Durability (`DURABILITY`) | 7 | 6/6 | 100.0 | A+ | 1 pending |
| MV3 Host Permissions + OWASP Plugin Security + NIST SP 800-161 C-SCRM Plugin Supply Chain (`PLUGIN_ECO`) | 6 | 5/5 | 100.0 | A+ | 1 pending |
| OWASP ASVS 5.2.2 / CWE-94 / NIST SP 800-218 SA-11 Static Source Inspection (`AST_SUPPLY`) | 7 | 5/5 | 100.0 | A+ | 2 pending |
| NIST SP 800-53 AU-10 / ISO/IEC 27001 A.8.15 / RFC 6962 Merkle Inclusion Proofs (`MERKLE_AUDIT`) | 7 | 5/5 | 100.0 | A+ | 2 pending |
| GDPR Art.25 / ISO/IEC 27001 A.8.12 / CCPA §1798.100 Redacted Import Boundary (`IMPORT_PRIVACY`) | 7 | 5/5 | 100.0 | A+ | 2 pending |
| NIST SP 800-53 AU-10 / CM-3 / ISO/IEC 27001 A.8.15 Evidence Attestation (`EVIDENCE_ATTEST`) | 6 | 4/4 | 100.0 | A+ | 2 pending |
| NIST SP 800-53 SI-4 / ISO/IEC 27001 A.8.16 / CIS Controls v8 8.5 Report Drift Detection (`DRIFT_DETECT`) | 7 | 5/5 | 100.0 | A+ | 2 pending |
| GDPR Art.5(1)(c) Data Minimization / ISO/IEC 27001 A.8.12 Evidence Privacy Hygiene (`AUDIT_PRIVACY`) | 8 | 6/6 | 100.0 | A+ | 2 pending |
| NIST SP 800-53 SI-7 / CM-7 / ISO/IEC 27001 A.8.15 Air-Gapped Artifact Integrity (`ARTIFACT_VERIFY`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| NIST AI RMF 1.0 / ISO/IEC 42001:2023 / EU AI Act Art.50 AI Transparency (technical clauses) (`AI_TRUST`) | 5 | 4/4 | 100.0 | A+ | 1 pending |
| Regulation (EU) 2024/1689 AI Act -- Arts.5, 12, 14, 50 (`EU_AI_ACT`) | 9 | 7/7 | 100.0 | A+ | 2 pending |
| ISO/IEC 42001:2023 AI Management System -- Risk, Data & Lifecycle (`ISO42001`) | 6 | 5/5 | 100.0 | A+ | 1 pending |
| OWASP Top 10 for LLM Applications 2025 -- LLM01/02/05/06/09 (`OWASP_LLM`) | 11 | 10/10 | 100.0 | A+ | 1 pending |
| NIST AI RMF 1.0 -- GOVERN / MAP / MEASURE / MANAGE (`NIST_AI_RMF`) | 5 | 4/4 | 100.0 | A+ | 1 pending |

## Owner-only External Evidence / 仅所有者可提供的外部证据

These clauses are deliberately **not** marked conformant by code; import real evidence via `owner_evidence.py` and complete the corresponding store/authority process:

以下条款刻意**不**由代码自证达标；请通过 `owner_evidence.py` 导入真实证据并完成相应市场/主管机构流程：

- `CWS-08` (CWS) — Chrome Web Store developer account, listing review and publication: Owner Chrome Web Store developer registration, MV3 package review approval and listing URL
- `AMO-06` (AMO) — Firefox Add-ons reviewer approval and AMO-signed XPI: Owner AMO account, reviewer approval notice and published AMO listing
- `EDGE-05` (EDGE) — Edge Add-ons publisher verification and store review: Owner Microsoft Partner / Edge Add-ons publisher verification and approval notice
- `APPLE-06` (APPLE) — Apple Developer ID code signing and notarytool acceptance: Owner Apple Developer ID certificate, codesign --verify --deep --strict and xcrun notarytool receipt
- `APPLE-07` (APPLE) — App Review approval: Owner App Store Connect submission approval and published product page
- `GPLAY-05` (GPLAY) — Real-device QA across Android API levels and architectures: Owner real-device test matrix CSV and signed Play Console release
- `GPLAY-06` (GPLAY) — Google Play publisher account, Data Safety declaration and review: Owner Play Console approval and published listing
- `SHOPIFY-05` (SHOPIFY) — Shopify Partner submission and App Store approval: Owner Shopify Partner app review approval and listing URL
- `PYPI-05` (PYPI_NPM) — Registry account, 2FA and Trusted Publisher configuration: Owner PyPI/npm account with 2FA or Trusted Publishing and published package URL
- `ISO-11` (ISO27001) — Certified ISMS scope, Statement of Applicability and audit: Owner-accredited certification body ISMS certificate and Statement of Applicability
- `ISO27701-01` (ISO27701) — Named controller/processor roles and DPO contact: Owner privacy governance record naming controller/processor and DPO contact
- `SOC2-07` (SOC2) — Independent auditor SOC 2 report: Owner licensed CPA firm SOC 2 Type I/II report
- `PRIV-04` (PRIVACY) — Qualified jurisdiction-specific legal opinion and DPIA: Owner signed DPIA/legal review document imported via owner_evidence.py --import-b04
- `SLSA-07` (SLSA) — Isolated hosted CI builder with provenance attestation: Owner hosted SLSA L3 builder attestation; local offline build honestly self-assesses L0
- `SC-11` (OPENSSF) — Hosted repository governance signals: Owner public repository branch protection, contributor history and OpenSSF Scorecard run
- `PCI-03` (PCI_DSS) — Payment compliance opinion if any real payout channel is enabled: Owner qualified QSA / payment-compliance assessment before enabling real payouts
- `Q9001-06` (ISO9001) — Accredited ISO 9001 certification body audit: Owner accredited ISO 9001 certificate and audit report
- `CMMI-07` (CMMI3) — Independent CMMI appraisal: Owner CMMI Lead Appraiser appraisal report and maturity rating
- `CRA-07` (EU_CRA) — EU declaration of conformity and notified-body assessment: Owner EU declaration of conformity, technical file and notified-body assessment where applicable
- `BC-05` (ISO22301) — Accredited ISO 22301 business continuity certification: Owner accredited ISO 22301 certificate and continuity exercise records
- `ITSMS-05` (ISO20000) — Accredited ISO/IEC 20000-1 certification: Owner accredited ISO/IEC 20000-1 certificate and service-management audit report
- `CIS8-13` (CIS8) — Independent CIS Controls v8 implementation assessment: Owner CIS Controls v8 IG1/IG2 assessment report
- `EN549-08` (EN301549) — Independent assistive-technology accessibility audit: Owner VPAT 2.5 report and third-party screen-reader test evidence
- `E8-10` (ESSENTIAL8) — Independent maturity-level or Cyber Essentials certification: Owner Essential Eight ML assessment or Singapore Cyber Essentials certificate
- `GBT-09` (GB_STD) — MLPS 2.0 grading filing and accredited assessment: Owner MLPS 2.0 filing certificate and accredited assessment report
- `COBIT-08` (COBIT_ITIL) — Independent governance and service-management appraisal: Owner COBIT 2019 process assessment or ITIL 4 certification
- `ZT-08` (NIST_ZT) — Independent enterprise Zero Trust or C-SCRM evaluation: Owner enterprise Zero Trust architecture assessment or C-SCRM audit report
- `NPF-07` (NIST_PF) — Independent privacy governance and cloud-privacy assessment: Owner NIST Privacy Framework profile or ISO/IEC 27018 certification evidence
- `CWE-07` (CWE_CERT) — Third-party CWE/CERT static analysis and manual code review: Owner external SAST report and independent secure-code review sign-off
- `I40500-07` (ISO40500) — Independent WCAG conformance and assistive-technology validation: Owner third-party WCAG 2.0 AA audit or VPAT report
- `LM-07` (LOG_MGMT) — External log retention and monitoring governance review: Owner NIST SP 800-92 / ISO 27001 A.8.15-A.8.16 audit evidence
- `DL-07` (DATA_LIFE) — External DPIA and statutory retention-period determination: Owner DPIA, DPO sign-off and jurisdiction-specific retention schedule
- `AG-07` (API_GUARD) — External API security assessment and gateway hardening review: Owner third-party API penetration test and deployment gateway review
- `CG-07` (CONSENT_GDPR) — External lawful-basis review and consent UX audit: Owner DPO legal opinion and jurisdictional consent notice review
- `CP-07` (CONSENT_PIPL) — External privacy counsel sign-off for target jurisdictions: Owner privacy counsel opinion and regional notice localization evidence
- `GE-07` (GATE_ETHICS) — External audit of release-gate separation and consent administration: Owner third-party governance audit and legal gate sign-off
- `CS-08` (CAP_SANDBOX) — External least-privilege and isolation assessment: Owner third-party plugin sandbox penetration test and review sign-off
- `DU-07` (DURABILITY) — External recovery-time/drill verification on target operating systems: Owner documented DR test on real deployment hardware and filesystem
- `PE-06` (PLUGIN_ECO) — External marketplace policy review and publisher identity verification: Owner store publisher verification, notarization and marketplace review receipts
- `AS-06` (AST_SUPPLY) — External review of AST rule coverage against target plugin languages: Owner third-party application-security assessment of import scanner rules
- `AS-07` (AST_SUPPLY) — External adversarial plugin corpus and bypass testing: Owner red-team report and remediation sign-off for plugin import surface
- `MA-06` (MERKLE_AUDIT) — External review of Merkle domain separation and proof-verification logic: Owner third-party cryptography review of chain_merkle.py
- `MA-07` (MERKLE_AUDIT) — External audit of audit-chain completeness on deployed instances: Owner notarized deployment audit of audit-chain integrity
- `IP-06` (IMPORT_PRIVACY) — External DPIA of user-supplied plugin source handling: Owner DPO privacy review covering user-imported source text
- `IP-07` (IMPORT_PRIVACY) — External review of multilingual import disclosures for target markets: Owner localized privacy notice legal sign-off
- `EA-05` (EVIDENCE_ATTEST) — External review of evidence Merkle domain separation and proof verification: Owner third-party cryptography assessment of release_attestation.py
- `EA-06` (EVIDENCE_ATTEST) — External notarization of the complete evidence package: Owner notarized audit of evidence attestation root and archive
- `DD-06` (DRIFT_DETECT) — External audit of version, gate and blocker parity across distributed builds: Owner audited distribution checklist
- `DD-07` (DRIFT_DETECT) — External red-team exercise against the evidence bundle: Owner red-team report on evidence tampering detection
- `AP-06` (AUDIT_PRIVACY) — External DPO / counsel review of evidence report contents: Owner privacy review of attestation and evidence bundle
- `AP-07` (AUDIT_PRIVACY) — External store review of the evidence package: Owner store submission and review receipt
- `AV-05` (ARTIFACT_VERIFY) — External cryptographic review of the air-gapped verification procedure: Owner third-party review of artifact_verifier.py and detached signature procedure
- `AIT-05` (AI_TRUST) — External AI transparency and conformity review of the revenue-channel presentation: Owner external legal/audit evidence; never fabricated or claimed as certification
- `EAI-08` (EU_AI_ACT) — External legal conformity assessment if an AI system is ever integrated: Owner-qualified EU conformity assessment; never self-certified
- `EAI-09` (EU_AI_ACT) — Registration record for any future in-scope high-risk AI system: Owner regulatory registration receipt
- `IS-06` (ISO42001) — Independent ISO/IEC 42001 certification audit: Owner accredited-body audit report
- `OLLM-11` (OWASP_LLM) — External red-team if a model interface is added in a future release: Owner commissioned LLM red-team report
- `NR-05` (NIST_AI_RMF) — Third-party AI RMF profile evaluation and governance attestation: Owner external assessor report

## Verification / 验证命令

```bash
python3 global_standards.py --write
python3 global_standards.py --verify
```
