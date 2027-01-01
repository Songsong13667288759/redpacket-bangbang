# Standards Bidirectional Traceability / 标准条款双向可追溯矩阵

**Version / 版本:** `2.14.0` · **Recomputed / 独立复算:** 429/429 (100.0/100)

> **Honest boundary / 诚实边界:** 独立复算只覆盖本机可机器验证与架构不适用条款；外部认证、平台审核与公证仍须所有者提供真实证据，不解锁任何门禁。
> `unlocksNoGate=true` · `publicLaunchAllowed=False` · `productionReadinessGate=blocked`

## Coverage / 覆盖统计

- 524 clauses / 项条款（429 机器验证 + 37 架构不适用 + 58 所有者外部证据）
- 129 independent assertion keys / 个独立复算断言键
- 126 reverse assertion links / 条反向断言索引 · 13 evidence-source links / 条证据源索引
- Consistency mismatches / 一致性冲突: **0** · Uncovered / 未覆盖断言: **0**

## Evidence Sources / 证据源反向索引

| Source / 证据源 | Clauses / 支撑条款数 |
|---|---:|
| `ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources` | 18 |
| `ai_vendor_revenue.py / vendor_channels.py / plugin.json / contract.json / HONEST_GATES` | 3 |
| `artifact_verifier.py / dist archive + checksums + signature_manifest + detached sig` | 3 |
| `capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute` | 15 |
| `consent_governance.py / redpacket_bangbang.py + live decision replay` | 17 |
| `dev_standards.py + 25 Python modules + contract/OpenAPI/CI` | 69 |
| `dist archive + checksums.sha256 + release_signing.py live verify` | 23 |
| `import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute` | 12 |
| `plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts` | 8 |
| `privacy_controls_report.json / quality_audit.json / permission_audit.json / others` | 84 |
| `redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json` | 156 |
| `release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute` | 12 |
| `runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay` | 9 |

## Clause Forward Traceability / 条款正向追溯

| ID | Assertion / 断言 | Source / 证据源 | Declared / 声明 | Recomputed / 复算 | Consistent / 一致 |
|---|---|---|---|---|---|
| `CWS-01` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CWS-02` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWS-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWS-04` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWS-05` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CWS-06` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWS-07` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `AMO-01` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `AMO-02` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `AMO-03` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `AMO-04` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `AMO-05` | `export_bundle` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EDGE-01` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `EDGE-02` | `zero_external_html_refs` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EDGE-03` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `EDGE-04` | `headers_complete` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APPLE-01` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APPLE-02` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `APPLE-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APPLE-04` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APPLE-05` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GPLAY-01` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `GPLAY-02` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GPLAY-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GPLAY-04` | `compat_matrix` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SHOPIFY-01` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SHOPIFY-02` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SHOPIFY-03` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SHOPIFY-04` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PYPI-01` | `semver_aligned` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PYPI-02` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `PYPI-03` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PYPI-04` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ASVS-01` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-04` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-05` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-06` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-07` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ASVS-08` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ASVS-09` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ASVS-10` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-11` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-12` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ASVS-13` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ASVS-14` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `MASVS-01` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `MASVS-02` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `MASVS-04` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `MASVS-05` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `WCAG-01` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-02` | `contrast_aa` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-03` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-05` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-06` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-07` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-08` | `no_focus_obstruction` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-09` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-10` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-11` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-12` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `WCAG-13` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO-04` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO-05` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO-06` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO-07` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO-08` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ISO-09` | `ci_offline` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO-10` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO27701-02` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO27701-03` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO27701-04` | `user_rights` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO27701-05` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO27701-06` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SOC2-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SOC2-02` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SOC2-03` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SOC2-04` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SOC2-05` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SOC2-06` | `semver_aligned` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GDPR-01` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `GDPR-02` | `preflight` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GDPR-03` | `export_bundle` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GDPR-04` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GDPR-05` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CCPA-01` | `user_rights` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CCPA-02` | `export_bundle` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PIPL-01` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PIPL-02` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `PIPL-03` | `user_rights` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SLSA-01` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SLSA-02` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SLSA-03` | `slsa_provenance` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SLSA-04` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SLSA-05` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SLSA-06` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SC-01` | `binary_artifacts_clean` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SC-02` | `ci_offline` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SC-03` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SC-04` | `ci_offline` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SC-05` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SC-06` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SC-07` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SC-08` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SC-09` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SC-10` | `scorecard_selfcheck` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SSDF-01` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SSDF-02` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SSDF-03` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SSDF-04` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SSDF-05` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SSDF-06` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PCI-02` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SEMVER-01` | `semver_aligned` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CDX-02` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CDX-03` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CDX-04` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `OAS-05` | `openapi_parity` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SQ10-01` | `contract_openapi_parity` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQ10-02` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SQ10-03` | `compat_matrix` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SQ10-04` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SQ10-05` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SQ10-06` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SQ10-07` | `complexity_budget` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQ10-08` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `L12207-01` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L12207-02` | `route_traceability` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L12207-03` | `ast_hygiene` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L12207-04` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L12207-05` | `acceptance_parity` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `L12207-06` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L15288-01` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `L15288-02` | `route_traceability` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L15288-03` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `L15288-04` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q5055-01` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `Q5055-02` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `Q5055-03` | `complexity_budget` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q5055-04` | `rate_limit` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `Q5055-05` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `Q5055-06` | `code_hygiene` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q9001-01` | `docs_complete` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q9001-02` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q9001-03` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q9001-04` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `Q9001-05` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CMMI-01` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CMMI-02` | `config_as_code` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CMMI-03` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CMMI-04` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CMMI-05` | `acceptance_parity` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CMMI-06` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SAMM-01` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SAMM-02` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SAMM-03` | `no_eval_exec` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SAMM-04` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SAMM-05` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-02` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `TOP10-03` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-04` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-05` | `headers_complete` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-06` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `TOP10-08` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `TOP10-09` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `NIST53-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `NIST53-02` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `NIST53-03` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `NIST53-04` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `NIST53-05` | `config_as_code` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `NIST53-07` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `NIST53-08` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `NIST53-09` | `error_handling` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `ISO2-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO2-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ISO2-04` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO2-05` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO2-06` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ISO2-07` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ISO2-08` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `APPSEC-01` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `APPSEC-02` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `APPSEC-03` | `no_eval_exec` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `APPSEC-04` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `APPSEC-05` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `SQA-01` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SQA-02` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA-03` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA-04` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA-05` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `OC-01` | `sbom_license` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `OC-02` | `sbom_license` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `OC-03` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `OC-04` | `sbom_license` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `OC-05` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `ARCH-01` | `route_traceability` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `ARCH-02` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ARCH-03` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ARCH-04` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CRA-01` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CRA-02` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CRA-03` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CRA-04` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `CRA-05` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PEP8-01` | `ast_hygiene` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `PEP8-02` | `module_docstrings` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `PEP8-03` | `no_eval_exec` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `PEP8-04` | `no_hardcoded_secrets` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `PEP8-05` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `PEP8-06` | `config_as_code` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `DORA-01` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `DORA-02` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `DORA-03` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `DORA-04` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `DORA-05` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `BC-01` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `BC-02` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `BC-03` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `BC-04` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ITSMS-01` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ITSMS-02` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `ITSMS-03` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ITSMS-04` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CIS8-01` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-02` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-03` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CIS8-04` | `headers_complete` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-06` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-07` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CIS8-08` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CIS8-09` | `zero_external_html_refs` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-10` | `atomic_writes` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CIS8-11` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CIS8-12` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APISEC-03` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `APISEC-04` | `rate_limit` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APISEC-05` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APISEC-06` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APISEC-08` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `APISEC-09` | `openapi_parity` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `VSE-01` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `VSE-02` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `VSE-03` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `VSE-04` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `VSE-05` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `VSE-06` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `MAINT-01` | `semver_aligned` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `MAINT-02` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `MAINT-03` | `complexity_budget` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `MAINT-04` | `acceptance_parity` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `MAINT-05` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `MEAS-01` | `data_dictionary` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `MEAS-02` | `code_hygiene` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `MEAS-03` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `MEAS-04` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `MEAS-05` | `json_canonical` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA1012-01` | `contract_openapi_parity` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA1012-02` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA1012-03` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SQA1012-04` | `ast_hygiene` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `SQA1012-05` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SQA1012-06` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `REV1028-01` | `release_automation` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `REV1028-02` | `route_traceability` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `REV1028-03` | `error_handling` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `REV1028-04` | `docs_complete` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `REV1028-05` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `EN549-01` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-02` | `contrast_aa` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-03` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-04` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-05` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-06` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `EN549-07` | `no_focus_obstruction` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `E8-01` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `E8-02` | `sbom_license` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `E8-04` | `zero_external_html_refs` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `E8-05` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `E8-08` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `E8-09` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `GBT-01` | `traceability_matrix` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `GBT-02` | `unit_tests` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `GBT-03` | `loopback_only` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GBT-04` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GBT-05` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `GBT-06` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `GBT-07` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `GBT-08` | `user_rights` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `COBIT-01` | `no_third_party_code` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `COBIT-02` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `COBIT-03` | `version_lockstep` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `COBIT-04` | `ci_pipeline` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `COBIT-05` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ITIL-06` | `reproducible` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `ITIL-07` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SPDX-01` | `sbom_cyclonedx` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SPDX-02` | `sbom_license` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `SPDX-03` | `security_policy` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SPDX-04` | `threat_model` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `SPDX-05` | `honest_boundary` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ZT-01` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ZT-02` | `least_privilege` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `ZT-03` | `preflight` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ZT-04` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `ZT-05` | `hash_chains` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CSCRM-06` | `slsa_provenance` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CSCRM-07` | `signed_detached` | dist archive + checksums.sha256 + release_signing.py live verify | True | True | True |
| `NPF-01` | `local_lifecycle_inventory` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `NPF-02` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `NPF-03` | `local_lifecycle_drill` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `NPF-04` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `NPF-05` | `plugin_admission_static_guard` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `NPF-06` | `zero_cross_border` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `CWE-01` | `plugin_admission_static_guard` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `CWE-02` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWE-03` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWE-04` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CWE-05` | `error_handling` | dev_standards.py + 25 Python modules + contract/OpenAPI/CI | True | True | True |
| `CWE-06` | `plugin_admission_receipt_chain` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `I40500-01` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `I40500-02` | `contrast_aa` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `I40500-03` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `I40500-04` | `no_focus_obstruction` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `I40500-05` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `I40500-06` | `wcag22` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `LM-01` | `runtime_guard_enforced` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `LM-02` | `runtime_guard_replay` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `LM-03` | `runtime_guard_no_persistent_logs` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `LM-04` | `runtime_guard_redacted_chain` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `LM-05` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `LM-06` | `rate_limit` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `DL-01` | `data_retention_dictionary` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `DL-02` | `data_retention_inventory` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `DL-03` | `erase_two_factor` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `DL-04` | `data_retention_preview` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `DL-05` | `no_pii_salt_qr` | privacy_controls_report.json / quality_audit.json / permission_audit.json / others | True | True | True |
| `DL-06` | `local_lifecycle_inventory` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `AG-01` | `bounded_json` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `AG-02` | `origin_guard` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `AG-03` | `csp_hash_locked` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `AG-04` | `runtime_guard_enforced` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `AG-05` | `runtime_guard_redacted_chain` | runtime_guard.py / data_retention.py / redpacket_bangbang.py + live replay | True | True | True |
| `AG-06` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CG-01` | `consent_scopes_declared` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CG-02` | `consent_governance_enforced` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CG-03` | `consent_withdrawal_zero_residual` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CG-04` | `consent_no_persistent_logs` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CG-05` | `consent_chain_replay` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CG-06` | `consent_never_unlocks_gate` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CP-01` | `consent_governance_enforced` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CP-02` | `consent_withdrawal_zero_residual` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CP-03` | `consent_never_unlocks_gate` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CP-04` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `CP-05` | `consent_enforcement_evidence` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CP-06` | `consent_chain_replay` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-01` | `consent_never_unlocks_gate` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-02` | `consent_governance_enforced` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-03` | `consent_no_persistent_logs` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-04` | `consent_enforcement_evidence` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-05` | `consent_chain_replay` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `GE-06` | `consent_scopes_declared` | consent_governance.py / redpacket_bangbang.py + live decision replay | True | True | True |
| `CS-01` | `capability_deny_by_default` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-02` | `capability_enforcement_wired` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-03` | `capability_denied_never_escalate` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-04` | `capability_gate_never_delegable` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-05` | `capability_chain_replay` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-06` | `capability_denied_never_escalate` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `CS-07` | `capability_enforcement_wired` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-01` | `durable_fsync_all_atomic_writes` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-02` | `directory_fsync_rename` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-03` | `ledger_integrity_drill` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-04` | `ledger_integrity_drill` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-05` | `ledger_integrity_drill` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `DU-06` | `durable_fsync_all_atomic_writes` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `PE-01` | `zero_external_requests` | redpacket_bangbang.py / user_safety.py / HTML / CI / sbom.json | True | True | True |
| `PE-02` | `plugin_admission_static_guard` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `PE-03` | `plugin_admission_receipt_chain` | plugin_admission.py / local_lifecycle.py / plugin_host.py + receipts | True | True | True |
| `PE-04` | `capability_enforcement_wired` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `PE-05` | `ledger_integrity_drill` | capability_sandbox.py / ledger_integrity.py / durable_io.py + live replay & fsync recompute | True | True | True |
| `AS-01` | `import_scanner_default_deny` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `AS-02` | `import_scanner_no_execution` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `AS-03` | `import_scanner_redacted_findings` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `AS-04` | `import_scanner_wired_and_replay` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `MA-01` | `merkle_domain_separated_tree` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `MA-02` | `merkle_inclusion_proofs` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `MA-03` | `merkle_tamper_rejection` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `MA-04` | `merkle_redacted_whitelist` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `IP-01` | `import_gate_no_pii_persistence` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `IP-02` | `import_gate_enforced_on_register` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `IP-03` | `import_merkle_endpoints_contract` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `IP-04` | `import_merkle_unlocks_no_gate` | import_scanner.py / chain_merkle.py / redpacket_bangbang.py + live AST & Merkle recompute | True | True | True |
| `EA-01` | `attestation_merkle_root` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `EA-02` | `attestation_self_hash_integrity` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `EA-03` | `attestation_isolated_drill` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `DD-01` | `attestation_version_alignment` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `DD-02` | `attestation_red_line_parity` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `DD-03` | `attestation_blocker_parity` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `DD-04` | `attestation_timestamp_content_address` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AP-01` | `attestation_privacy_hygiene` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AP-02` | `attestation_no_user_ledgers` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AP-03` | `attestation_merkle_proofs` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AP-04` | `attestation_unlocks_no_gate` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AP-08` | `attestation_endpoints_wired` | release_attestation.py / 44 evidence reports / contract.json + live Merkle proof recompute | True | True | True |
| `AV-01` | `artifact_air_gapped_signature` | artifact_verifier.py / dist archive + checksums + signature_manifest + detached sig | True | True | True |
| `AV-02` | `artifact_tar_hygiene_and_checksums` | artifact_verifier.py / dist archive + checksums + signature_manifest + detached sig | True | True | True |
| `AV-03` | `artifact_fail_closed_tamper_drill` | artifact_verifier.py / dist archive + checksums + signature_manifest + detached sig | True | True | True |
| `AIT-01` | `ai_revenue_no_custody_no_fabrication` | ai_vendor_revenue.py / vendor_channels.py / plugin.json / contract.json / HONEST_GATES | True | True | True |
| `AIT-02` | `ai_vendor_channels_isolated_from_ranking` | ai_vendor_revenue.py / vendor_channels.py / plugin.json / contract.json / HONEST_GATES | True | True | True |
| `AIT-03` | `ai_human_oversight_transparency` | ai_vendor_revenue.py / vendor_channels.py / plugin.json / contract.json / HONEST_GATES | True | True | True |
| `EAI-01` | `eu_ai_act_prohibited_practices_absent` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `EAI-02` | `eu_ai_act_art50_transparency` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `EAI-03` | `eu_ai_act_art12_logging` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `EAI-04` | `eu_ai_act_art14_human_oversight` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `EAI-05` | `ai_mutational_fail_closed_drill` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `IS-01` | `iso42001_risk_and_impact_assessment` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `IS-02` | `iso42001_data_governance` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `IS-03` | `iso42001_ai_lifecycle_boundary` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `IS-04` | `eu_ai_act_art12_logging` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-01` | `owasp_llm01_no_prompt_injection_surface` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-02` | `owasp_llm02_sensitive_info_disclosure` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-03` | `owasp_llm05_improper_output_handling` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-04` | `owasp_llm06_no_excessive_agency` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-05` | `owasp_llm09_no_misinformation` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `OLLM-06` | `ai_mutational_fail_closed_drill` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `NR-01` | `nist_ai_rmf_govern` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `NR-02` | `nist_ai_rmf_map_measure_manage` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |
| `NR-03` | `ai_vendor_board_readonly_t0` | ai_governance_proof.json / ai_governance_proof.py / EU AI Act + ISO 42001 + OWASP LLM + NIST AI RMF sources | True | True | True |

## Verification / 验证命令

```bash
python3 standards_traceability.py --write
python3 standards_traceability.py --verify
```
