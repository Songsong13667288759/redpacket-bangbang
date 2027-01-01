# Contributing / 贡献指南

## Scope / 范围
Contributions are welcome for local offline quality: security hardening, accessibility, bilingual text, deterministic tests, documentation, and audit accuracy.

欢迎围绕本机离线质量贡献：安全加固、无障碍、双语文本、确定性测试、文档与审计准确性。

## Hard Rules / 硬性规则
Every change MUST preserve:
1. Python standard library only; zero external dependencies; zero outbound network calls.
2. Loopback `127.0.0.1` only; no `0.0.0.0` bind; no framing; no `unsafe-inline` CSP.
3. No PII, QR originals, salts, account text, or `0x31/0x32/0x33` rank bytes as inputs/sorting keys.
4. All honest boundary gates unchanged (`productionReadinessGate=blocked`, `publicLaunchAllowed=false`, etc.).
5. No auto-crawl, no fabricated user data, no assistant revenue generation, no gate unlock from audits.
6. User ledgers written atomically via `os.replace`; never delete user-owned ledgers.
7. T0Buddy main directory remains untouched.

## Verification Before Submitting / 提交前验证
```bash
python3 -m py_compile *.py
python3 test_suite.py --junit /tmp/junit.xml
python3 redpacket_bangbang.py --verify
python3 redpacket_bangbang.py --audit
python3 release_grade.py --audit
python3 full_data_audit.py --analyze --verify
python3 release_grade.py --verify-manifest
python3 plugin.py --smoke
python3 release_pack.py --build && python3 release_pack.py --verify
```

## Manifest & Contract Discipline / 清单与契约纪律
- New deterministic artifacts must be added to `release_grade.ARTIFACT_FILES`, then regenerate `release_manifest.json` via `python3 release_grade.py --write-manifest`.
- New endpoints must be registered in `build_contract()`, `api_spec.json`, and integration acceptance.
- Version bumps must be aligned across `plugin.json`, `release_grade.py`, `release_notes.json`, `security_policy.json`, `full_data_audit.json`, `CHANGELOG.md`, and `README.md`.

## Review Focus / 评审重点
- Fact vs inference vs unverified separation in reports.
- Negative tests (tamper, cross-origin, traversal, least privilege, gate isolation).
- Reproducibility: repeated `--verify-manifest` must produce 0 mismatches.
