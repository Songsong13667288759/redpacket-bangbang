# Governance / 治理

## Owner and Decision Model
This project is maintained by a single owner (`Songsong13667288759`). Write access to the central repository is granted manually by the owner; contributors participate via pull requests. There is no automated promotion to maintainer status.

## Non-negotiable Invariants
No contribution, audit score, badge, CI run, or release artifact may relax any of the following protocol invariants:
- `productionCollectionEnabled=false`
- `productionReadinessGate=blocked`
- `publicLaunchAllowed=false`
- `loopbackOnly=true`, zero outbound network calls, zero third-party runtime dependencies
- No PII, QR originals, salts, account text, or `0x31/0x32/0x33` rank bytes as inputs or ranking keys
- `realVendorPayoutReceiptsNow=0`; only verified anonymised vendor payout receipts can ever become the future lawful ranking key
- `gradeUnlocksNoGate=true`, `releaseEvidenceIsGate=false`, `provenanceUnlocksNoGate=true`

All 7 public-release blockers (B01-B07) remain OPEN until the owner completes the corresponding real-world evidence, legal/compliance review, signing/notarization, and real-device acceptance externally.

## Review and Release Process
1. Changes are proposed via pull request; CI (`.github/workflows/verify.yml`) runs deterministic offline verification.
2. Review checks: fact vs inference vs unverified separation, negative tests (tamper, cross-origin, traversal, least privilege, gate isolation), and byte-exact reproducibility (`python3 release_grade.py --verify-manifest`).
3. Version bumps align `plugin.json`, `release_grade.py`, `release_notes.json`, `security_policy.json`, `full_data_audit.json`, `CHANGELOG.md`, `README.md`.
4. Owner signs release artifacts with the owner-held ECDSA P-256 key kept strictly outside the repository (`owner_keys/` is gitignored).

## Security Disclosure
See [SECURITY.md](SECURITY.md). Never commit private keys or user ledgers.

## Badges and Honest Claims
Local deterministic checks and self-assessments are labelled `local / self-verified`. Only externally awarded badges may be displayed as earned. See [BADGE_APPLICATION.md](BADGE_APPLICATION.md).
