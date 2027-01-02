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

## Dependency Management
The project intentionally has zero third-party runtime dependencies: the code runs on the Python 3.8+ standard library only and performs no package installation or outbound network access (also stated in README.md Quick Start and CONTRIBUTING.md). Any proposed new external dependency must be reviewed and approved by the owner before use and recorded in `sbom.json`. Dependencies are obtained only through standardized tooling (pip for Python packages, GitHub Actions for CI) and are pinned to immutable versions or full commit SHAs. Pipeline dependencies are tracked automatically: `.github/dependabot.yml` opens weekly update pull requests for the SHA-pinned GitHub Actions, and `sbom.json` lists every component with its license.

## Secrets and Credentials
- The release signing key (ECDSA P-256) is kept outside the repository in `owner_keys/`, which is gitignored and excluded from release archives and from the offline CI mirrors; private keys are never committed, never packed into archives and never copied into CI workspaces.
- Secrets are used only by the owner on the owner's own machine; no credentials are stored in the repository, in workflow files or in logs.
- Rotation: the owner rotates the release signing key when a compromise is suspected or at least every 12 months, revokes the superseded key, republishes `signature_manifest.json` under the new key and records the rotation in `CHANGELOG.md`. GitHub account credentials follow GitHub's own rotation, 2FA and revocation controls.

## Supported Versions and Support Scope
- Scope of support: security and maintenance support covers the releases built and published from this repository (the `cli`, `engine` and `host-adapter` npm packages and the release archives rebuilt from the tagged source), on Python 3.8+ for macOS, Linux and Windows.
- Duration of support: the latest minor release line is supported for 12 months from its release date, or until 90 days after a newer minor release supersedes it, whichever is later.
- End of security updates: older minor releases stop receiving security updates 90 days after a newer minor release supersedes them; the end of support for a version is announced in `CHANGELOG.md`. Supported releases receive security fixes according to SECURITY.md.

## Access Review before Escalation
Write or administration access to the repository, and any access to the release signing key (`owner_keys/`), are granted manually by the owner only after the owner has reviewed the collaborator's contribution history and security-relevant changes; there is no automated promotion to maintainer status, contributors participate via pull requests until that review is performed, and each grant is recorded in `CHANGELOG.md`.

## Testing Policy
Every major change to the software (a new API endpoint, protocol rule, security control or changed behaviour) must add or update tests in the automated suite (`test_suite.py` or the integration acceptance `redpacket_bangbang.py --verify`) before it is accepted; reviewers check the accompanying negative tests (tamper, cross-origin, traversal, least privilege, gate isolation) and the full suite must pass in CI.

## Software Composition Analysis (SCA) Policy
- Remediation thresholds: SCA findings rated High or Critical must be remediated within 14 days, Medium within 30 days and Low within 90 days of being reported.
- License policy: dependencies under blocklisted licenses (GPL, AGPL, SSPL) must not be introduced; any license finding outside the allowlist (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, PSF-2.0) requires owner review before merge.
- Release gate: no release is published while an SCA finding above the threshold is open, unless a documented risk acceptance approved and signed by the owner is recorded.

## SAST Policy
- Static analysis with CodeQL `security-and-quality` queries (`.github/workflows/codeql.yml`) runs on every push and pull request to `main` and weekly on a schedule.
- Remediation thresholds: SAST alerts rated High or Critical must be remediated within 14 days, Medium within 30 days and Low within 90 days of being reported.
- An alert may only be dismissed as false positive or accepted risk with a recorded justification approved by the owner.
