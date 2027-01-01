# OpenSSF Best Practices Badge — Owner Application Pack

Program: https://www.bestpractices.dev/en/projects/new (formerly CII Best Practices Badge)
Target levels: **Baseline Level 1** and **Passing / Basics** (criteria v2026.02.19).
This document is an evidence map for the **owner's own** online self-certification. It does not submit the form or claim an awarded badge.

**Live status (2027-01-01 11:52 CST):** OpenSSF Scorecard Action is enabled (`.github/workflows/scorecard.yml`, commit `24d1123`, run `53084055799` success). Official Scorecard measurement: **4.6 / 10** (`scorecard v5.7.0`, `2027-01-01T03:45:23Z`). `.github/workflows/verify.yml` is prepared and ready to paste via the GitHub web UI, **not yet committed** — do not tick CI status checks until it is committed and green.

## Project identity to enter
| Field | Value |
|---|---|
| Human-readable name | Red and Blue (Redpacket Bangbang Standalone Plugin) |
| Brief description | Zero-dependency, loopback-only offline plugin program for blinded three-channel same-identity attestation, 1/2/3 single-byte display-rank statistics signals, user-selected industry TOP100, declarative plugin host, and verifiable local release evidence. Not a publicly launchable production service. |
| Project URL | https://red-and-blue-official.app.workbuddy.host/ |
| VCS repository URL | https://github.com/Songsong13667288759/redpacket-bangbang |
| License | MIT |
| Languages | Python, JavaScript, HTML |
| SECURITY.md | https://github.com/Songsong13667288759/redpacket-bangbang/blob/main/SECURITY.md |
| CONTRIBUTING.md | https://github.com/Songsong13667288759/redpacket-bangbang/blob/main/CONTRIBUTING.md |
| CODE_OF_CONDUCT.md | https://github.com/Songsong13667288759/redpacket-bangbang/blob/main/CODE_OF_CONDUCT.md |
| GOVERNANCE.md | https://github.com/Songsong13667288759/redpacket-bangbang/blob/main/GOVERNANCE.md |

## Evidence map (truthful answers only)
| Criterion area | Local evidence | Honest caveat |
|---|---|---|
| Public distributed VCS | This public GitHub repository | Single-owner project; bus factor = 1 |
| License / SPDX | `LICENSE` (MIT), `sbom.json` | MIT declared at repo root |
| Controlled stable releases | `dist/*.tar.gz` + `.sig`, `release_manifest.json`, `checksums.sha256`, `release_notes.json` | Local reproducible archives; owner-held signature |
| Reproducible build | `release_pack.py --reproduce`, `reproduce_report.json`, `provenance.json` | Deterministic local build only; no hosted builder |
| Automated test suite | `test_suite.py --junit /tmp/junit.xml` (workflow file `verify.yml` prepared, pending web commit) | stdlib `unittest`, 168/168 integration acceptance, 245/245 property drills |
| Continuous integration | `.github/workflows/scorecard.yml` live; `.github/workflows/verify.yml` prepared, pending web commit | Do not claim verify CI until committed and passing |
| Static analysis | `import_scanner.py`, `dev_standards.py` (AST checks), `quality_audit.py` | Python stdlib AST; no external SAST |
| Vulnerability disclosure | `SECURITY.md`, `THREAT_MODEL.md`, `PRIVACY.md` | No public support channel configured |
| Cryptographic practices | HMAC-SHA256 commitments, SHA-256 hash chains, ECDSA P-256 detached signatures | No network TLS stack (loopback only, N/A as applicable) |
| SBOM | `sbom.json` (CycloneDX, 0 third-party dependencies) | Zero runtime dependencies |
| Code review standards | `CONTRIBUTING.md`, `GOVERNANCE.md` | Single owner; two-person review not yet met (Silver/Gold blocker) |
| Small tasks for new contributors | `CONTRIBUTING.md` Review Focus section | — |

## Do NOT claim (until externally true)
- OpenSSF Scorecard **passing** or a rounded-up score (real official measurement is 4.6/10; local self-check 10/10 with `computedScore=null` is not an official score)
- SLSA Build Level 3 (`slsaBuildLevelSelfAssessed=0`, no hosted isolated builder)
- npm Trusted Publishing / Sigstore provenance (not bound at time of writing)
- Silver / Gold (requires >=2 unassociated significant contributors and two-person review)
- Production-ready / publicly launched / ISO / SOC 2 / notarized (B01-B07 all OPEN)

## After the badge is awarded
Replace the "application prepared (not yet submitted, not awarded)" note in `README.md` with the official badge URL issued by bestpractices.dev, and record the award in `CHANGELOG.md`.
