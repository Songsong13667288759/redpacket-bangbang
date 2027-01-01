# Red and Blue — Badges and live measurements

> Portal-only document. It is intentionally not part of the signed 2.14.0 release
> manifest, so `README.md` stays byte-identical with the authoritative baseline
> and the offline CI verification (`Verify Offline Release`) passes cleanly.

[![npm version](https://img.shields.io/npm/v/@redpacket-bangbang/engine)](https://www.npmjs.com/package/@redpacket-bangbang/engine)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![0 dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](sbom.json)
[![loopback only](https://img.shields.io/badge/network-127.0.0.1%20only-blue.svg)](SECURITY.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Songsong13667288759/redpacket-bangbang/badge)](https://scorecard.dev/viewer/?uri=github.com/Songsong13667288759/redpacket-bangbang)

## Live official measurement

- **OpenSSF Scorecard: 4.6 / 10** (`scorecard v5.7.0`, `2027-01-01T03:45:23Z`,
  Scorecard Action run `53084055799`). This is a real hosted measurement, **not**
  passing and **not** certification. Local self-check `10 / 10` has
  `computedScore=null` and is a separate offline check.
- **OpenSSF Best Practices Badge (Baseline-1 / Passing): prepared, not yet
  submitted, not awarded.** Evidence map: [`BADGE_APPLICATION.md`](BADGE_APPLICATION.md).

## Honest boundary

7 public-release blockers B01–B07 remain OPEN; `productionReadinessGate=blocked`;
`publicLaunchAllowed=false`; no badge or CI result unlocks any gate
(`unlocksNoGate=true`).
