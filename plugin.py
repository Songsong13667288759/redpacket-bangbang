#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Plugin adapter for the extracted Redpacket Bangbang standalone program.

Host-facing API (zero dependency on T0Buddy):
    plugin = create_plugin()
    plugin.mount()
    plugin.start(port=8770)
    plugin.invoke("boards.get")
    plugin.status()
    plugin.stop()
    plugin.unmount()

The adapter strictly delegates to redpacket_bangbang.py and re-checks the
honest-boundary gates on mount: a host cannot silently enable production
collection, external communication, PII storage or ranking-key claims.
"""
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import redpacket_bangbang as CORE  # noqa: E402

MANIFEST = os.path.join(HERE, "plugin.json")


def load_manifest():
    with open(MANIFEST, "r", encoding="utf-8") as fh:
        return json.load(fh)


def finalize_manifest():
    """Compute and persist the manifest's deterministic root hash."""
    doc = load_manifest()
    doc["rootSha256"] = CORE.root_hash({k: v for k, v in doc.items() if k != "rootSha256"})
    CORE.atomic_write_text(MANIFEST, CORE.jdump(doc) + "\n")
    return doc


def verify_manifest():
    doc = load_manifest()
    expected = CORE.root_hash({k: v for k, v in doc.items() if k != "rootSha256"})
    if doc.get("rootSha256") != expected:
        raise ValueError("plugin manifest root hash mismatch")
    if doc.get("honestBoundary", {}).get("gates") != CORE.HONEST_GATES:
        raise ValueError("plugin manifest honest-boundary gates drift")
    return doc


class RedpacketBangbangPlugin:
    """Mountable plugin exposing the extracted redpacket leaderboard capability."""

    def __init__(self):
        self.manifest = verify_manifest()
        self._server = None
        self._thread = None
        self._port = None
        self._mounted = False

    def mount(self):
        if self._mounted:
            return {"ok": True, "alreadyMounted": True}
        verify_manifest()
        CORE.render_dashboard()
        self._mounted = True
        return {"ok": True, "mounted": True, "pluginId": self.manifest["id"],
                "rootSha256": self.manifest["rootSha256"]}

    def start(self, port=8770, bind="127.0.0.1"):
        if not self._mounted:
            self.mount()
        if self._server is not None:
            return {"ok": True, "alreadyRunning": True, "port": self._port}
        self._server = CORE.serve(bind=bind, port=port)
        self._port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return {"ok": True, "running": True, "bind": bind, "port": self._port}

    def stop(self):
        if self._server is None:
            return {"ok": True, "alreadyStopped": True}
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._thread = None
        self._server = None
        stopped = self._port
        self._port = None
        return {"ok": True, "stopped": True, "port": stopped}

    def unmount(self):
        self.stop()
        self._mounted = False
        return {"ok": True, "unmounted": True}

    def base_url(self):
        if self._server is None:
            raise RuntimeError("plugin is not running")
        return "http://127.0.0.1:%d" % self._port

    def status(self):
        return {
            "pluginId": self.manifest["id"], "version": self.manifest["version"],
            "mounted": self._mounted, "running": self._server is not None,
            "port": self._port, "loopbackOnly": True,
            "requiresT0BuddyRuntime": self.manifest["hostIntegration"]["requiresT0BuddyRuntime"],
            "releaseGrade": {"localDeliveryStatus": "ready_for_local_offline_use",
                             "publicReleaseStatus": "blocked",
                             "publicLaunchAllowed": False,
                             "releaseEvidenceIsGate": False},
            "gates": CORE.HONEST_GATES,
        }

    def invoke(self, action, payload=None):
        """In-process capability dispatch (no network), with strict action allow-list."""
        if not self._mounted:
            raise RuntimeError("plugin must be mounted before invoke")
        if action == "attestation.submit":
            return CORE._Handler.attestation.submit(payload)
        if action == "attestation.counterpart":
            return CORE._Handler.attestation.verify_counterpart(payload)
        if action == "attestation.report":
            return CORE._Handler.attestation.report()
        if action == "rank_signal.emit":
            frame = payload if isinstance(payload, bytes) else (
                bytes([int(payload)]) if isinstance(payload, int) else None)
            return CORE._Handler.signals.ingest(frame)
        if action == "rank_signal.dashboard":
            return CORE._Handler.signals.dashboard()
        if action == "boards.get":
            return {
                "boards": {
                    "attestation": CORE._Handler.attestation.report(),
                    "rankSignal": CORE._Handler.signals.dashboard(),
                    "lineageAndBoundary": self.manifest["honestBoundary"],
                },
                "isolation": {
                    "attestationSharesByteChannelWithRankSignal": False,
                    "attestationEmitsRankBytes": 0,
                    "rankSignalAffectsObjectiveTop100": False,
                    "boardsAreStrictlySeparated": True,
                },
            }
        if action == "industry.catalog":
            return CORE.IND.catalog()
        if action == "industry.select":
            return CORE.IND.STORE.select_industry(payload)
        if action == "industry.import":
            return CORE.IND.STORE.import_ranking(payload)
        if action == "industry.report":
            return CORE.IND.STORE.report()
        if action == "plugin_host.report":
            return CORE.HOSTMOD.HOST.report()
        if action == "plugin_host.register":
            return CORE.HOSTMOD.HOST.register(payload)
        if action == "plugin_host.unregister":
            return CORE.HOSTMOD.HOST.unregister((payload or {}).get("id"))
        if action == "plugin_host.layout":
            return CORE.HOSTMOD.HOST.update_layout(payload)
        if action == "vendor_channels.report":
            return CORE.VENDOR.report(port=self._port or 8770, gates=CORE.HONEST_GATES)
        if action == "vendor_channels.configure":
            return CORE.VENDOR.configure(payload, gates=CORE.HONEST_GATES)
        if action == "vendor_channels.qr":
            return CORE.VENDOR.make_qr_svg(CORE.VENDOR.viewer_url(self._port or 8770, "qr_code"))
        if action == "revenue.report":
            return CORE.REVENUE.report(gates=CORE.HONEST_GATES)
        if action == "revenue.configure":
            return CORE.REVENUE.configure(payload, gates=CORE.HONEST_GATES)
        if action == "revenue.record":
            return CORE.REVENUE.record_revenue(payload)
        if action == "revenue.export":
            return CORE.REVENUE.export_report(CORE)
        if action == "leaderboards.catalog":
            return CORE.LB.catalog()
        if action == "leaderboards.report":
            return CORE.LB.report((payload or {}).get("boardId"))
        if action == "leaderboards.selection":
            return CORE.LB.select(payload)
        if action == "leaderboards.import":
            return CORE.LB.import_rows(payload)
        if action == "leaderboards.reserve_configure":
            return CORE.LB.configure_reserve(payload)
        if action == "quality.audit":
            return CORE.AUDIT.audit(core=CORE, attestation=CORE._Handler.attestation,
                                    signals=CORE._Handler.signals)
        if action == "release.report":
            import release_grade as REL
            return REL.audit_release(core=CORE, attestation=CORE._Handler.attestation,
                                     signals=CORE._Handler.signals)
        if action == "release.manifest":
            import release_grade as REL
            return REL.load_manifest()
        if action == "release.health":
            return {"ok": True, "bind": "127.0.0.1", "gates": CORE.HONEST_GATES}
        if action == "release.bundle":
            import release_grade as REL
            return REL.build_bundle(CORE)
        if action == "release.apiSpec":
            return CORE.build_api_spec()
        if action == "release.packVerify":
            import release_pack as PACK
            return PACK.verify_archive()
        if action == "market.analysis":
            import market_analysis as MARKET
            return MARKET.analyze()
        if action == "market.permissions":
            import market_analysis as MARKET
            return MARKET.audit_all_plugins()
        if action == "market.trust":
            import market_analysis as MARKET
            return MARKET.trust_signals(core=CORE, perm_report=MARKET.audit_all_plugins())
        if action == "data.audit":
            import full_data_audit as FULL
            doc = FULL._load("full_data_audit.json")
            if doc is None or doc.get("rootSha256") != FULL.root_hash(doc):
                doc = FULL.analyze(with_live=False)
            return doc
        if action == "plugin.status":
            return self.status()
        raise ValueError("unknown plugin action: %s" % action)

    def verify(self):
        return CORE.verify()


def create_plugin():
    return RedpacketBangbangPlugin()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--finalize-manifest":
        print(CORE.jdump({"rootSha256": finalize_manifest()["rootSha256"]}))
    elif len(sys.argv) > 1 and sys.argv[1] == "--verify-manifest":
        print(CORE.jdump({"ok": True, "rootSha256": verify_manifest()["rootSha256"]}))
    elif len(sys.argv) > 1 and sys.argv[1] == "--smoke":
        p = create_plugin()
        m = p.mount()
        s = p.start(port=0)
        b = p.invoke("boards.get")
        gate = p.invoke("attestation.submit", {
            "source": "local_user_client", "channel": "wechat_pay",
            "qrSha256": "0" * 64, "accountDigest": "1" * 64,
            "commitment": "2" * 64, "attestationId": "ATT-000000000000",
        })
        sig = p.invoke("rank_signal.emit", b"1")
        vc = p.invoke("vendor_channels.report")
        qr_ok = CORE.VENDOR.verify_qr(vc["qrPayload"])["ok"]
        rev = p.invoke("revenue.report")
        lbs = p.invoke("leaderboards.report")
        rel = p.invoke("release.report")
        spec = p.invoke("release.apiSpec")
        pack = p.invoke("release.packVerify")
        full = p.invoke("data.audit")
        p.unmount()
        st = p.status()
        print(CORE.jdump({
            "mount": m, "start": s, "boards": sorted(b["boards"].keys()),
            "attestationState": gate["state"], "signalByteHex": sig["byteHex"],
            "vendorChannels": len(vc["channels"]), "vendorQrVerified": qr_ok,
            "externalChannelsActivated": vc["externalChannelsActivated"],
            "revenueChannels": len(rev["channels"]),
            "assistantRevenueGenerated": rev["ledger"]["assistantRevenueGenerated"],
            "mainLeaderboards": lbs["mainBoardIds"],
            "reserveSlots": lbs["reserveBoardIds"],
            "threeLeaderboardsIsolated": lbs["isolation"]["threeMainBoardsStrictlySeparated"],
            "releaseChecksPassed": rel["summary"]["checksPassed"],
            "releaseChecksFailed": rel["summary"]["checksFailed"],
            "apiSpecPaths": len(spec["paths"]),
            "releasePackVerified": pack["ok"],
            "fullDataAuditRoot": full["rootSha256"],
            "cspHashLocked": full["staticHygiene"]["cspHashLocked"],
            "publicLaunchAllowed": rel["publicLaunchAllowed"],
            "unmounted": not st["running"] and not st["mounted"],
        }))
    else:
        print(CORE.jdump(load_manifest()))
