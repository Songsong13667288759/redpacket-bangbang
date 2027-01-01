#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Crash-consistent atomic file writes for local ledgers and reports (v2.13.0).

Every write flushes the temporary file descriptor with os.fsync before
os.replace, then fsyncs the parent directory so the rename itself survives an
unexpected power loss. No network, no subprocess, no third-party dependency.

v2.14.0 finalization adds timestamp-independent canonical content addressing for generated
JSON reports. Volatile generation timestamps and their derived self-hashes are
excluded from the content address so identical semantic content yields an
identical digest across regenerations; full-document self-hash verification
remains a separate check that still covers every byte on disk.
"""

import hashlib
import json
import os

VOLATILE_TIMESTAMP_KEYS = ("at",)
DERIVED_TIMESTAMP_KEY = "rootSha256"

# Reports that embed verdicts about the evidence bundle or acceptance suite
# which in turn bind these same reports. Their canonical content address
# excludes derived verdict fields to break the digest fixed-point loop;
# full-document rootSha256 self-hash verification still covers every byte.
RECIPROCAL_REPORTS = frozenset((
    "release_grade.json", "acceptance.json", "grade_report.json",
))
VERDICT_KEYS = frozenset((
    "pass", "ok", "score", "passed", "passedRatio", "ratio",
    "grade", "gaps", "checksFailed", "checksPassed", "failedIds",
    "failed", "localDeliveryStatus", "localDeliveryGrade",
))


def jdump(obj):
    """Canonical deterministic JSON serialization used by all reports."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _strip_verdicts(node):
    if isinstance(node, dict):
        return {k: _strip_verdicts(v) for k, v in node.items()
                if k not in VERDICT_KEYS}
    if isinstance(node, list):
        return [_strip_verdicts(v) for v in node]
    return node


def canonical_report(doc, name=None):
    """Return canonical JSON with volatile timestamps and derived self-hash removed."""
    clean = {k: v for k, v in doc.items() if k not in VOLATILE_TIMESTAMP_KEYS
             and k != DERIVED_TIMESTAMP_KEY}
    probe = clean.get("liveProbe")
    if isinstance(probe, dict):
        probe = json.loads(jdump(probe))
        headers = probe.get("observedHeaders")
        if isinstance(headers, dict):
            headers.pop("date", None)
        clean["liveProbe"] = probe
    if name in RECIPROCAL_REPORTS:
        clean = _strip_verdicts(clean)
    return jdump(clean)


def canonical_hash(doc, name=None):
    """Timestamp-independent SHA-256 content address of a JSON report dict."""
    return sha_hex(canonical_report(doc, name=name))


def strict_canonical_report(doc):
    """Canonical JSON excluding only volatile timestamps, retaining all verdicts."""
    clean = {k: v for k, v in doc.items() if k not in VOLATILE_TIMESTAMP_KEYS
             and k != DERIVED_TIMESTAMP_KEY}
    probe = clean.get("liveProbe")
    if isinstance(probe, dict):
        probe = json.loads(jdump(probe))
        headers = probe.get("observedHeaders")
        if isinstance(headers, dict):
            headers.pop("date", None)
        clean["liveProbe"] = probe
    return jdump(clean)


def fsync_dir(path):
    """Flush the parent directory entry after an atomic rename."""
    try:
        fd = os.open(path or ".", os.O_RDONLY)
    except OSError:
        return False
    try:
        os.fsync(fd)
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def atomic_write_text(path, text, encoding="utf-8", newline="\n", idempotent_json=True):
    """Durably replace a UTF-8 text file using fsync + os.replace + dir fsync.

    When both the existing file and the incoming content are JSON objects whose
    strict canonical forms (timestamps and derived self-hash excluded, verdicts
    retained) match, keep the existing bytes so repeated offline regeneration
    is byte-stable. Any semantic or verdict change still triggers a durable
    rewrite, and full-document self-hash checks still cover every byte.
    """
    if idempotent_json and os.path.isfile(path):
        try:
            with open(path, "r", encoding=encoding) as fh:
                old_doc = json.load(fh)
            new_doc = json.loads(text)
            if (isinstance(old_doc, dict) and isinstance(new_doc, dict)
                    and strict_canonical_report(old_doc) == strict_canonical_report(new_doc)):
                return fsync_dir(os.path.dirname(os.path.abspath(path)))
        except (OSError, ValueError, UnicodeDecodeError):
            pass
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding=encoding, newline=newline) as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return fsync_dir(os.path.dirname(os.path.abspath(path)))
