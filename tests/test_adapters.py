"""Verification tests for Round 2 normalized knowledge graph outputs."""

from __future__ import annotations

import json
from pathlib import Path


NORM_DIR = Path("data/normalized")


def test_normalized_outputs_exist() -> None:
    assert (NORM_DIR / "entities.jsonl").exists()
    assert (NORM_DIR / "edges.jsonl").exists()
    assert (NORM_DIR / "graph_summary.json").exists()


def test_all_required_frameworks_present() -> None:
    summary = json.loads((NORM_DIR / "graph_summary.json").read_text(encoding="utf-8"))
    fws = summary["entities_by_framework"]
    expected = {
        "mitre_attack",
        "mitre_d3fend",
        "mitre_emb3d",
        "owasp_asvs",
        "iec_62443_3_3",
        "iec_62443_4_2",
        "mitre_cwe",
        "mitre_capec",
        "owasp_opencre",
        "nist_800_53",
        "stride_lm",
    }
    assert expected.issubset(set(fws.keys()))
    assert fws["stride_lm"] == 7
    assert fws["mitre_attack"] > 1000
    assert fws["mitre_d3fend"] > 200
    assert fws["mitre_emb3d"] >= 200
    assert fws["owasp_asvs"] > 600  # Both v5.0.0 and v4.0.3


def test_referential_integrity() -> None:
    entity_ids = {
        json.loads(line)["canonical_id"]
        for line in (NORM_DIR / "entities.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    for line in (NORM_DIR / "edges.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        edge = json.loads(line)
        assert edge["source_id"] in entity_ids, f"Dangling source: {edge}"
        assert edge["target_id"] in entity_ids, f"Dangling target: {edge}"


def test_key_cross_framework_bridges_populated() -> None:
    summary = json.loads((NORM_DIR / "graph_summary.json").read_text(encoding="utf-8"))
    bridges = summary["cross_framework_bridges"]
    assert bridges.get("mitre_d3fend -> mitre_attack", 0) > 500
    assert bridges.get("mitre_emb3d -> iec_62443_4_2", 0) > 50
    assert bridges.get("mitre_emb3d -> mitre_cwe", 0) > 30
    assert bridges.get("iec_62443_4_2 -> iec_62443_3_3", 0) > 40
    assert bridges.get("mitre_attack -> stride_lm", 0) > 500
    assert bridges.get("nist_800_53 -> mitre_attack", 0) > 1000
    assert bridges.get("owasp_asvs -> owasp_opencre", 0) > 100
