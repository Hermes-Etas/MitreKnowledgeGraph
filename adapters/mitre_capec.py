"""Adapter for MITRE CAPEC XML catalog (attack patterns, CWE links, ATT&CK taxonomy mappings)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

NS = {"capec": "http://capec.mitre.org/capec-3"}


def _text(elem: ET.Element | None) -> str:
    if elem is None:
        return ""
    return " ".join("".join(elem.itertext()).split())


def load_mitre_capec(
    raw_dir: Path = Path("data/raw"),
    attack_entities: dict[str, NormalizedEntity] | None = None,
    attack_revoked_map: dict[str, str] | None = None,
) -> AdapterResult:
    """Parse MITRE CAPEC XML catalog into attack_pattern nodes and CWE/ATT&CK bridge edges."""
    xml_path = raw_dir / "mitre_capec/capec_latest.xml"
    root = ET.fromstring(xml_path.read_bytes())
    version = root.attrib.get("Version", "3.9")

    # Lookup ATT&CK canonical IDs by external ID (prefer enterprise, then ics, then mobile)
    attack_by_ext: dict[str, str] = {}
    if attack_entities:
        for domain in ("enterprise", "ics", "mobile"):
            for cid, ent in attack_entities.items():
                if ent.framework == "mitre_attack" and ent.domain == domain:
                    attack_by_ext.setdefault(ent.external_id, cid)
    revoked_map = attack_revoked_map or {}

    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _add_edge(src: str, tgt: str, rtype: str, meta: dict[str, Any] | None = None) -> None:
        key = (src, tgt, rtype)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            NormalizedEdge(
                source_id=src,
                target_id=tgt,
                relationship_type=rtype,
                provenance="official_xml",
                confidence="high",
                source_dataset=f"mitre_capec_{version}",
                metadata=meta or {},
            )
        )

    for ap in root.findall(".//capec:Attack_Patterns/capec:Attack_Pattern", NS):
        aid = ap.attrib.get("ID", "")
        status = ap.attrib.get("Status", "")
        if not aid:
            continue
        ext_id = f"CAPEC-{aid}"
        cid = f"capec:{ext_id}"
        desc = _text(ap.find("capec:Description", NS))
        likelihood = _text(ap.find("capec:Likelihood_Of_Attack", NS))
        severity = _text(ap.find("capec:Typical_Severity", NS))

        entities[cid] = NormalizedEntity(
            canonical_id=cid,
            framework="mitre_capec",
            entity_type="attack_pattern",
            external_id=ext_id,
            name=ap.attrib.get("Name", ext_id),
            description=desc[:2000],
            version=version,
            deprecated=(status.lower() in {"deprecated", "obsolete"}),
            url=f"https://capec.mitre.org/data/definitions/{aid}.html",
            metadata={
                "abstraction": ap.attrib.get("Abstraction", ""),
                "status": status,
                "likelihood": likelihood,
                "typical_severity": severity,
            },
        )

        # Related CWEs
        for rw in ap.findall(".//capec:Related_Weaknesses/capec:Related_Weakness", NS):
            cwe_id = rw.attrib.get("CWE_ID", "")
            if cwe_id:
                _add_edge(cid, f"cwe:CWE-{cwe_id}", "exploits_weakness")

        # ChildOf CAPEC hierarchy
        for rap in ap.findall(".//capec:Related_Attack_Patterns/capec:Related_Attack_Pattern", NS):
            if rap.attrib.get("Nature") == "ChildOf":
                parent = rap.attrib.get("CAPEC_ID", "")
                if parent:
                    _add_edge(cid, f"capec:CAPEC-{parent}", "child_of")

        # Taxonomy_Mappings -> MITRE ATT&CK
        for tm in ap.findall(".//capec:Taxonomy_Mappings/capec:Taxonomy_Mapping", NS):
            if tm.attrib.get("Taxonomy_Name", "").upper() == "ATTACK":
                entry_id = _text(tm.find("capec:Entry_ID", NS))
                if not entry_id:
                    continue
                tech_id = entry_id if entry_id.startswith("T") else f"T{entry_id}"
                target_cid = revoked_map.get(tech_id) or attack_by_ext.get(tech_id)
                if target_cid:
                    _add_edge(
                        cid,
                        target_cid,
                        "maps_to_attack",
                        meta={"entry_name": _text(tm.find("capec:Entry_Name", NS))},
                    )

    return AdapterResult(
        dataset="mitre_capec",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "version": version,
            "entity_count": len(entities),
            "edge_count": len(edges),
            "attack_links": sum(1 for e in edges if e.relationship_type == "maps_to_attack"),
            "cwe_links": sum(1 for e in edges if e.relationship_type == "exploits_weakness"),
        },
    )
