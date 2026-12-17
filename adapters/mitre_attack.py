"""Adapter for MITRE ATT&CK STIX 2.1 bundles (Enterprise, ICS, Mobile)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

STIX_TYPE_MAP: dict[str, str] = {
    "x-mitre-tactic": "tactic",
    "attack-pattern": "technique",
    "course-of-action": "mitigation",
    "intrusion-set": "group",
    "malware": "software",
    "tool": "software",
    "campaign": "campaign",
    "x-mitre-data-source": "data_source",
    "x-mitre-data-component": "data_component",
    "x-mitre-asset": "asset",
}

ATTACK_SOURCE_NAMES = {
    "mitre-attack",
    "mitre-ics-attack",
    "mitre-mobile-attack",
}


def _extract_attack_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ATTACK_SOURCE_NAMES and ref.get("external_id"):
            return str(ref["external_id"]), ref.get("url")
    return None, None


def load_mitre_attack(raw_dir: Path = Path("data/raw")) -> tuple[AdapterResult, dict[str, str]]:
    """Parse Enterprise, ICS, and Mobile ATT&CK STIX 2.1 bundles.

    Returns (AdapterResult, revoked_by_external_id_map) where revoked_by_external_id_map
    maps revoked external IDs (e.g. 'T1562.012') -> canonical_id of replacement technique.
    """
    bundles = [
        ("enterprise", raw_dir / "mitre_attack/enterprise-attack-20.1.json"),
        ("ics", raw_dir / "mitre_attack/ics-attack-20.1.json"),
        ("mobile", raw_dir / "mitre_attack/mobile-attack-20.1.json"),
    ]

    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    stix_to_canonical: dict[str, str] = {}
    tactic_shortname_to_canonical: dict[tuple[str, str], str] = {}
    revoked_by_ext: dict[str, str] = {}
    external_id_to_canonical: dict[tuple[str, str], str] = {}

    raw_relationships: list[tuple[str, dict[str, Any]]] = []
    technique_kill_chains: list[tuple[str, str, list[dict[str, Any]]]] = []

    for domain, path in bundles:
        bundle = json.loads(path.read_text(encoding="utf-8"))
        for obj in bundle.get("objects", []):
            stype = obj.get("type")
            if stype == "relationship":
                raw_relationships.append((domain, obj))
                continue
            if stype not in STIX_TYPE_MAP:
                continue

            stix_id = obj["id"]
            ext_id, url = _extract_attack_ref(obj)
            if not ext_id:
                ext_id = stix_id

            entity_type = STIX_TYPE_MAP[stype]
            if stype == "attack-pattern" and obj.get("x_mitre_is_subtechnique"):
                entity_type = "sub_technique"

            canonical_id = f"attack:{domain}:{ext_id}"
            stix_to_canonical[stix_id] = canonical_id
            external_id_to_canonical[(domain, ext_id)] = canonical_id

            if stype == "x-mitre-tactic" and obj.get("x_mitre_shortname"):
                tactic_shortname_to_canonical[(domain, obj["x_mitre_shortname"])] = canonical_id

            metadata: dict[str, Any] = {
                "stix_id": stix_id,
                "stix_type": stype,
            }
            for field in (
                "x_mitre_platforms",
                "x_mitre_shortname",
                "x_mitre_domains",
                "x_mitre_sectors",
                "x_mitre_detection",
                "x_mitre_data_sources",
                "x_mitre_tactic_type",
                "aliases",
            ):
                if field in obj and obj[field]:
                    metadata[field] = obj[field]

            if stype == "attack-pattern" and obj.get("kill_chain_phases"):
                phases = [p.get("phase_name") for p in obj["kill_chain_phases"] if p.get("phase_name")]
                metadata["tactics"] = phases
                technique_kill_chains.append((domain, canonical_id, obj["kill_chain_phases"]))

            if stype == "x-mitre-data-component" and obj.get("x_mitre_data_source_ref"):
                metadata["data_source_ref"] = obj["x_mitre_data_source_ref"]

            entities[canonical_id] = NormalizedEntity(
                canonical_id=canonical_id,
                framework="mitre_attack",
                entity_type=entity_type,
                external_id=ext_id,
                name=obj.get("name", ext_id),
                description=obj.get("description", ""),
                version="20.1",
                domain=domain,
                deprecated=bool(obj.get("x_mitre_deprecated", False)),
                revoked=bool(obj.get("revoked", False)),
                url=url,
                metadata=metadata,
            )

    # Link techniques to tactics via kill_chain_phases
    for domain, tech_cid, phases in technique_kill_chains:
        for phase in phases:
            pname = phase.get("phase_name")
            tac_cid = tactic_shortname_to_canonical.get((domain, pname))
            if tac_cid:
                edges.append(
                    NormalizedEdge(
                        source_id=tech_cid,
                        target_id=tac_cid,
                        relationship_type="belongs_to",
                        provenance="official_stix",
                        confidence="high",
                        source_dataset=f"mitre_attack_{domain}_20.1",
                    )
                )

    # Link data components to data sources
    for ent in entities.values():
        if ent.entity_type == "data_component":
            ds_ref = ent.metadata.get("data_source_ref")
            ds_cid = stix_to_canonical.get(ds_ref) if ds_ref else None
            if ds_cid:
                edges.append(
                    NormalizedEdge(
                        source_id=ent.canonical_id,
                        target_id=ds_cid,
                        relationship_type="belongs_to",
                        provenance="official_stix",
                        confidence="high",
                        source_dataset=f"mitre_attack_{ent.domain}_20.1",
                    )
                )

    # Process STIX relationships
    rel_map = {
        "uses": "uses",
        "mitigates": "mitigates",
        "detects": "detects",
        "targets": "targets",
        "subtechnique-of": "subtechnique_of",
        "revoked-by": "revoked_by",
        "attributed-to": "attributed_to",
    }

    seen_edges: set[tuple[str, str, str]] = set()
    for domain, rel in raw_relationships:
        if rel.get("revoked") or rel.get("x_mitre_deprecated"):
            continue
        src = stix_to_canonical.get(rel.get("source_ref", ""))
        tgt = stix_to_canonical.get(rel.get("target_ref", ""))
        if not src or not tgt:
            continue
        rtype = rel_map.get(rel.get("relationship_type", ""), rel.get("relationship_type", "related_to"))
        if rtype == "revoked_by":
            src_ent = entities.get(src)
            if src_ent:
                revoked_by_ext[src_ent.external_id] = tgt
        key = (src, tgt, rtype)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        edges.append(
            NormalizedEdge(
                source_id=src,
                target_id=tgt,
                relationship_type=rtype,
                provenance="official_stix",
                confidence="high",
                source_dataset=f"mitre_attack_{domain}_20.1",
                metadata={"description": rel.get("description", "")[:500]} if rel.get("description") else {},
            )
        )

    result = AdapterResult(
        dataset="mitre_attack",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "entity_count": len(entities),
            "edge_count": len(edges),
            "revoked_redirects": len(revoked_by_ext),
        },
    )
    return result, revoked_by_ext
