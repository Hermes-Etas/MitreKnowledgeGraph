"""Adapter for MITRE D3FEND v1.6.0 ontology and ATT&CK full mappings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

D3F_PREFIX = "http://d3fend.mitre.org/ontologies/d3fend.owl#"


def _local_name(uri: str) -> str:
    if uri.startswith(D3F_PREFIX):
        return uri[len(D3F_PREFIX):]
    if uri.startswith("d3f:"):
        return uri[4:]
    if "#" in uri:
        return uri.rsplit("#", 1)[-1]
    return uri.rsplit("/", 1)[-1]


def _str_val(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        return str(val.get("@value", ""))
    if isinstance(val, list) and val:
        return _str_val(val[0])
    return ""


def load_mitre_d3fend(
    raw_dir: Path = Path("data/raw"),
    attack_entities: dict[str, NormalizedEntity] | None = None,
    attack_revoked_map: dict[str, str] | None = None,
) -> AdapterResult:
    """Parse D3FEND JSON-LD ontology and SPARQL JSON full mappings to ATT&CK."""
    ont_path = raw_dir / "mitre_d3fend/d3fend-1.6.0.json"
    map_path = raw_dir / "mitre_d3fend/d3fend-full-mappings-1.6.0.json"

    ont = json.loads(ont_path.read_text(encoding="utf-8"))
    graph = ont.get("@graph", [])

    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    # Build quick lookup from local_name -> ontology node metadata (d3fend-id, definition, label)
    ont_meta: dict[str, dict[str, Any]] = {}
    for node in graph:
        nid = node.get("@id", "")
        if not nid or nid.startswith("_:"):
            continue
        lname = _local_name(nid)
        d3f_id = _str_val(node.get("d3f:d3fend-id"))
        label = _str_val(node.get("rdfs:label")) or lname
        definition = _str_val(node.get("d3f:definition"))
        types = node.get("@type", [])
        if isinstance(types, str):
            types = [types]
        ont_meta[lname] = {
            "d3f_id": d3f_id,
            "label": label,
            "definition": definition,
            "types": types,
        }

        # Register defensive tactics & techniques with a d3f:d3fend-id directly from ontology
        if d3f_id:
            etype = "defensive_technique"
            if any("DefensiveTactic" in str(t) for t in types):
                etype = "defensive_tactic"
            cid = f"d3fend:{d3f_id}"
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="mitre_d3fend",
                entity_type=etype,
                external_id=d3f_id,
                name=label,
                description=definition,
                version="1.6.0",
                url=f"https://d3fend.mitre.org/technique/d3f:{lname}/",
                metadata={"ontology_class": lname},
            )

    # Index ATT&CK entities by (domain, external_id) and fallback by external_id
    attack_by_domain_ext: dict[tuple[str, str], str] = {}
    attack_by_ext: dict[str, str] = {}
    if attack_entities:
        for cid, ent in attack_entities.items():
            if ent.framework == "mitre_attack":
                if ent.domain:
                    attack_by_domain_ext[(ent.domain, ent.external_id)] = cid
                attack_by_ext.setdefault(ent.external_id, cid)

    revoked_map = attack_revoked_map or {}
    revoked_resolved_count = 0

    def _add_edge(src: str, tgt: str, rtype: str, provenance: str, confidence: str = "high", meta: dict[str, Any] | None = None) -> None:
        key = (src, tgt, rtype)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            NormalizedEdge(
                source_id=src,
                target_id=tgt,
                relationship_type=rtype,
                provenance=provenance,
                confidence=confidence,  # type: ignore[arg-type]
                source_dataset="mitre_d3fend_1.6.0",
                metadata=meta or {},
            )
        )

    mappings = json.loads(map_path.read_text(encoding="utf-8"))
    for row in mappings.get("results", {}).get("bindings", []):
        def_tactic_uri = row.get("def_tactic", {}).get("value", "")
        def_tech_uri = row.get("def_tech", {}).get("value", "")
        def_art_uri = row.get("def_artifact", {}).get("value", "")
        off_tech_id = row.get("off_tech_id", {}).get("value", "")
        fw_key = row.get("framework_key", {}).get("value", "enterprise").lower()

        if not def_tech_uri or not off_tech_id:
            continue

        # 1. Defensive Tactic node
        tac_lname = _local_name(def_tactic_uri)
        tac_label = row.get("def_tactic_label", {}).get("value", tac_lname)
        tac_cid = f"d3fend:tactic:{tac_lname}"
        if tac_cid not in entities:
            tmeta = ont_meta.get(tac_lname, {})
            entities[tac_cid] = NormalizedEntity(
                canonical_id=tac_cid,
                framework="mitre_d3fend",
                entity_type="defensive_tactic",
                external_id=tac_lname,
                name=tac_label,
                description=tmeta.get("definition", ""),
                version="1.6.0",
                url=f"https://d3fend.mitre.org/tactic/d3f:{tac_lname}/",
                metadata={"ontology_class": tac_lname},
            )

        # 2. Defensive Technique node
        tech_lname = _local_name(def_tech_uri)
        tmeta = ont_meta.get(tech_lname, {})
        d3f_id = tmeta.get("d3f_id") or tech_lname
        tech_cid = f"d3fend:{d3f_id}"
        if tech_cid not in entities:
            entities[tech_cid] = NormalizedEntity(
                canonical_id=tech_cid,
                framework="mitre_d3fend",
                entity_type="defensive_technique",
                external_id=d3f_id,
                name=row.get("def_tech_label", {}).get("value", tech_lname),
                description=tmeta.get("definition", ""),
                version="1.6.0",
                url=f"https://d3fend.mitre.org/technique/d3f:{tech_lname}/",
                metadata={"ontology_class": tech_lname},
            )
        _add_edge(tech_cid, tac_cid, "belongs_to", "official_ontology")

        # 3. Digital Artifact node
        if def_art_uri:
            art_lname = _local_name(def_art_uri)
            art_cid = f"d3fend:artifact:{art_lname}"
            if art_cid not in entities:
                ameta = ont_meta.get(art_lname, {})
                entities[art_cid] = NormalizedEntity(
                    canonical_id=art_cid,
                    framework="mitre_d3fend",
                    entity_type="digital_artifact",
                    external_id=art_lname,
                    name=row.get("def_artifact_label", {}).get("value", art_lname),
                    description=ameta.get("definition", ""),
                    version="1.6.0",
                    url=f"https://d3fend.mitre.org/dao/artifact/d3f:{art_lname}/",
                    metadata={"ontology_class": art_lname},
                )
            rel_label = row.get("def_artifact_rel_label", {}).get("value", "acts_on")
            _add_edge(tech_cid, art_cid, "acts_on_artifact", "official_ontology", meta={"predicate": rel_label})

        # 4. Link D3FEND technique -> ATT&CK technique (resolving revoked-by edges)
        attack_cid = attack_by_domain_ext.get((fw_key, off_tech_id)) or attack_by_ext.get(off_tech_id)
        resolved_from: str | None = None
        if off_tech_id in revoked_map:
            resolved_from = off_tech_id
            attack_cid = revoked_map[off_tech_id]
            revoked_resolved_count += 1
        elif attack_cid and attack_entities and attack_entities[attack_cid].revoked and off_tech_id in revoked_map:
            resolved_from = off_tech_id
            attack_cid = revoked_map[off_tech_id]
            revoked_resolved_count += 1

        if attack_cid:
            meta: dict[str, Any] = {
                "def_artifact_rel": row.get("def_artifact_rel_label", {}).get("value", ""),
                "off_artifact_rel": row.get("off_artifact_rel_label", {}).get("value", ""),
                "framework_key": fw_key,
            }
            if resolved_from:
                meta["resolved_from_revoked_attack_id"] = resolved_from
            _add_edge(tech_cid, attack_cid, "defends_against", "official_ontology", confidence="high", meta=meta)

    return AdapterResult(
        dataset="mitre_d3fend",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "entity_count": len(entities),
            "edge_count": len(edges),
            "revoked_attack_redirects_applied": revoked_resolved_count,
        },
    )
