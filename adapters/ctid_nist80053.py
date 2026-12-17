"""Adapter for NIST SP 800-53 Rev 5 (via MITRE CTID Mappings Explorer) and OT/IEC 62443 crosswalks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

NIST_ID_RE = re.compile(r"\b([A-Z]{2}-\d+(?:\(\d+\))?)\b")


def load_ctid_nist80053_and_crosswalks(
    raw_dir: Path = Path("data/raw"),
    attack_entities: dict[str, NormalizedEntity] | None = None,
    attack_revoked_map: dict[str, str] | None = None,
    valid_iec33_ids: set[str] | None = None,
) -> AdapterResult:
    """Ingest NIST SP 800-53 Rev 5 controls + ATT&CK mappings (CTID) and IEC 62443 <-> NIST 800-82 / ATT&CK ICS crosswalks."""
    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    attack_by_domain_ext: dict[tuple[str, str], str] = {}
    attack_by_ext: dict[str, str] = {}
    if attack_entities:
        for cid, ent in attack_entities.items():
            if ent.framework == "mitre_attack":
                if ent.domain:
                    attack_by_domain_ext[(ent.domain, ent.external_id)] = cid
                attack_by_ext.setdefault(ent.external_id, cid)
    revoked_map = attack_revoked_map or {}

    def _ensure_nist_control(ctrl_id: str, name: str = "", family: str = "") -> str:
        cid = f"nist80053:{ctrl_id}"
        if cid not in entities:
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="nist_800_53",
                entity_type="security_control",
                external_id=ctrl_id,
                name=name or ctrl_id,
                description="",
                version="Rev 5",
                domain=family or ctrl_id.split("-")[0],
                url=f"https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home?element={ctrl_id}",
                metadata={"family": family or ctrl_id.split("-")[0]},
            )
        elif name and entities[cid].name == ctrl_id:
            entities[cid].name = name
        return cid

    def _add_edge(
        src: str,
        tgt: str,
        rtype: str,
        provenance: str,
        confidence: str = "high",
        source_dataset: str = "ctid_nist_800_53_rev5",
        meta: dict[str, Any] | None = None,
    ) -> None:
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
                source_dataset=source_dataset,
                metadata=meta or {},
            )
        )

    # 1. MITRE CTID Mappings Explorer: NIST SP 800-53 Rev 5 <-> ATT&CK Enterprise
    ctid_path = raw_dir / "ctid/nist_800_53-rev5_attack-16.1-enterprise.json"
    ctid = json.loads(ctid_path.read_text(encoding="utf-8"))
    for row in ctid.get("mapping_objects", []):
        cap_id = row.get("capability_id")
        tech_id = row.get("attack_object_id")
        if not cap_id or not tech_id:
            continue
        ctrl_id = str(cap_id).strip().upper()
        ctrl_cid = _ensure_nist_control(
            ctrl_id,
            name=str(row.get("capability_description") or ctrl_id),
            family=str(row.get("capability_group") or ctrl_id.split("-")[0]),
        )
        attack_cid = revoked_map.get(tech_id) or attack_by_domain_ext.get(("enterprise", tech_id)) or attack_by_ext.get(tech_id)
        if attack_cid:
            _add_edge(
                ctrl_cid,
                attack_cid,
                "mitigates",
                provenance="ctid_mapping",
                confidence="high",
                source_dataset="ctid_nist_800_53_rev5",
                meta={"mapping_type": row.get("mapping_type", "mitigates")},
            )

    # 2. IEC 62443-3-3 <-> NIST SP 800-82 Rev 3 / 800-53 Rev 5 Crosswalk
    xwalk_80082 = json.loads((raw_dir / "crosswalks/iec62443-to-nist80082.json").read_text(encoding="utf-8"))
    for fr_block in xwalk_80082.get("mappings", []):
        for sr in fr_block.get("srs", []):
            sr_code = str(sr.get("iec62443SR", "")).strip()
            sr_cid = f"iec62443-3-3:{sr_code}"
            if valid_iec33_ids and sr_cid not in valid_iec33_ids:
                continue
            for sec in sr.get("nist80082Sections", []):
                m = NIST_ID_RE.search(sec.upper())
                if not m:
                    continue
                ctrl_id = m.group(1)
                ctrl_cid = _ensure_nist_control(ctrl_id, name=sec)
                _add_edge(
                    sr_cid,
                    ctrl_cid,
                    "maps_to_control",
                    provenance="nist_800_82_crosswalk",
                    confidence="medium",
                    source_dataset="iec62443_to_nist80082",
                    meta={"similarity": sr.get("similarity", "")},
                )

    # 3. ATT&CK for ICS <-> IEC 62443-3-3 SRs Crosswalk
    xwalk_ics = json.loads((raw_dir / "crosswalks/mitre-to-controls.json").read_text(encoding="utf-8"))
    for row in xwalk_ics.get("mappings", []):
        tech_id = str(row.get("techniqueId", "")).strip()
        attack_cid = attack_by_domain_ext.get(("ics", tech_id)) or attack_by_ext.get(tech_id)
        if not attack_cid:
            continue
        for sr_code in row.get("iec62443SRs", []):
            sr_cid = f"iec62443-3-3:{sr_code.strip()}"
            if valid_iec33_ids and sr_cid not in valid_iec33_ids:
                continue
            _add_edge(
                sr_cid,
                attack_cid,
                "mitigates",
                provenance="community_crosswalk",
                confidence="medium",
                source_dataset="ot_security_mitre_ics_controls",
            )

    return AdapterResult(
        dataset="nist_800_53_and_crosswalks",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "nist_control_nodes": len(entities),
            "edge_count": len(edges),
            "ctid_attack_edges": sum(1 for e in edges if e.provenance == "ctid_mapping"),
            "iec_nist_edges": sum(1 for e in edges if e.provenance == "nist_800_82_crosswalk"),
            "iec_ics_attack_edges": sum(1 for e in edges if e.provenance == "community_crosswalk"),
        },
    )
