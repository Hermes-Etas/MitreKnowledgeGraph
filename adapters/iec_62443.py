"""Adapter for paraphrased IEC 62443-3-3:2019 and IEC 62443-4-2:2019 catalogs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity


def load_iec_62443(paraphrased_dir: Path = Path("sources/paraphrased")) -> AdapterResult:
    """Load paraphrased IEC 62443-3-3 and 62443-4-2 catalogs and build 4-2 <-> 3-3 correspondence edges."""
    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    sr_by_base_num: dict[str, str] = {}
    sr_re_by_key: dict[tuple[str, int], str] = {}

    def _add_edge(src: str, tgt: str, rtype: str, provenance: str, meta: dict[str, Any] | None = None) -> None:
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
                confidence="high",
                source_dataset="iec_62443_paraphrased",
                metadata=meta or {},
            )
        )

    specs = [
        ("iec_62443_3_3", "iec62443-3-3", "3-3", paraphrased_dir / "iec_62443_3_3.json"),
        ("iec_62443_4_2", "iec62443-4-2", "4-2", paraphrased_dir / "iec_62443_4_2.json"),
    ]

    for fw_id, prefix, domain, path in specs:
        data = json.loads(path.read_text(encoding="utf-8"))
        for fr in data.get("foundational_requirements", []):
            fr_slug = fr["id"].replace(" ", "-")
            fr_cid = f"{prefix}:{fr_slug}"
            entities[fr_cid] = NormalizedEntity(
                canonical_id=fr_cid,
                framework=fw_id,  # type: ignore[arg-type]
                entity_type="iec_fr",
                external_id=fr["id"],
                name=fr["title"],
                description=fr["paraphrased_description"],
                version=data.get("edition", "2019"),
                domain=domain,
                metadata={"clause": fr["clause"]},
            )

        for req in data.get("requirements", []):
            req_slug = req["id"].replace(" ", "-")
            req_cid = f"{prefix}:{req_slug}"
            fr_slug = req["fr_id"].replace(" ", "-")
            fr_cid = f"{prefix}:{fr_slug}"

            entities[req_cid] = NormalizedEntity(
                canonical_id=req_cid,
                framework=fw_id,  # type: ignore[arg-type]
                entity_type="iec_requirement",
                external_id=req["id"],
                name=req["title"],
                description=req["paraphrased_description"],
                version=data.get("edition", "2019"),
                domain=domain,
                metadata={
                    "clause": req["clause"],
                    "fr_id": req["fr_id"],
                    "base_number": req["base_number"],
                    "component_type": req["component_type"],
                    "security_levels": req.get("security_levels", {}),
                },
            )
            _add_edge(req_cid, fr_cid, "belongs_to", "structural_hierarchy")

            if domain == "3-3":
                sr_by_base_num[req["base_number"]] = req_cid
            else:
                # Link 4-2 component requirement to corresponding 3-3 system requirement
                matching_sr = sr_by_base_num.get(req["base_number"])
                if matching_sr:
                    _add_edge(
                        req_cid,
                        matching_sr,
                        "corresponds_to",
                        "structural_hierarchy",
                        meta={"shared_base_number": req["base_number"]},
                    )

            for enh in req.get("enhancements", []):
                re_num = enh["number"]
                re_cid = f"{req_cid}-RE{re_num}"
                entities[re_cid] = NormalizedEntity(
                    canonical_id=re_cid,
                    framework=fw_id,  # type: ignore[arg-type]
                    entity_type="iec_enhancement",
                    external_id=enh["id"],
                    name=enh["title"],
                    description=enh["paraphrased_description"],
                    version=data.get("edition", "2019"),
                    domain=domain,
                    metadata={
                        "parent_id": req["id"],
                        "re_number": re_num,
                        "component_type": req["component_type"],
                        "fr_id": req["fr_id"],
                    },
                )
                _add_edge(re_cid, req_cid, "enhances", "structural_hierarchy")
                if domain == "3-3":
                    sr_re_by_key[(req["base_number"], re_num)] = re_cid
                else:
                    matching_sr_re = sr_re_by_key.get((req["base_number"], re_num))
                    if matching_sr_re:
                        _add_edge(re_cid, matching_sr_re, "corresponds_to", "structural_hierarchy")

    return AdapterResult(
        dataset="iec_62443",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "entity_count": len(entities),
            "edge_count": len(edges),
            "part_3_3_entities": sum(1 for e in entities.values() if e.framework == "iec_62443_3_3"),
            "part_4_2_entities": sum(1 for e in entities.values() if e.framework == "iec_62443_4_2"),
        },
    )
