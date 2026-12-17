"""Adapter for MITRE EMB3D STIX 2.1 bundle (Properties, Threats, Mitigations, CWE & IEC 62443-4-2 mappings)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

CWE_RE = re.compile(r"\bCWE-(\d+)\b")
IEC_4_2_LINE_RE = re.compile(
    r"\b((?:CR|EDR|HDR|NDR|SAR)(?:\s*/\s*(?:CR|EDR|HDR|NDR|SAR))*)\s+(\d+\.\d+)(?:\s*[-–:]?\s*RE\s*\((\d+)\))?",
    re.IGNORECASE,
)
RE_NUM_RE = re.compile(r"\bRE\s*\((\d+)\)", re.IGNORECASE)


def _parse_iec_62443_4_2_refs(raw_text: str) -> list[tuple[str, int | None]]:
    """Parse EMB3D's x_mitre_emb3d_mitigation_IEC_62443_mappings markdown into (req_id, re_num) tuples.

    Example inputs:
      '- EDR / HDR / NDR 3.14 – Integrity of the boot process'
      '- CR 1.1 – Human user identification and authentication: RE (1) Unique identification'
    """
    results: list[tuple[str, int | None]] = []
    if not raw_text:
        return results
    for line in raw_text.splitlines():
        m = IEC_4_2_LINE_RE.search(line)
        if not m:
            continue
        prefixes = [p.strip().upper() for p in m.group(1).split("/")]
        num = m.group(2)
        re_nums = [int(x) for x in RE_NUM_RE.findall(line)]
        for pref in prefixes:
            if re_nums:
                for rn in re_nums:
                    results.append((f"{pref} {num}", rn))
            else:
                results.append((f"{pref} {num}", None))
    return results


def load_mitre_emb3d(
    raw_dir: Path = Path("data/raw"),
    valid_iec42_ids: set[str] | None = None,
) -> AdapterResult:
    """Parse MITRE EMB3D STIX 2.1 JSON bundle into normalized entities and cross-framework edges."""
    path = raw_dir / "mitre_emb3d/emb3d-stix-2.1.json"
    bundle = json.loads(path.read_text(encoding="utf-8"))

    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    stix_to_canonical: dict[str, str] = {}
    raw_rels: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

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
                source_dataset="mitre_emb3d_stix_2.1",
                metadata=meta or {},
            )
        )

    for obj in bundle.get("objects", []):
        stype = obj.get("type")
        if stype == "relationship":
            raw_rels.append(obj)
            continue

        if stype == "x-mitre-emb3d-property":
            pid = obj.get("x_mitre_emb3d_property_id") or obj["id"]
            cid = f"emb3d:{pid}"
            stix_to_canonical[obj["id"]] = cid
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="mitre_emb3d",
                entity_type="embedded_property",
                external_id=pid,
                name=obj.get("name", pid),
                description=obj.get("description", ""),
                version=str(obj.get("x_mitre_emb3d_version", "2.1")),
                domain=str(obj.get("category", "")).lower() or None,
                url=f"https://emb3d.mitre.org/properties-list/",
                metadata={
                    "category": obj.get("category"),
                    "is_subproperty": bool(obj.get("is_subproperty", False)),
                },
            )

        elif stype == "vulnerability":
            tid = obj.get("x_mitre_emb3d_threat_id") or obj["id"]
            cid = f"emb3d:{tid}"
            stix_to_canonical[obj["id"]] = cid
            cwes = sorted(set(CWE_RE.findall(obj.get("x_mitre_emb3d_threat_CWEs", ""))))
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="mitre_emb3d",
                entity_type="embedded_threat",
                external_id=tid,
                name=obj.get("name", tid),
                description=obj.get("description", ""),
                version=str(obj.get("x_mitre_emb3d_version", "2.1")),
                domain=obj.get("x_mitre_emb3d_threat_category"),
                url=f"https://emb3d.mitre.org/threats/{tid}.html",
                metadata={
                    "category": obj.get("x_mitre_emb3d_threat_category"),
                    "maturity": obj.get("x_mitre_emb3d_threat_maturity"),
                    "cwe_ids": [f"CWE-{c}" for c in cwes],
                },
            )
            for cwe_num in cwes:
                _add_edge(cid, f"cwe:CWE-{cwe_num}", "exploits_weakness", "official_stix")

        elif stype == "course-of-action":
            mid = obj.get("x_mitre_emb3d_mitigation_id") or obj["id"]
            cid = f"emb3d:{mid}"
            stix_to_canonical[obj["id"]] = cid
            iec_raw = obj.get("x_mitre_emb3d_mitigation_IEC_62443_mappings", "")
            iec_refs = _parse_iec_62443_4_2_refs(iec_raw)
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="mitre_emb3d",
                entity_type="embedded_mitigation",
                external_id=mid,
                name=obj.get("name", mid),
                description=obj.get("description", ""),
                version=str(obj.get("x_mitre_emb3d_version", "2.1")),
                url=f"https://emb3d.mitre.org/mitigations/{mid}.html",
                metadata={
                    "maturity_tier": obj.get("x_mitre_emb3d_mitigation_maturity"),
                    "iec_62443_4_2_refs": [
                        f"{req} RE({rn})" if rn else req for req, rn in iec_refs
                    ],
                },
            )
            for req_id, re_num in iec_refs:
                req_slug = req_id.replace(" ", "-")
                target_cid = (
                    f"iec62443-4-2:{req_slug}-RE{re_num}"
                    if re_num is not None
                    else f"iec62443-4-2:{req_slug}"
                )
                # Fall back to base requirement if enhancement ID isn't present in catalog
                if valid_iec42_ids and target_cid not in valid_iec42_ids:
                    base_cid = f"iec62443-4-2:{req_slug}"
                    if base_cid in valid_iec42_ids:
                        target_cid = base_cid
                _add_edge(
                    cid,
                    target_cid,
                    "maps_to_compliance",
                    "official_stix",
                    meta={"iec_ref": f"{req_id} RE({re_num})" if re_num else req_id},
                )

    rel_map = {
        "mitigates": "mitigates",
        "relates-to": "applies_to_property",
        "subproperty-of": "subproperty_of",
    }
    for rel in raw_rels:
        src = stix_to_canonical.get(rel.get("source_ref", ""))
        tgt = stix_to_canonical.get(rel.get("target_ref", ""))
        if not src or not tgt:
            continue
        rtype = rel_map.get(rel.get("relationship_type", ""), rel.get("relationship_type", "related_to"))
        _add_edge(src, tgt, rtype, "official_stix")

    return AdapterResult(
        dataset="mitre_emb3d",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "entity_count": len(entities),
            "edge_count": len(edges),
            "iec_62443_4_2_links": sum(1 for e in edges if e.relationship_type == "maps_to_compliance"),
            "cwe_links": sum(1 for e in edges if e.relationship_type == "exploits_weakness"),
        },
    )
