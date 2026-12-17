"""Adapter for MITRE CWE XML catalog (weaknesses, ICS/OT View-1358, consequences, CAPEC links)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

def _extract_ns(root: ET.Element) -> dict[str, str]:
    if root.tag.startswith("{") and "}" in root.tag:
        return {"cwe": root.tag[1 : root.tag.index("}")]}
    return {"cwe": "http://cwe.mitre.org/cwe-8"}


def _text(elem: ET.Element | None) -> str:
    if elem is None:
        return ""
    return " ".join("".join(elem.itertext()).split())


def load_mitre_cwe(raw_dir: Path = Path("data/raw")) -> AdapterResult:
    """Parse zipped MITRE CWE XML catalog into normalized weakness nodes and edges."""
    zip_path = raw_dir / "mitre_cwe/cwec_latest.xml.zip"
    with zipfile.ZipFile(zip_path, "r") as zf:
        xml_name = next(n for n in zf.namelist() if n.endswith(".xml"))
        root = ET.fromstring(zf.read(xml_name))

    ns = _extract_ns(root)
    version = root.attrib.get("Version", "latest")
    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    # Collect View-1358 (ICS/OT) member CWE IDs from Views & Categories/Groupings
    ics_ot_cwes: set[str] = set()
    cat_members: dict[str, set[str]] = {}
    for xpath in (".//cwe:Categories/cwe:Category", ".//cwe:Groupings/cwe:Grouping"):
        for cat in root.findall(xpath, ns):
            cid = cat.attrib.get("ID", "")
            members = {m.attrib.get("CWE_ID", "") for m in cat.findall(".//cwe:Has_Member", ns)}
            cat_members[cid] = members
    for view in root.findall(".//cwe:Views/cwe:View", ns):
        if view.attrib.get("ID") == "1358":
            for m in view.findall(".//cwe:Has_Member", ns):
                mid = m.attrib.get("CWE_ID", "")
                if mid in cat_members:
                    ics_ot_cwes.update(cat_members[mid])
                else:
                    ics_ot_cwes.add(mid)

    def _add_edge(src: str, tgt: str, rtype: str, provenance: str = "official_xml") -> None:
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
                source_dataset=f"mitre_cwe_{version}",
            )
        )

    for w in root.findall(".//cwe:Weaknesses/cwe:Weakness", ns):
        wid = w.attrib.get("ID", "")
        status = w.attrib.get("Status", "")
        if not wid:
            continue
        ext_id = f"CWE-{wid}"
        cid = f"cwe:{ext_id}"
        desc = _text(w.find("cwe:Description", ns))
        ext_desc = _text(w.find("cwe:Extended_Description", ns))
        full_desc = f"{desc} {ext_desc}".strip() if ext_desc else desc

        # Extract Common_Consequences scopes for deterministic STRIDE classification
        scopes: set[str] = set()
        impacts: set[str] = set()
        for cons in w.findall(".//cwe:Common_Consequences/cwe:Consequence", ns):
            for sc in cons.findall("cwe:Scope", ns):
                if sc.text:
                    scopes.add(sc.text.strip())
            for im in cons.findall("cwe:Impact", ns):
                if im.text:
                    impacts.add(im.text.strip())

        entities[cid] = NormalizedEntity(
            canonical_id=cid,
            framework="mitre_cwe",
            entity_type="weakness",
            external_id=ext_id,
            name=w.attrib.get("Name", ext_id),
            description=full_desc[:2000],
            version=version,
            deprecated=(status.lower() in {"deprecated", "obsolete"}),
            url=f"https://cwe.mitre.org/data/definitions/{wid}.html",
            metadata={
                "abstraction": w.attrib.get("Abstraction", ""),
                "status": status,
                "is_ics_ot_view_1358": wid in ics_ot_cwes,
                "consequence_scopes": sorted(scopes),
                "consequence_impacts": sorted(impacts),
            },
        )

        # ChildOf hierarchy (View 1000 Research Concepts)
        for rel in w.findall(".//cwe:Related_Weaknesses/cwe:Related_Weakness", ns):
            if rel.attrib.get("Nature") == "ChildOf" and rel.attrib.get("View_ID") == "1000":
                parent_id = rel.attrib.get("CWE_ID", "")
                if parent_id:
                    _add_edge(cid, f"cwe:CWE-{parent_id}", "child_of", "official_xml")

        # Related Attack Patterns (CAPEC)
        for ap in w.findall(".//cwe:Related_Attack_Patterns/cwe:Related_Attack_Pattern", ns):
            capec_id = ap.attrib.get("CAPEC_ID", "")
            if capec_id:
                _add_edge(cid, f"capec:CAPEC-{capec_id}", "related_attack_pattern", "official_xml")

    return AdapterResult(
        dataset="mitre_cwe",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "version": version,
            "entity_count": len(entities),
            "edge_count": len(edges),
            "ics_ot_view_1358_count": sum(1 for e in entities.values() if e.metadata.get("is_ics_ot_view_1358")),
        },
    )
