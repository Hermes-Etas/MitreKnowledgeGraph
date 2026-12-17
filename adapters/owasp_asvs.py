"""Adapter for OWASP ASVS (both v5.0.0 and v4.0.3) with cross-version and CWE mappings."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
import yaml

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

ASVS_ID_RE = re.compile(r"(?:v(?:4\.0\.3|5\.0\.0|5\.0\.be)-|V)(\d+\.\d+\.\d+)")
PLAIN_ID_RE = re.compile(r"^(\d+\.\d+\.\d+)$")


def _norm_req_id(raw_id: str) -> str:
    s = str(raw_id).strip()
    m = ASVS_ID_RE.search(s)
    if m:
        return f"V{m.group(1)}"
    m2 = PLAIN_ID_RE.match(s)
    return f"V{m2.group(1)}" if m2 else s


def load_owasp_asvs(raw_dir: Path = Path("data/raw")) -> AdapterResult:
    """Parse OWASP ASVS v5.0.0 and v4.0.3, plus v4.0.3 <-> v5.0.0 and CWE mappings."""
    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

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
                source_dataset="owasp_asvs",
                metadata=meta or {},
            )
        )

    def _ingest_version(version: str, path: Path) -> set[str]:
        data = json.loads(path.read_text(encoding="utf-8"))
        req_cids: set[str] = set()
        for row in data.get("requirements", []):
            ch_id = row["chapter_id"]
            ch_name = row["chapter_name"]
            sec_id = row["section_id"]
            sec_name = row["section_name"]
            req_id = _norm_req_id(row["req_id"])

            ch_cid = f"asvs:{version}:{ch_id}"
            if ch_cid not in entities:
                entities[ch_cid] = NormalizedEntity(
                    canonical_id=ch_cid,
                    framework="owasp_asvs",
                    entity_type="asvs_chapter",
                    external_id=ch_id,
                    name=ch_name,
                    version=version,
                    domain=version,
                )

            sec_cid = f"asvs:{version}:{sec_id}"
            if sec_cid not in entities:
                entities[sec_cid] = NormalizedEntity(
                    canonical_id=sec_cid,
                    framework="owasp_asvs",
                    entity_type="asvs_section",
                    external_id=sec_id,
                    name=sec_name,
                    version=version,
                    domain=version,
                )
                _add_edge(sec_cid, ch_cid, "belongs_to", "structural_hierarchy")

            req_cid = f"asvs:{version}:{req_id}"
            req_cids.add(req_cid)

            # Determine applicable levels
            levels: list[int] = []
            if "L" in row and str(row["L"]).strip().isdigit():
                min_l = int(str(row["L"]).strip())
                levels = [lv for lv in (1, 2, 3) if lv >= min_l]
            else:
                for lv in (1, 2, 3):
                    if str(row.get(f"level{lv}", "")).strip():
                        levels.append(lv)

            meta: dict[str, Any] = {
                "chapter_id": ch_id,
                "section_id": sec_id,
                "levels": levels,
            }
            if row.get("nist"):
                meta["nist_800_63"] = str(row["nist"]).strip()

            entities[req_cid] = NormalizedEntity(
                canonical_id=req_cid,
                framework="owasp_asvs",
                entity_type="asvs_requirement",
                external_id=req_id,
                name=f"ASVS {version} {req_id} ({sec_name})",
                description=row.get("req_description", ""),
                version=version,
                domain=version,
                url="https://github.com/OWASP/ASVS",
                metadata=meta,
            )
            _add_edge(req_cid, sec_cid, "belongs_to", "structural_hierarchy")

            # Inline CWE mappings on v4.0.3
            cwe_raw = str(row.get("cwe", "")).strip()
            if cwe_raw:
                for cwe_num in re.findall(r"\d+", cwe_raw):
                    _add_edge(req_cid, f"cwe:CWE-{cwe_num}", "mitigates_weakness", "official_mapping")

        return req_cids

    v5_reqs = _ingest_version("5.0.0", raw_dir / "owasp_asvs/asvs-5.0.0-flat.json")
    v4_reqs = _ingest_version("4.0.3", raw_dir / "owasp_asvs/asvs-4.0.3-flat.json")

    # Cross-version mapping: v4.0.3 <-> v5.0.0
    map_4_to_5 = yaml.safe_load((raw_dir / "owasp_asvs/mapping_v4.0.3_to_v5.0.0.yml").read_text(encoding="utf-8")) or {}
    for k4, val in map_4_to_5.items():
        if not isinstance(val, dict):
            continue
        v4_cid = f"asvs:4.0.3:{_norm_req_id(k4)}"
        if v4_cid not in v4_reqs:
            continue
        target_str = str(val.get("tag-v5.0.0", ""))
        for m in ASVS_ID_RE.findall(target_str):
            v5_cid = f"asvs:5.0.0:V{m}"
            if v5_cid in v5_reqs:
                _add_edge(v5_cid, v4_cid, "supersedes_version", "official_mapping")

    # Bridge v5.0.be CWE mappings -> v5.0.0 via mapping_v5.0.be_to_v5.0.0.yml
    be_to_5 = yaml.safe_load((raw_dir / "owasp_asvs/mapping_v5.0.be_to_v5.0.0.yml").read_text(encoding="utf-8")) or {}
    be_cwe = json.loads((raw_dir / "owasp_asvs/v5.0.be_cwe_mapping.json").read_text(encoding="utf-8"))
    for be_key, cwe_val in be_cwe.items():
        mapped = be_to_5.get(be_key)
        if not isinstance(mapped, dict):
            continue
        v5_targets = ASVS_ID_RE.findall(str(mapped.get("tag-v5.0.0", "")))
        cwe_nums = re.findall(r"\d+", str(cwe_val))
        for t in v5_targets:
            v5_cid = f"asvs:5.0.0:V{t}"
            if v5_cid not in v5_reqs:
                continue
            for cwe_num in cwe_nums:
                _add_edge(
                    v5_cid,
                    f"cwe:CWE-{cwe_num}",
                    "mitigates_weakness",
                    "official_mapping",
                    confidence="medium",
                    meta={"via": "v5.0.be_cwe_mapping"},
                )

    return AdapterResult(
        dataset="owasp_asvs",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "entity_count": len(entities),
            "edge_count": len(edges),
            "v5_0_0_requirements": len(v5_reqs),
            "v4_0_3_requirements": len(v4_reqs),
        },
    )
