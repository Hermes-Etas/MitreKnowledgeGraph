"""Adapter for OWASP OpenCRE REST API (CC0-1.0) bridging ASVS, CWE, CAPEC, and NIST SP 800-53 v5."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote
import requests

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

log = logging.getLogger(__name__)

OPENCRE_BASE = "https://www.opencre.org/rest/v1"
USER_AGENT = "MitreKnowledgeGraph/0.2 (+https://github.com/Hermes-Etas/MitreKnowledgeGraph)"
ASVS_NUM_RE = re.compile(r"(\d+\.\d+\.\d+)")
NIST_CTRL_RE = re.compile(r"\b([A-Z]{2}-\d+(?:\(\d+\))?)\b")


def _fetch_standard_pages(standard_name: str, cache_dir: Path, force: bool = False) -> list[dict[str, Any]]:
    slug = re.sub(r"[^a-z0-9]+", "_", standard_name.lower()).strip("_")
    cache_file = cache_dir / f"{slug}.json"
    if cache_file.exists() and not force:
        return json.loads(cache_file.read_text(encoding="utf-8"))

    cache_dir.mkdir(parents=True, exist_ok=True)
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    items: list[dict[str, Any]] = []
    page = 1
    total_pages = 1
    while page <= total_pages:
        url = f"{OPENCRE_BASE}/standard/{quote(standard_name)}?page={page}&limit=100"
        resp = session.get(url, timeout=30)
        resp.raise_for_status()
        payload = resp.json()
        total_pages = int(payload.get("total_pages", 1))
        batch = payload.get("standards", [])
        items.extend(batch)
        page += 1
    cache_file.write_text(json.dumps(items), encoding="utf-8")
    log.info("Cached OpenCRE standard '%s': %d items (%d pages)", standard_name, len(items), total_pages)
    return items


def load_owasp_opencre(
    raw_dir: Path = Path("data/raw"),
    valid_asvs_ids: set[str] | None = None,
    valid_cwe_ids: set[str] | None = None,
    valid_capec_ids: set[str] | None = None,
    valid_nist_ids: set[str] | None = None,
    force_fetch: bool = False,
) -> AdapterResult:
    """Fetch/load OpenCRE links for ASVS, CWE, CAPEC, and NIST 800-53 v5 and emit CRE nodes + edges."""
    cache_dir = raw_dir / "opencre"
    entities: dict[str, NormalizedEntity] = {}
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def _register_cre(doc: dict[str, Any]) -> str | None:
        cre_id = str(doc.get("id", "")).strip()
        if not cre_id:
            return None
        cid = f"opencre:CRE-{cre_id}"
        if cid not in entities:
            entities[cid] = NormalizedEntity(
                canonical_id=cid,
                framework="owasp_opencre",
                entity_type="common_requirement",
                external_id=f"CRE-{cre_id}",
                name=str(doc.get("name", f"CRE-{cre_id}")),
                description="",
                url=f"https://www.opencre.org/cre/{cre_id}",
                metadata={"tags": doc.get("tags", [])},
            )
        return cid

    def _add_edge(src: str, tgt: str, rtype: str = "linked_via_cre") -> None:
        key = (src, tgt, rtype)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            NormalizedEdge(
                source_id=src,
                target_id=tgt,
                relationship_type=rtype,
                provenance="opencre_api",
                confidence="high",
                source_dataset="owasp_opencre",
            )
        )

    for std_name in ("ASVS", "CWE", "CAPEC", "NIST 800-53 v5"):
        try:
            records = _fetch_standard_pages(std_name, cache_dir, force=force_fetch)
        except Exception as exc:
            log.warning("OpenCRE fetch failed for %s: %s", std_name, exc)
            continue

        for rec in records:
            sec_id = str(rec.get("sectionID") or rec.get("section") or rec.get("id") or "")
            targets: list[str] = []

            if std_name == "ASVS":
                m = ASVS_NUM_RE.search(sec_id)
                if m:
                    num = m.group(1)
                    # OpenCRE ASVS links primarily reference v4.0.3 (and increasingly v5.0.0)
                    for ver in ("4.0.3", "5.0.0"):
                        cand = f"asvs:{ver}:V{num}"
                        if valid_asvs_ids is None or cand in valid_asvs_ids:
                            targets.append(cand)
                            if ver == "4.0.3" and "v4.0.3" in str(rec.get("hyperlink", "")):
                                break
            elif std_name == "CWE":
                m = re.search(r"(\d+)", sec_id)
                if m:
                    cand = f"cwe:CWE-{m.group(1)}"
                    if valid_cwe_ids is None or cand in valid_cwe_ids:
                        targets.append(cand)
            elif std_name == "CAPEC":
                m = re.search(r"(\d+)", sec_id)
                if m:
                    cand = f"capec:CAPEC-{m.group(1)}"
                    if valid_capec_ids is None or cand in valid_capec_ids:
                        targets.append(cand)
            elif std_name == "NIST 800-53 v5":
                m = NIST_CTRL_RE.search(sec_id.upper())
                if m:
                    ctrl_id = m.group(1)
                    base_ctrl = ctrl_id.split("(")[0]
                    cand = f"nist80053:{ctrl_id}"
                    if valid_nist_ids and cand not in valid_nist_ids:
                        cand = f"nist80053:{base_ctrl}"
                    if valid_nist_ids is None or cand in valid_nist_ids:
                        targets.append(cand)

            if not targets:
                continue

            for link in rec.get("links", []):
                doc = link.get("document", {})
                if doc.get("doctype") != "CRE":
                    continue
                cre_cid = _register_cre(doc)
                if not cre_cid:
                    continue
                for tgt in targets:
                    _add_edge(tgt, cre_cid, "linked_via_cre")

    return AdapterResult(
        dataset="owasp_opencre",
        entities=list(entities.values()),
        edges=edges,
        stats={
            "cre_nodes": len(entities),
            "edge_count": len(edges),
        },
    )
