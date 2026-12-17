"""End-to-end Round 2 ETL pipeline: fetch -> normalize -> validate -> write JSONL."""

from __future__ import annotations

import argparse
import collections
import json
import logging
from pathlib import Path
from typing import Any

from adapters.ctid_nist80053 import load_ctid_nist80053_and_crosswalks
from adapters.fetch import fetch_all
from adapters.iec_62443 import load_iec_62443
from adapters.mitre_attack import load_mitre_attack
from adapters.mitre_capec import load_mitre_capec
from adapters.mitre_cwe import load_mitre_cwe
from adapters.mitre_d3fend import load_mitre_d3fend
from adapters.mitre_emb3d import load_mitre_emb3d
from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity
from adapters.owasp_asvs import load_owasp_asvs
from adapters.owasp_opencre import load_owasp_opencre
from adapters.stride_lm import build_stride_lm

log = logging.getLogger(__name__)


def run_pipeline(
    raw_dir: Path = Path("data/raw"),
    paraphrased_dir: Path = Path("sources/paraphrased"),
    out_dir: Path = Path("data/normalized"),
    skip_fetch: bool = False,
    force_fetch: bool = False,
) -> dict[str, Any]:
    """Execute all adapters in dependency order and write normalized JSONL + summary."""
    if not skip_fetch:
        fetch_all(raw_dir=raw_dir, force=force_fetch)

    all_entities: dict[str, NormalizedEntity] = {}
    all_edges: list[NormalizedEdge] = []
    adapter_stats: dict[str, Any] = {}

    def _merge(res: AdapterResult) -> None:
        for ent in res.entities:
            all_entities[ent.canonical_id] = ent
        all_edges.extend(res.edges)
        adapter_stats[res.dataset] = res.stats
        log.info("Loaded %-28s | entities=%5d | edges=%6d", res.dataset, len(res.entities), len(res.edges))

    # 1. Core independent catalogs
    attack_res, attack_revoked = load_mitre_attack(raw_dir)
    _merge(attack_res)

    iec_res = load_iec_62443(paraphrased_dir)
    _merge(iec_res)

    cwe_res = load_mitre_cwe(raw_dir)
    _merge(cwe_res)

    asvs_res = load_owasp_asvs(raw_dir)
    _merge(asvs_res)

    # 2. Dependent & bridge adapters
    valid_iec42_ids = {cid for cid, e in all_entities.items() if e.framework == "iec_62443_4_2"}
    valid_iec33_ids = {cid for cid, e in all_entities.items() if e.framework == "iec_62443_3_3"}
    valid_asvs_ids = {cid for cid, e in all_entities.items() if e.framework == "owasp_asvs"}
    valid_cwe_ids = {cid for cid, e in all_entities.items() if e.framework == "mitre_cwe"}

    emb3d_res = load_mitre_emb3d(raw_dir, valid_iec42_ids=valid_iec42_ids)
    _merge(emb3d_res)

    d3fend_res = load_mitre_d3fend(
        raw_dir,
        attack_entities=all_entities,
        attack_revoked_map=attack_revoked,
    )
    _merge(d3fend_res)

    capec_res = load_mitre_capec(
        raw_dir,
        attack_entities=all_entities,
        attack_revoked_map=attack_revoked,
    )
    _merge(capec_res)

    nist_res = load_ctid_nist80053_and_crosswalks(
        raw_dir,
        attack_entities=all_entities,
        attack_revoked_map=attack_revoked,
        valid_iec33_ids=valid_iec33_ids,
    )
    _merge(nist_res)

    valid_capec_ids = {cid for cid, e in all_entities.items() if e.framework == "mitre_capec"}
    valid_nist_ids = {cid for cid, e in all_entities.items() if e.framework == "nist_800_53"}

    opencre_res = load_owasp_opencre(
        raw_dir,
        valid_asvs_ids=valid_asvs_ids,
        valid_cwe_ids=valid_cwe_ids,
        valid_capec_ids=valid_capec_ids,
        valid_nist_ids=valid_nist_ids,
        force_fetch=force_fetch,
    )
    _merge(opencre_res)

    # 3. STRIDE-LM classification layer
    stride_res = build_stride_lm(all_entities, all_edges)
    _merge(stride_res)

    # 4. Deduplicate edges and enforce strict referential integrity
    valid_edges: list[NormalizedEdge] = []
    dropped_edges: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str]] = set()

    for edge in all_edges:
        if edge.source_id not in all_entities or edge.target_id not in all_entities:
            dropped_edges.append(
                {
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "relationship_type": edge.relationship_type,
                    "source_dataset": edge.source_dataset,
                }
            )
            continue
        key = (edge.source_id, edge.target_id, edge.relationship_type, edge.provenance)
        if key in seen:
            continue
        seen.add(key)
        valid_edges.append(edge)

    # 5. Write normalized outputs
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "entities.jsonl").open("w", encoding="utf-8") as ef:
        for ent in sorted(all_entities.values(), key=lambda x: x.canonical_id):
            ef.write(ent.model_dump_json() + "\n")

    with (out_dir / "edges.jsonl").open("w", encoding="utf-8") as rf:
        for edge in sorted(valid_edges, key=lambda x: (x.source_id, x.relationship_type, x.target_id)):
            rf.write(edge.model_dump_json() + "\n")

    # Compute rich summary stats
    by_framework = collections.Counter(e.framework for e in all_entities.values())
    by_entity_type = collections.Counter(e.entity_type for e in all_entities.values())
    by_rel_type = collections.Counter(e.relationship_type for e in valid_edges)
    by_provenance = collections.Counter(e.provenance for e in valid_edges)
    cross_fw = collections.Counter(
        f"{all_entities[e.source_id].framework} -> {all_entities[e.target_id].framework}"
        for e in valid_edges
        if all_entities[e.source_id].framework != all_entities[e.target_id].framework
    )

    summary = {
        "total_entities": len(all_entities),
        "total_edges": len(valid_edges),
        "dropped_dangling_edges": len(dropped_edges),
        "dropped_samples": dropped_edges[:15],
        "entities_by_framework": dict(sorted(by_framework.items())),
        "entities_by_type": dict(sorted(by_entity_type.items())),
        "edges_by_relationship_type": dict(sorted(by_rel_type.items())),
        "edges_by_provenance": dict(sorted(by_provenance.items())),
        "cross_framework_bridges": dict(cross_fw.most_common()),
        "adapter_stats": adapter_stats,
    }
    (out_dir / "graph_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    log.info(
        "Pipeline complete: %d entities, %d valid edges (%d dangling dropped).",
        summary["total_entities"],
        summary["total_edges"],
        summary["dropped_dangling_edges"],
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run MitreKnowledgeGraph Round 2 ETL pipeline")
    parser.add_argument("--skip-fetch", action="store_true", help="Use cached files in data/raw/ without fetching")
    parser.add_argument("--force-fetch", action="store_true", help="Re-download all upstream datasets")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    run_pipeline(skip_fetch=args.skip_fetch, force_fetch=args.force_fetch)


if __name__ == "__main__":
    main()
