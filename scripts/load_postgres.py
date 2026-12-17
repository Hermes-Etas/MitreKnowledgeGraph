"""Idempotent PostgreSQL schema initializer and bulk loader for MitreKnowledgeGraph."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
from typing import Any

import psycopg

log = logging.getLogger(__name__)

FRAMEWORK_REGISTRY: list[tuple[str, str, str, str, str, str, str]] = [
    (
        "mitre_attack",
        "MITRE ATT&CK (Enterprise, ICS, Mobile)",
        "20.1",
        "primary",
        "Apache-2.0 / MITRE ATT&CK Terms of Use",
        "https://github.com/mitre-attack/attack-stix-data",
        "Adversary tactics, techniques, sub-techniques, mitigations, groups, software, campaigns, data components, and ICS assets.",
    ),
    (
        "mitre_d3fend",
        "MITRE D3FEND",
        "1.6.0",
        "primary",
        "MIT",
        "https://github.com/d3fend/d3fend-ontology",
        "Defensive cybersecurity countermeasure knowledge graph, digital artifacts, and ATT&CK mappings.",
    ),
    (
        "mitre_emb3d",
        "MITRE EMB3D",
        "2.1",
        "primary",
        "MITRE EMB3D Terms of Use",
        "https://github.com/mitre/emb3d",
        "Embedded device threat model linking device properties, threats, CWEs, and tiered mitigations mapped to IEC 62443-4-2.",
    ),
    (
        "owasp_asvs",
        "OWASP ASVS (v5.0.0 & v4.0.3)",
        "5.0.0 / 4.0.3",
        "primary",
        "CC-BY-SA-4.0",
        "https://github.com/OWASP/ASVS",
        "Application Security Verification Standard requirements across Levels 1-3 with cross-version traceability.",
    ),
    (
        "iec_62443_3_3",
        "IEC 62443-3-3:2019 (Paraphrased)",
        "2019",
        "primary",
        "IEC Copyright (paraphrased descriptions; official IDs & titles)",
        "https://webstore.iec.ch/publication/24293",
        "System security requirements (SR) and security levels (SL1-SL4) for industrial automation and control systems.",
    ),
    (
        "iec_62443_4_2",
        "IEC 62443-4-2:2019 (Paraphrased)",
        "2019",
        "primary",
        "IEC Copyright (paraphrased descriptions; official IDs & titles)",
        "https://webstore.iec.ch/publication/34421",
        "Technical security requirements (CR, SAR, EDR, HDR, NDR) and security levels (SL1-SL4) for IACS components.",
    ),
    (
        "mitre_cwe",
        "MITRE CWE",
        "5.1",
        "bridge",
        "MITRE CWE Terms of Use",
        "https://cwe.mitre.org/",
        "Common Weakness Enumeration software and hardware weaknesses bridging EMB3D, ASVS, CAPEC, OpenCRE, and STRIDE-LM.",
    ),
    (
        "mitre_capec",
        "MITRE CAPEC",
        "3.9",
        "bridge",
        "MITRE CAPEC Terms of Use",
        "https://capec.mitre.org/",
        "Common Attack Pattern Enumeration and Classification bridging CWE weaknesses and MITRE ATT&CK techniques.",
    ),
    (
        "owasp_opencre",
        "OWASP OpenCRE",
        "live",
        "bridge",
        "CC0-1.0",
        "https://github.com/OWASP/OpenCRE",
        "Open Common Requirement Enumeration unifying ASVS, CWE, CAPEC, NIST SP 800-53, and ISO 27001.",
    ),
    (
        "nist_800_53",
        "NIST SP 800-53 Rev 5",
        "Rev 5",
        "bridge",
        "Public Domain (NIST) / Apache-2.0 (CTID Mappings)",
        "https://github.com/center-for-threat-informed-defense/mappings-explorer",
        "Security and privacy controls bridging MITRE ATT&CK, OpenCRE/ASVS, and IEC 62443 via NIST SP 800-82.",
    ),
    (
        "stride_lm",
        "STRIDE-LM Threat Taxonomy",
        "1.0",
        "primary",
        "MIT (in-repo curated taxonomy & rules)",
        "https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats",
        "7-category threat classification taxonomy (Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege, Lateral Movement).",
    ),
]


def _authoritative_url_and_citation(ent: dict[str, Any]) -> tuple[str | None, str]:
    fw = ent["framework"]
    ext_id = ent["external_id"]
    ver = ent.get("version") or ""
    domain = ent.get("domain") or ""
    meta = ent.get("metadata") or {}
    url = ent.get("url")

    if fw == "mitre_attack":
        citation = f"MITRE ATT&CK v{ver} ({domain.upper()}) {ext_id}"
        return url or "https://attack.mitre.org/", citation
    if fw == "mitre_d3fend":
        citation = f"MITRE D3FEND v{ver} {ext_id}"
        return url or "https://d3fend.mitre.org/", citation
    if fw == "mitre_emb3d":
        citation = f"MITRE EMB3D v{ver} {ext_id}"
        return url or "https://emb3d.mitre.org/", citation
    if fw == "owasp_asvs":
        tag = "v5.0.0_release" if domain == "5.0.0" else "v4.0.3_release"
        base_ver = "5.0" if domain == "5.0.0" else "4.0"
        url = f"https://github.com/OWASP/ASVS/tree/{tag}/{base_ver}/en"
        citation = f"OWASP ASVS v{domain} {ext_id}"
        return url, citation
    if fw == "iec_62443_3_3":
        clause = meta.get("clause")
        citation = f"IEC 62443-3-3:2019 Clause {clause} ({ext_id})" if clause else f"IEC 62443-3-3:2019 {ext_id}"
        return "https://webstore.iec.ch/publication/24293", citation
    if fw == "iec_62443_4_2":
        clause = meta.get("clause")
        citation = f"IEC 62443-4-2:2019 Clause {clause} ({ext_id})" if clause else f"IEC 62443-4-2:2019 {ext_id}"
        return "https://webstore.iec.ch/publication/34421", citation
    if fw == "mitre_cwe":
        return url or f"https://cwe.mitre.org/data/definitions/{ext_id.replace('CWE-', '')}.html", f"MITRE CWE v{ver} {ext_id}"
    if fw == "mitre_capec":
        return url or f"https://capec.mitre.org/data/definitions/{ext_id.replace('CAPEC-', '')}.html", f"MITRE CAPEC v{ver} {ext_id}"
    if fw == "owasp_opencre":
        return url or f"https://www.opencre.org/cre/{ext_id.replace('CRE-', '')}", f"OWASP OpenCRE {ext_id}"
    if fw == "nist_800_53":
        return url or "https://csrc.nist.gov/projects/cprt/catalog", f"NIST SP 800-53 {ver} {ext_id}"
    if fw == "stride_lm":
        return "https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats", f"STRIDE-LM ({ext_id}: {ent['name']})"
    return url, f"{fw} {ext_id}"


def apply_schema(conn: psycopg.Connection, ddl_path: Path, indexes_path: Path) -> None:
    """Apply LoveER-generated PostgreSQL DDL followed by indexes, FTS, and pgvector SQL."""
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('public.graph_nodes');")
        exists = cur.fetchone()[0] is not None
        if not exists:
            log.info("Applying base schema from %s ...", ddl_path)
            cur.execute(ddl_path.read_text(encoding="utf-8"))
        else:
            log.info("Base schema already exists; skipping base DDL creation.")
        log.info("Applying indexes, FTS, and pgvector setup from %s ...", indexes_path)
        cur.execute(indexes_path.read_text(encoding="utf-8"))
    conn.commit()


def bulk_load(
    conn: psycopg.Connection,
    normalized_dir: Path = Path("data/normalized"),
) -> dict[str, int]:
    """Idempotently bulk-load all normalized entities, subtype tables, and edges into PostgreSQL."""
    entities = [
        json.loads(line)
        for line in (normalized_dir / "entities.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    edges = [
        json.loads(line)
        for line in (normalized_dir / "edges.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    counts: dict[str, int] = {}

    with conn.cursor() as cur:
        # 1. Frameworks registry
        cur.executemany(
            """
            INSERT INTO public.frameworks (id, name, version, role, license, repository_url, description)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                version = EXCLUDED.version,
                role = EXCLUDED.role,
                license = EXCLUDED.license,
                repository_url = EXCLUDED.repository_url,
                description = EXCLUDED.description
            """,
            FRAMEWORK_REGISTRY,
        )
        counts["frameworks"] = len(FRAMEWORK_REGISTRY)

        # 2. Truncate & reload graph_nodes (cascades cleanly to subtype tables and graph_edges, preserving embeddings if desired)
        # Use staging temp table or clean truncate for fast, deterministic full refresh
        log.info("Loading %d graph_nodes ...", len(entities))
        cur.execute("TRUNCATE TABLE public.graph_edges, public.graph_nodes CASCADE;")

        with cur.copy(
            """
            COPY public.graph_nodes (
                canonical_id, framework_id, entity_type, external_id, name,
                description, version, domain, is_deprecated, is_revoked,
                reference_url, source_citation, metadata_json
            ) FROM STDIN
            """
        ) as copy:
            for e in entities:
                ref_url, citation = _authoritative_url_and_citation(e)
                copy.write_row(
                    (
                        e["canonical_id"],
                        e["framework"],
                        e["entity_type"],
                        e["external_id"],
                        e["name"][:512],
                        e.get("description", ""),
                        e.get("version"),
                        e.get("domain"),
                        bool(e.get("deprecated", False)),
                        bool(e.get("revoked", False)),
                        ref_url,
                        citation[:255],
                        json.dumps(e.get("metadata") or {}),
                    )
                )
        counts["graph_nodes"] = len(entities)

        # 3. Load typed 1:1 domain subtype tables
        attack_rows, d3fend_rows, emb3d_rows, asvs_rows, iec_rows = [], [], [], [], []
        cwe_rows, capec_rows, opencre_rows, nist_rows, stride_rows = [], [], [], [], []

        for e in entities:
            cid = e["canonical_id"]
            fw = e["framework"]
            etype = e["entity_type"]
            meta = e.get("metadata") or {}

            if fw == "mitre_attack":
                attack_rows.append(
                    (
                        cid,
                        e.get("domain") or "enterprise",
                        meta.get("stix_id"),
                        meta.get("stix_type"),
                        ", ".join(meta.get("x_mitre_platforms", [])) or None,
                        ", ".join(meta.get("tactics", [])) or None,
                        meta.get("x_mitre_detection"),
                    )
                )
            elif fw == "mitre_d3fend":
                d3fend_rows.append((cid, etype, meta.get("ontology_class")))
            elif fw == "mitre_emb3d":
                emb3d_rows.append(
                    (
                        cid,
                        etype,
                        meta.get("category"),
                        meta.get("maturity_tier") or meta.get("maturity"),
                        bool(meta.get("is_subproperty", False)),
                    )
                )
            elif fw == "owasp_asvs" and etype == "asvs_requirement":
                levels = set(meta.get("levels", []))
                asvs_rows.append(
                    (
                        cid,
                        e.get("domain") or "5.0.0",
                        meta.get("chapter_id", ""),
                        meta.get("section_id", ""),
                        e["external_id"],
                        1 in levels,
                        2 in levels,
                        3 in levels,
                        meta.get("nist_800_63"),
                    )
                )
            elif fw in ("iec_62443_3_3", "iec_62443_4_2"):
                sl = meta.get("security_levels") or {}
                iec_rows.append(
                    (
                        cid,
                        e.get("domain") or ("3-3" if fw == "iec_62443_3_3" else "4-2"),
                        e["external_id"] if etype == "iec_fr" else meta.get("fr_id", ""),
                        meta.get("base_number"),
                        meta.get("clause"),
                        meta.get("component_type") or ("system" if fw == "iec_62443_3_3" else "common"),
                        etype == "iec_enhancement",
                        meta.get("re_number"),
                        sl.get("SL1"),
                        sl.get("SL2"),
                        sl.get("SL3"),
                        sl.get("SL4"),
                        True,
                    )
                )
            elif fw == "mitre_cwe":
                cwe_rows.append(
                    (
                        cid,
                        e["external_id"],
                        meta.get("abstraction"),
                        meta.get("status"),
                        bool(meta.get("is_ics_ot_view_1358", False)),
                        ", ".join(meta.get("consequence_scopes", [])) or None,
                    )
                )
            elif fw == "mitre_capec":
                capec_rows.append(
                    (
                        cid,
                        e["external_id"],
                        meta.get("abstraction"),
                        meta.get("status"),
                        meta.get("likelihood") or None,
                        meta.get("typical_severity") or None,
                    )
                )
            elif fw == "owasp_opencre":
                opencre_rows.append((cid, e["external_id"], ", ".join(meta.get("tags", [])) or None))
            elif fw == "nist_800_53":
                nist_rows.append((cid, e["external_id"], meta.get("family"), e.get("version") or "Rev 5"))
            elif fw == "stride_lm":
                stride_rows.append((cid, e["external_id"], meta.get("negated_property", "")))

        subtype_loads = [
            (
                "attack_entities",
                "COPY public.attack_entities (node_id, attack_domain, stix_id, stix_type, platforms, tactics, detection_guidance) FROM STDIN",
                attack_rows,
            ),
            (
                "d3fend_entities",
                "COPY public.d3fend_entities (node_id, d3fend_kind, ontology_class) FROM STDIN",
                d3fend_rows,
            ),
            (
                "emb3d_entities",
                "COPY public.emb3d_entities (node_id, emb3d_kind, category, maturity_tier, is_subproperty) FROM STDIN",
                emb3d_rows,
            ),
            (
                "asvs_requirements",
                "COPY public.asvs_requirements (node_id, asvs_version, chapter_id, section_id, req_id, level_1, level_2, level_3, nist_800_63_ref) FROM STDIN",
                asvs_rows,
            ),
            (
                "iec62443_requirements",
                "COPY public.iec62443_requirements (node_id, standard_part, fr_id, base_number, clause, component_type, is_enhancement, re_number, sl1_requirement, sl2_requirement, sl3_requirement, sl4_requirement, is_paraphrased) FROM STDIN",
                iec_rows,
            ),
            (
                "cwe_weaknesses",
                "COPY public.cwe_weaknesses (node_id, cwe_id, abstraction, status, is_ics_ot_view_1358, consequence_scopes) FROM STDIN",
                cwe_rows,
            ),
            (
                "capec_patterns",
                "COPY public.capec_patterns (node_id, capec_id, abstraction, status, likelihood, typical_severity) FROM STDIN",
                capec_rows,
            ),
            (
                "opencre_items",
                "COPY public.opencre_items (node_id, cre_id, tags) FROM STDIN",
                opencre_rows,
            ),
            (
                "nist80053_controls",
                "COPY public.nist80053_controls (node_id, control_id, control_family, revision) FROM STDIN",
                nist_rows,
            ),
            (
                "stride_lm_categories",
                "COPY public.stride_lm_categories (node_id, stride_code, negated_property) FROM STDIN",
                stride_rows,
            ),
        ]

        for tname, copy_sql, rows in subtype_loads:
            with cur.copy(copy_sql) as copy:
                for row in rows:
                    copy.write_row(row)
            counts[tname] = len(rows)

        # 4. Bulk-load graph_edges via COPY
        log.info("Loading %d graph_edges ...", len(edges))
        with cur.copy(
            """
            COPY public.graph_edges (
                source_node_id, target_node_id, relationship_type,
                provenance, confidence, source_dataset, metadata_json
            ) FROM STDIN
            """
        ) as copy:
            for edge in edges:
                copy.write_row(
                    (
                        edge["source_id"],
                        edge["target_id"],
                        edge["relationship_type"],
                        edge["provenance"],
                        edge.get("confidence", "high"),
                        edge["source_dataset"],
                        json.dumps(edge.get("metadata") or {}),
                    )
                )
        counts["graph_edges"] = len(edges)

        # 5. Refresh planner statistics for read-heavy static workload
        cur.execute("ANALYZE;")

    conn.commit()
    log.info("PostgreSQL load complete: %s", counts)
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply schema and bulk-load MitreKnowledgeGraph into PostgreSQL")
    parser.add_argument(
        "--dsn",
        default=os.environ.get("DATABASE_URL", "postgresql://mitrekg:mitrekg@localhost:5432/mitre_kg"),
        help="PostgreSQL connection URI",
    )
    parser.add_argument("--ddl", type=Path, default=Path("model/exports/postgres.sql"))
    parser.add_argument("--indexes", type=Path, default=Path("sql/02_indexes_and_search.sql"))
    parser.add_argument("--normalized-dir", type=Path, default=Path("data/normalized"))
    parser.add_argument("--skip-schema", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    with psycopg.connect(args.dsn) as conn:
        if not args.skip_schema:
            apply_schema(conn, args.ddl, args.indexes)
        bulk_load(conn, args.normalized_dir)


if __name__ == "__main__":
    main()
