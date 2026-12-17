"""Drive LoveER (er-mcp) over MCP stdio to model, validate, and export the MitreKnowledgeGraph schema."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


class ErMcpClient:
    """Minimal JSON-RPC 2.0 client for LoveER er-mcp over stdio."""

    def __init__(self, binary: Path, repo_dir: Path) -> None:
        self.proc = subprocess.Popen(
            [str(binary), "--repo", str(repo_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._id = 0
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mitre-kg-round3", "version": "1.0.0"},
            },
        )
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.proc.stdin.flush()

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"er-mcp closed stdout unexpectedly. stderr={err}")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"MCP error on {method}: {resp['error']}")
        return resp

    def call(self, tool_name: str, arguments: dict[str, Any]) -> str:
        resp = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        res = resp.get("result", {})
        is_err = res.get("isError", False)
        text = "\n".join(c.get("text", "") for c in res.get("content", []))
        if is_err:
            raise RuntimeError(f"Tool {tool_name} failed: {text}")
        return text

    def close(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=5)


def col(
    name: str,
    ctype: str,
    *,
    nullable: bool = False,
    pk: bool = False,
    unique: bool = False,
    identity: bool = False,
    length: int | None = None,
    enum: str | None = None,
    default: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    c: dict[str, Any] = {"name": name, "type": ctype, "nullable": nullable}
    if pk:
        c["primaryKey"] = True
    if unique:
        c["unique"] = True
    if identity:
        c["identity"] = True
    if length is not None:
        c["length"] = length
    if enum is not None:
        c["enum"] = enum
    if default is not None:
        c["default"] = default
    if notes is not None:
        c["notes"] = notes
    return c


def build_model() -> None:
    repo_dir = Path.cwd()
    binary = repo_dir / "tools/loveer/server/bin/er-mcp"
    client = ErMcpClient(binary, repo_dir)

    try:
        # 1. Model metadata & PostgreSQL dialect
        client.call("set_dialect", {"dialect": "postgres"})
        client.call(
            "set_model_metadata",
            {
                "name": "mitre-knowledge-graph",
                "defaultDialect": "postgres",
                "schemas": ["public"],
            },
        )
        client.call(
            "propose_schema",
            {
                "summary": "Define public PostgreSQL schema exposed to NocoDB and analytical consumers",
                "schemaDef": {
                    "name": "public",
                    "boundary": "PostgreSQL 16 Knowledge Graph Database",
                    "version": "1.0.0",
                    "exposedVia": "NocoDB REST/UI + PostgreSQL SQL",
                    "notes": "Hybrid supertype/subtype knowledge graph uniting MITRE ATT&CK, D3FEND, EMB3D, OWASP ASVS, CWE, CAPEC, OpenCRE, NIST SP 800-53, STRIDE-LM, and paraphrased IEC 62443-3-3 & 62443-4-2.",
                },
            },
        )

        # 2. First-class PostgreSQL Enums
        enums = [
            (
                "framework_id",
                [
                    "mitre_attack",
                    "mitre_d3fend",
                    "mitre_emb3d",
                    "owasp_asvs",
                    "iec_62443_3_3",
                    "iec_62443_4_2",
                    "mitre_cwe",
                    "mitre_capec",
                    "owasp_opencre",
                    "nist_800_53",
                    "stride_lm",
                ],
                "Canonical framework identifiers across primary and bridge datasets",
            ),
            ("confidence_level", ["high", "medium", "inferred"], "Provenance confidence tier for knowledge-graph edges"),
            ("attack_domain", ["enterprise", "ics", "mobile"], "MITRE ATT&CK technology matrix domain"),
            ("d3fend_kind", ["defensive_tactic", "defensive_technique", "digital_artifact"], "MITRE D3FEND ontology entity kind"),
            ("emb3d_kind", ["embedded_property", "embedded_threat", "embedded_mitigation"], "MITRE EMB3D entity kind"),
            ("asvs_version", ["5.0.0", "4.0.3"], "OWASP ASVS specification version"),
            ("iec_standard_part", ["3-3", "4-2"], "IEC 62443 part identifier"),
            (
                "iec_component_type",
                ["system", "common", "software_application", "embedded_device", "host_device", "network_device"],
                "IEC 62443 target scope (system SR vs component CR/SAR/EDR/HDR/NDR)",
            ),
            ("stride_lm_code", ["S", "T", "R", "I", "D", "E", "LM"], "STRIDE-LM threat category code"),
        ]
        for ename, values, notes in enums:
            client.call(
                "propose_enum",
                {
                    "summary": f"Add enum {ename}",
                    "enum": {"schema": "public", "name": ename, "values": values, "notes": notes},
                },
            )

        # 3. Core Graph Backbone Tables
        tables: list[dict[str, Any]] = [
            {
                "id": "tbl_frameworks",
                "schema": "public",
                "name": "frameworks",
                "notes": "Registry of all 11 cybersecurity frameworks and taxonomies represented in the knowledge graph.",
                "columns": [
                    col("id", "string", pk=True, enum="framework_id", notes="Canonical framework key"),
                    col("name", "string", length=160, notes="Display name"),
                    col("version", "string", length=64, nullable=True, notes="Pinned upstream version"),
                    col("role", "string", length=64, notes="primary or bridge"),
                    col("license", "string", length=160, nullable=True),
                    col("repository_url", "string", length=512, nullable=True),
                    col("description", "text", nullable=True),
                ],
            },
            {
                "id": "tbl_graph_nodes",
                "schema": "public",
                "name": "graph_nodes",
                "notes": "Supertype node table holding every canonical entity across all 11 frameworks for unified graph traversal and NocoDB linking.",
                "columns": [
                    col("canonical_id", "string", length=255, pk=True, notes="Deterministic global ID, e.g. attack:enterprise:T1059.001"),
                    col("framework_id", "string", enum="framework_id", notes="Owning framework"),
                    col("entity_type", "string", length=64, notes="Normalized entity type"),
                    col("external_id", "string", length=128, notes="Official upstream identifier, e.g. T1059.001, D3-PSA, SR 1.1"),
                    col("name", "string", length=512, notes="Human-readable title"),
                    col("description", "text", nullable=True, notes="Description (paraphrased for IEC 62443)"),
                    col("version", "string", length=64, nullable=True),
                    col("domain", "string", length=64, nullable=True, notes="Sub-domain or standard version"),
                    col("is_deprecated", "bool", default="false"),
                    col("is_revoked", "bool", default="false"),
                    col("reference_url", "string", length=1024, nullable=True, notes="Direct URL to official authoritative source item"),
                    col("source_citation", "string", length=255, nullable=True, notes="Normative citation, e.g. IEC 62443-3-3:2019 Clause 5.3 (SR 1.1)"),
                    col("metadata_json", "json", nullable=True, notes="Raw framework-specific extension attributes"),
                ],
                "indexes": [
                    {"id": "idx_graph_nodes_framework", "name": "idx_graph_nodes_framework", "columns": ["framework_id"], "unique": False},
                    {"id": "idx_graph_nodes_type", "name": "idx_graph_nodes_type", "columns": ["entity_type"], "unique": False},
                    {"id": "idx_graph_nodes_ext_id", "name": "idx_graph_nodes_ext_id", "columns": ["external_id"], "unique": False},
                ],
            },
            {
                "id": "tbl_graph_edges",
                "schema": "public",
                "name": "graph_edges",
                "notes": "Directed, provenance-tagged relationships uniting threats, weaknesses, defenses, and compliance targets.",
                "columns": [
                    col("id", "bigint", pk=True, identity=True),
                    col("source_node_id", "string", length=255, notes="FK to graph_nodes.canonical_id"),
                    col("target_node_id", "string", length=255, notes="FK to graph_nodes.canonical_id"),
                    col("relationship_type", "string", length=64, notes="e.g. mitigates, defends_against, maps_to_compliance, maps_to_stride_lm"),
                    col("provenance", "string", length=64, notes="e.g. official_stix, official_ontology, opencre_api, ctid_mapping"),
                    col("confidence", "string", enum="confidence_level", default="'high'"),
                    col("source_dataset", "string", length=128),
                    col("metadata_json", "json", nullable=True),
                ],
                "indexes": [
                    {
                        "id": "uq_graph_edges_quad",
                        "name": "uq_graph_edges_quad",
                        "columns": ["source_node_id", "target_node_id", "relationship_type", "provenance"],
                        "unique": True,
                    },
                    {"id": "idx_graph_edges_source", "name": "idx_graph_edges_source", "columns": ["source_node_id"], "unique": False},
                    {"id": "idx_graph_edges_target", "name": "idx_graph_edges_target", "columns": ["target_node_id"], "unique": False},
                    {"id": "idx_graph_edges_rel_type", "name": "idx_graph_edges_rel_type", "columns": ["relationship_type"], "unique": False},
                ],
            },
            # 4. Typed 1:1 Domain Subtype Tables (NocoDB-friendly structured views per framework)
            {
                "id": "tbl_attack_entities",
                "schema": "public",
                "name": "attack_entities",
                "notes": "MITRE ATT&CK Enterprise, ICS, and Mobile specific attributes (1:1 with graph_nodes).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("attack_domain", "string", enum="attack_domain"),
                    col("stix_id", "string", length=128, nullable=True),
                    col("stix_type", "string", length=64, nullable=True),
                    col("platforms", "text", nullable=True, notes="Comma-separated platforms"),
                    col("tactics", "text", nullable=True, notes="Comma-separated kill chain phase shortnames"),
                    col("detection_guidance", "text", nullable=True),
                ],
                "indexes": [
                    {"id": "idx_attack_domain", "name": "idx_attack_domain", "columns": ["attack_domain"], "unique": False},
                ],
            },
            {
                "id": "tbl_d3fend_entities",
                "schema": "public",
                "name": "d3fend_entities",
                "notes": "MITRE D3FEND defensive tactics, defensive techniques, and digital artifacts (1:1 with graph_nodes).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("d3fend_kind", "string", enum="d3fend_kind"),
                    col("ontology_class", "string", length=255, nullable=True),
                ],
            },
            {
                "id": "tbl_emb3d_entities",
                "schema": "public",
                "name": "emb3d_entities",
                "notes": "MITRE EMB3D embedded device properties (PID), threats (TID), and tiered mitigations (MID).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("emb3d_kind", "string", enum="emb3d_kind"),
                    col("category", "string", length=64, nullable=True),
                    col("maturity_tier", "string", length=64, nullable=True, notes="foundational / intermediate / leading or threat maturity"),
                    col("is_subproperty", "bool", default="false"),
                ],
            },
            {
                "id": "tbl_asvs_requirements",
                "schema": "public",
                "name": "asvs_requirements",
                "notes": "OWASP ASVS v5.0.0 and v4.0.3 verification requirements with L1-L3 flags.",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("asvs_version", "string", enum="asvs_version"),
                    col("chapter_id", "string", length=16),
                    col("section_id", "string", length=32),
                    col("req_id", "string", length=32),
                    col("level_1", "bool", default="false"),
                    col("level_2", "bool", default="false"),
                    col("level_3", "bool", default="false"),
                    col("nist_800_63_ref", "string", length=128, nullable=True),
                ],
                "indexes": [
                    {"id": "idx_asvs_ver_chapter", "name": "idx_asvs_ver_chapter", "columns": ["asvs_version", "chapter_id"], "unique": False},
                ],
            },
            {
                "id": "tbl_iec62443_requirements",
                "schema": "public",
                "name": "iec62443_requirements",
                "notes": "Paraphrased IEC 62443-3-3 (System) and IEC 62443-4-2 (Component) FRs, requirements, enhancements, and SL1-SL4 vectors.",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("standard_part", "string", enum="iec_standard_part"),
                    col("fr_id", "string", length=16, notes="FR 1 .. FR 7"),
                    col("base_number", "string", length=16, nullable=True, notes="Shared requirement number e.g. 1.1, 3.14"),
                    col("clause", "string", length=32, nullable=True),
                    col("component_type", "string", enum="iec_component_type"),
                    col("is_enhancement", "bool", default="false"),
                    col("re_number", "smallint", nullable=True),
                    col("sl1_requirement", "string", length=128, nullable=True),
                    col("sl2_requirement", "string", length=128, nullable=True),
                    col("sl3_requirement", "string", length=128, nullable=True),
                    col("sl4_requirement", "string", length=128, nullable=True),
                    col("is_paraphrased", "bool", default="true"),
                ],
                "indexes": [
                    {"id": "idx_iec_part_fr", "name": "idx_iec_part_fr", "columns": ["standard_part", "fr_id"], "unique": False},
                    {"id": "idx_iec_base_num", "name": "idx_iec_base_num", "columns": ["base_number"], "unique": False},
                ],
            },
            {
                "id": "tbl_cwe_weaknesses",
                "schema": "public",
                "name": "cwe_weaknesses",
                "notes": "MITRE CWE weakness nodes acting as a bridge between EMB3D, ASVS, CAPEC, OpenCRE, and STRIDE-LM.",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("cwe_id", "string", length=32, unique=True),
                    col("abstraction", "string", length=64, nullable=True),
                    col("status", "string", length=64, nullable=True),
                    col("is_ics_ot_view_1358", "bool", default="false"),
                    col("consequence_scopes", "text", nullable=True, notes="Comma-separated CIA/Auth/Access scopes"),
                ],
            },
            {
                "id": "tbl_capec_patterns",
                "schema": "public",
                "name": "capec_patterns",
                "notes": "MITRE CAPEC attack patterns bridging CWE weaknesses and MITRE ATT&CK techniques.",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("capec_id", "string", length=32, unique=True),
                    col("abstraction", "string", length=64, nullable=True),
                    col("status", "string", length=64, nullable=True),
                    col("likelihood", "string", length=32, nullable=True),
                    col("typical_severity", "string", length=32, nullable=True),
                ],
            },
            {
                "id": "tbl_opencre_items",
                "schema": "public",
                "name": "opencre_items",
                "notes": "OWASP OpenCRE Common Requirement Enumeration hub nodes (CC0-1.0).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("cre_id", "string", length=64, unique=True),
                    col("tags", "text", nullable=True),
                ],
            },
            {
                "id": "tbl_nist80053_controls",
                "schema": "public",
                "name": "nist80053_controls",
                "notes": "NIST SP 800-53 Rev 5 control nodes bridging ATT&CK (CTID), OpenCRE, and IEC 62443 (NIST SP 800-82).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("control_id", "string", length=32, unique=True),
                    col("control_family", "string", length=64, nullable=True),
                    col("revision", "string", length=32, default="'Rev 5'"),
                ],
            },
            {
                "id": "tbl_stride_lm_categories",
                "schema": "public",
                "name": "stride_lm_categories",
                "notes": "The 7 STRIDE-LM threat modeling categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege, Lateral Movement).",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("stride_code", "string", enum="stride_lm_code", unique=True),
                    col("negated_property", "string", length=128),
                ],
            },
            {
                "id": "tbl_node_embeddings",
                "schema": "public",
                "name": "node_embeddings",
                "notes": "Transformer embedding metadata per graph node; pgvector column vector(384) and HNSW index are attached by sql/02_indexes_and_search.sql.",
                "columns": [
                    col("node_id", "string", length=255, pk=True),
                    col("model_name", "string", length=128, notes="e.g. BAAI/bge-small-en-v1.5"),
                    col("dimensions", "int", default="384"),
                    col("text_hash", "string", length=64, notes="SHA-256 of embedded text for incremental updates"),
                    col("updated_at", "timestamp", default="CURRENT_TIMESTAMP"),
                ],
            },
            {
                "id": "tbl_node_semantic_links",
                "schema": "public",
                "name": "node_semantic_links",
                "notes": "Precomputed top-K transformer similarity links (0.0000 to 1.0000) so NocoDB users can browse semantic relatedness without vector SQL.",
                "columns": [
                    col("id", "bigint", pk=True, identity=True),
                    col("source_node_id", "string", length=255),
                    col("target_node_id", "string", length=255),
                    col("relatedness_score", "decimal", notes="Cosine similarity clamped to [0.0000, 1.0000]"),
                    col("model_name", "string", length=128),
                    col("is_cross_framework", "bool", default="true"),
                ],
                "indexes": [
                    {
                        "id": "uq_semantic_links_pair",
                        "name": "uq_semantic_links_pair",
                        "columns": ["source_node_id", "target_node_id", "model_name"],
                        "unique": True,
                    },
                    {"id": "idx_semantic_links_score", "name": "idx_semantic_links_score", "columns": ["relatedness_score"], "unique": False},
                    {"id": "idx_semantic_links_src", "name": "idx_semantic_links_src", "columns": ["source_node_id"], "unique": False},
                ],
            },
        ]

        for tbl in tables:
            client.call("propose_table", {"summary": f"Add table {tbl['name']}", "table": tbl})

        # 5. Foreign-Key Relationships
        relationships = [
            ("rel_nodes_framework", "tbl_graph_nodes", ["framework_id"], "tbl_frameworks", ["id"], "N:1", "RESTRICT"),
            ("rel_edges_source", "tbl_graph_edges", ["source_node_id"], "tbl_graph_nodes", ["canonical_id"], "N:1", "CASCADE"),
            ("rel_edges_target", "tbl_graph_edges", ["target_node_id"], "tbl_graph_nodes", ["canonical_id"], "N:1", "CASCADE"),
            ("rel_attack_node", "tbl_attack_entities", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_d3fend_node", "tbl_d3fend_entities", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_emb3d_node", "tbl_emb3d_entities", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_asvs_node", "tbl_asvs_requirements", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_iec_node", "tbl_iec62443_requirements", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_cwe_node", "tbl_cwe_weaknesses", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_capec_node", "tbl_capec_patterns", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_opencre_node", "tbl_opencre_items", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_nist_node", "tbl_nist80053_controls", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_stride_node", "tbl_stride_lm_categories", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_embed_node", "tbl_node_embeddings", ["node_id"], "tbl_graph_nodes", ["canonical_id"], "1:1", "CASCADE"),
            ("rel_semlink_source", "tbl_node_semantic_links", ["source_node_id"], "tbl_graph_nodes", ["canonical_id"], "N:1", "CASCADE"),
            ("rel_semlink_target", "tbl_node_semantic_links", ["target_node_id"], "tbl_graph_nodes", ["canonical_id"], "N:1", "CASCADE"),
        ]
        for rid, frm, fcols, to, tcols, card, on_del in relationships:
            client.call(
                "propose_relationship",
                {
                    "summary": f"Add FK {frm} -> {to}",
                    "relationship": {
                        "id": rid,
                        "kind": "fk",
                        "name": rid,
                        "fromEntity": frm,
                        "fromColumns": fcols,
                        "toEntity": to,
                        "toColumns": tcols,
                        "cardinality": card,
                        "onDelete": on_del,
                        "onUpdate": "CASCADE",
                    },
                },
            )

        # 6. Analytical & NocoDB Views
        views = [
            {
                "id": "view_graph_edges_enriched",
                "schema": "public",
                "name": "v_graph_edges_enriched",
                "notes": "Human-readable edge explorer joining source and target node names, frameworks, and external IDs for NocoDB.",
                "columns": [
                    {"name": "edge_id", "type": "bigint"},
                    {"name": "source_framework", "type": "string"},
                    {"name": "source_external_id", "type": "string"},
                    {"name": "source_name", "type": "string"},
                    {"name": "relationship_type", "type": "string"},
                    {"name": "target_framework", "type": "string"},
                    {"name": "target_external_id", "type": "string"},
                    {"name": "target_name", "type": "string"},
                    {"name": "provenance", "type": "string"},
                    {"name": "confidence", "type": "string"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT e.id AS edge_id, s.framework_id::text AS source_framework, "
                        "s.external_id AS source_external_id, s.name AS source_name, "
                        "e.relationship_type, t.framework_id::text AS target_framework, "
                        "t.external_id AS target_external_id, t.name AS target_name, "
                        "e.provenance, e.confidence::text AS confidence "
                        "FROM public.graph_edges e "
                        "JOIN public.graph_nodes s ON s.canonical_id = e.source_node_id "
                        "JOIN public.graph_nodes t ON t.canonical_id = e.target_node_id;"
                    )
                },
            },
            {
                "id": "view_attack_defenses",
                "schema": "public",
                "name": "v_attack_defenses",
                "notes": "Maps MITRE ATT&CK techniques to D3FEND defenses, ATT&CK mitigations, NIST 800-53 controls, and IEC 62443 SRs.",
                "columns": [
                    {"name": "attack_domain", "type": "string"},
                    {"name": "attack_id", "type": "string"},
                    {"name": "attack_name", "type": "string"},
                    {"name": "defense_framework", "type": "string"},
                    {"name": "defense_id", "type": "string"},
                    {"name": "defense_name", "type": "string"},
                    {"name": "relationship_type", "type": "string"},
                    {"name": "provenance", "type": "string"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT t.domain AS attack_domain, t.external_id AS attack_id, t.name AS attack_name, "
                        "s.framework_id::text AS defense_framework, s.external_id AS defense_id, s.name AS defense_name, "
                        "e.relationship_type, e.provenance "
                        "FROM public.graph_edges e "
                        "JOIN public.graph_nodes s ON s.canonical_id = e.source_node_id "
                        "JOIN public.graph_nodes t ON t.canonical_id = e.target_node_id "
                        "WHERE t.framework_id = 'mitre_attack' "
                        "AND t.entity_type IN ('technique', 'sub_technique') "
                        "AND e.relationship_type IN ('defends_against', 'mitigates');"
                    )
                },
            },
            {
                "id": "view_stride_lm_threat_matrix",
                "schema": "public",
                "name": "v_stride_lm_threat_matrix",
                "notes": "Unified STRIDE-LM view showing all mapped ATT&CK, EMB3D, CWE, ASVS, and IEC 62443 entities per threat category.",
                "columns": [
                    {"name": "stride_code", "type": "string"},
                    {"name": "stride_name", "type": "string"},
                    {"name": "entity_framework", "type": "string"},
                    {"name": "entity_type", "type": "string"},
                    {"name": "external_id", "type": "string"},
                    {"name": "entity_name", "type": "string"},
                    {"name": "provenance", "type": "string"},
                    {"name": "confidence", "type": "string"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT st.external_id AS stride_code, st.name AS stride_name, "
                        "src.framework_id::text AS entity_framework, src.entity_type, "
                        "src.external_id, src.name AS entity_name, e.provenance, e.confidence::text AS confidence "
                        "FROM public.graph_edges e "
                        "JOIN public.graph_nodes src ON src.canonical_id = e.source_node_id "
                        "JOIN public.graph_nodes st ON st.canonical_id = e.target_node_id "
                        "WHERE e.relationship_type = 'maps_to_stride_lm' AND st.framework_id = 'stride_lm';"
                    )
                },
            },
            {
                "id": "view_iec62443_traceability",
                "schema": "public",
                "name": "v_iec62443_traceability",
                "notes": "Compliance traceability connecting IEC 62443-3-3 & 4-2 requirements to EMB3D mitigations, ATT&CK ICS techniques, NIST 800-53 controls, and STRIDE-LM.",
                "columns": [
                    {"name": "standard_part", "type": "string"},
                    {"name": "fr_id", "type": "string"},
                    {"name": "iec_id", "type": "string"},
                    {"name": "iec_title", "type": "string"},
                    {"name": "related_framework", "type": "string"},
                    {"name": "related_id", "type": "string"},
                    {"name": "related_name", "type": "string"},
                    {"name": "relationship_type", "type": "string"},
                    {"name": "provenance", "type": "string"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT r.standard_part::text AS standard_part, r.fr_id, n.external_id AS iec_id, n.name AS iec_title, "
                        "other.framework_id::text AS related_framework, other.external_id AS related_id, "
                        "other.name AS related_name, e.relationship_type, e.provenance "
                        "FROM public.iec62443_requirements r "
                        "JOIN public.graph_nodes n ON n.canonical_id = r.node_id "
                        "JOIN public.graph_edges e ON (e.source_node_id = n.canonical_id OR e.target_node_id = n.canonical_id) "
                        "JOIN public.graph_nodes other ON other.canonical_id = CASE "
                        "  WHEN e.source_node_id = n.canonical_id THEN e.target_node_id ELSE e.source_node_id END "
                        "WHERE other.framework_id NOT IN ('iec_62443_3_3', 'iec_62443_4_2');"
                    )
                },
            },
            {
                "id": "view_asvs_version_crosswalk",
                "schema": "public",
                "name": "v_asvs_version_crosswalk",
                "notes": "Cross-version traceability linking OWASP ASVS v5.0.0 requirements to v4.0.3 predecessors and linked CWE / OpenCRE nodes.",
                "columns": [
                    {"name": "asvs_5_id", "type": "string"},
                    {"name": "asvs_5_chapter", "type": "string"},
                    {"name": "asvs_5_description", "type": "text"},
                    {"name": "asvs_4_id", "type": "string"},
                    {"name": "asvs_4_description", "type": "text"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT n5.external_id AS asvs_5_id, r5.chapter_id AS asvs_5_chapter, "
                        "n5.description AS asvs_5_description, n4.external_id AS asvs_4_id, "
                        "n4.description AS asvs_4_description "
                        "FROM public.asvs_requirements r5 "
                        "JOIN public.graph_nodes n5 ON n5.canonical_id = r5.node_id "
                        "LEFT JOIN public.graph_edges e ON e.source_node_id = n5.canonical_id AND e.relationship_type = 'supersedes_version' "
                        "LEFT JOIN public.graph_nodes n4 ON n4.canonical_id = e.target_node_id "
                        "WHERE r5.asvs_version = '5.0.0';"
                    )
                },
            },
            {
                "id": "view_semantic_relatedness",
                "schema": "public",
                "name": "v_semantic_relatedness",
                "notes": "Human-readable view of transformer-derived semantic relatedness scores (0.00 to 1.00) across frameworks for NocoDB.",
                "columns": [
                    {"name": "source_framework", "type": "string"},
                    {"name": "source_external_id", "type": "string"},
                    {"name": "source_name", "type": "string"},
                    {"name": "target_framework", "type": "string"},
                    {"name": "target_external_id", "type": "string"},
                    {"name": "target_name", "type": "string"},
                    {"name": "relatedness_score", "type": "decimal"},
                    {"name": "is_cross_framework", "type": "bool"},
                    {"name": "model_name", "type": "string"},
                ],
                "sql": {
                    "postgres": (
                        "SELECT s.framework_id::text AS source_framework, s.external_id AS source_external_id, "
                        "s.name AS source_name, t.framework_id::text AS target_framework, "
                        "t.external_id AS target_external_id, t.name AS target_name, "
                        "l.relatedness_score, l.is_cross_framework, l.model_name "
                        "FROM public.node_semantic_links l "
                        "JOIN public.graph_nodes s ON s.canonical_id = l.source_node_id "
                        "JOIN public.graph_nodes t ON t.canonical_id = l.target_node_id "
                        "ORDER BY l.relatedness_score DESC;"
                    )
                },
            },
        ]
        for v in views:
            client.call("propose_view", {"summary": f"Add view {v['name']}", "view": v})

        # 7. External Systems
        ext_systems = [
            {
                "id": "ext_mitre_feeds",
                "name": "MITRE STIX & Ontology Feeds",
                "kind": "upstream_data_source",
                "protocol": "HTTPS / STIX 2.1 / JSON-LD / XML",
                "baseUrl": "https://github.com/mitre-attack/attack-stix-data",
                "authType": "none",
                "endpoints": [
                    {"method": "GET", "path": "/enterprise-attack-20.1.json", "direction": "inbound", "targetEntity": "tbl_attack_entities"},
                    {"method": "GET", "path": "/ontologies/d3fend/1.6.0/d3fend-full-mappings.json", "direction": "inbound", "targetEntity": "tbl_d3fend_entities"},
                    {"method": "GET", "path": "/assets/emb3d-stix-2.1.json", "direction": "inbound", "targetEntity": "tbl_emb3d_entities"},
                ],
            },
            {
                "id": "ext_owasp_opencre",
                "name": "OWASP ASVS & OpenCRE API",
                "kind": "upstream_data_source",
                "protocol": "HTTPS / REST JSON",
                "baseUrl": "https://www.opencre.org/rest/v1",
                "authType": "none",
                "endpoints": [
                    {"method": "GET", "path": "/standard/ASVS", "direction": "inbound", "targetEntity": "tbl_opencre_items"},
                    {"method": "GET", "path": "/standard/CWE", "direction": "inbound", "targetEntity": "tbl_cwe_weaknesses"},
                ],
            },
            {
                "id": "ext_nocodb",
                "name": "NocoDB Exploration Service",
                "kind": "ui_and_api_consumer",
                "protocol": "PostgreSQL / REST",
                "baseUrl": "http://nocodb:8080",
                "authType": "bearer_token",
                "endpoints": [
                    {"method": "GET", "path": "/api/v2/tables/graph_nodes/records", "direction": "outbound", "targetEntity": "tbl_graph_nodes"},
                    {"method": "GET", "path": "/api/v2/tables/v_iec62443_traceability/records", "direction": "outbound", "targetEntity": "view_iec62443_traceability"},
                ],
            },
        ]
        for ext in ext_systems:
            client.call("propose_external_system", {"summary": f"Add external system {ext['name']}", "externalSystem": ext})

        # 8. Accept all changesets atomically into model/model.json
        acc = client.call("accept_all_changesets", {})
        print("ACCEPT:", acc[:300])

        # 9. Validate model semantics
        val = client.call("validate_model", {})
        print("VALIDATE:", val)

        # 10. Export PostgreSQL DDL, DBML, PlantUML + OpenAPI & Python DTOs
        for fmt in ("postgres", "dbml", "plantuml"):
            exp = client.call("export_model", {"format": fmt, "write": True})
            print(f"EXPORT {fmt}:", exp[:200])

        for target in ("openapi", "python"):
            gen = client.call("generate_code", {"target": target})
            print(f"GENERATE {target}:", gen[:200])

    finally:
        client.close()


if __name__ == "__main__":
    build_model()
