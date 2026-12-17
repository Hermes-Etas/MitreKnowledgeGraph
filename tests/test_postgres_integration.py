"""End-to-end PostgreSQL 16 + pgvector integration tests for MitreKnowledgeGraph."""

from __future__ import annotations

import os
import psycopg
import pytest

DSN = os.environ.get("DATABASE_URL", "postgresql://mitrekg:mitrekg@localhost:5432/mitre_kg")


def _get_conn() -> psycopg.Connection:
    try:
        return psycopg.connect(DSN, connect_timeout=3)
    except Exception as exc:
        pytest.skip(f"PostgreSQL not reachable at {DSN}: {exc}")


def test_core_and_subtype_row_counts() -> None:
    with _get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM public.frameworks;")
        assert cur.fetchone()[0] == 11

        cur.execute("SELECT COUNT(*) FROM public.graph_nodes;")
        assert cur.fetchone()[0] >= 6800

        cur.execute("SELECT COUNT(*) FROM public.graph_edges;")
        assert cur.fetchone()[0] >= 51000

        for tbl, min_rows in [
            ("attack_entities", 2500),
            ("d3fend_entities", 500),
            ("emb3d_entities", 200),
            ("asvs_requirements", 600),
            ("iec62443_requirements", 240),
            ("cwe_weaknesses", 900),
            ("capec_patterns", 600),
            ("opencre_items", 300),
            ("nist80053_controls", 140),
            ("stride_lm_categories", 7),
        ]:
            cur.execute(f"SELECT COUNT(*) FROM public.{tbl};")
            cnt = cur.fetchone()[0]
            assert cnt >= min_rows, f"{tbl} expected >= {min_rows}, got {cnt}"


def test_authoritative_source_citations_complete() -> None:
    with _get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM public.graph_nodes WHERE source_citation IS NULL OR source_citation = '';")
        assert cur.fetchone()[0] == 0

        cur.execute("SELECT COUNT(*) FROM public.graph_nodes WHERE reference_url IS NULL OR reference_url = '';")
        assert cur.fetchone()[0] == 0


def test_all_analytical_views_queryable() -> None:
    with _get_conn() as conn, conn.cursor() as cur:
        for view_name, min_rows in [
            ("v_graph_edges_enriched", 50000),
            ("v_attack_defenses", 5000),
            ("v_stride_lm_threat_matrix", 4000),
            ("v_iec62443_traceability", 500),
            ("v_asvs_version_crosswalk", 300),
        ]:
            cur.execute(f"SELECT COUNT(*) FROM public.{view_name};")
            cnt = cur.fetchone()[0]
            assert cnt >= min_rows, f"View {view_name} expected >= {min_rows}, got {cnt}"


def test_full_text_search_function() -> None:
    with _get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT canonical_id, framework_id, external_id, rank FROM public.search_knowledge_graph('bootloader authentication', 10);")
        rows = cur.fetchall()
        assert len(rows) >= 3
        assert any(r[1] in ("mitre_emb3d", "iec_62443_4_2") for r in rows)


def test_pgvector_cosine_relatedness_range() -> None:
    """Verify pgvector extension, HNSW index, and find_similar_nodes() returning [0.0000, 1.0000]."""
    with _get_conn() as conn, conn.cursor() as cur:
        # Insert two deterministic 384-d unit vectors across two different frameworks to test cosine relatedness
        v1 = [1.0] + [0.0] * 383
        v2 = [0.8, 0.6] + [0.0] * 382
        lit1 = "[" + ",".join(str(x) for x in v1) + "]"
        lit2 = "[" + ",".join(str(x) for x in v2) + "]"

        cur.execute(
            """
            INSERT INTO public.node_embeddings (node_id, model_name, dimensions, text_hash, embedding)
            VALUES
                ('emb3d:MID-001', 'test-smoke', 384, 'h1', %s::vector),
                ('iec62443-4-2:EDR-3.14', 'test-smoke', 384, 'h2', %s::vector)
            ON CONFLICT (node_id) DO UPDATE SET embedding = EXCLUDED.embedding;
            """,
            (lit1, lit2),
        )
        cur.execute("SELECT canonical_id, relatedness_score FROM public.find_similar_nodes('emb3d:MID-001', 5, 0.50, true);")
        rows = cur.fetchall()
        assert len(rows) >= 1
        cid, score = rows[0]
        assert cid == "iec62443-4-2:EDR-3.14"
        assert 0.79 <= float(score) <= 0.81
        # Clean up synthetic test vectors
        cur.execute("DELETE FROM public.node_embeddings WHERE model_name = 'test-smoke';")
        conn.commit()
