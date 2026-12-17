-- ============================================================================
-- MitreKnowledgeGraph — Read-Optimized Indexes, Full-Text Search & pgvector
-- Applied immediately after model/exports/postgres.sql.
-- Safe to re-run idempotently.
-- ============================================================================

-- 1. Extensions
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS vector;

-- 2. Read-Optimized Composite & Covering Indexes (Mostly-Static Knowledge Graph)
CREATE INDEX IF NOT EXISTS idx_graph_nodes_fw_type
    ON public.graph_nodes (framework_id, entity_type);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_fw_domain
    ON public.graph_nodes (framework_id, domain);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_active
    ON public.graph_nodes (framework_id, external_id)
    WHERE is_deprecated = FALSE AND is_revoked = FALSE;

CREATE INDEX IF NOT EXISTS idx_graph_nodes_metadata_gin
    ON public.graph_nodes USING GIN (metadata_json);

-- Bidirectional graph traversal covering indexes on graph_edges
CREATE INDEX IF NOT EXISTS idx_graph_edges_out_traversal
    ON public.graph_edges (source_node_id, relationship_type, target_node_id);

CREATE INDEX IF NOT EXISTS idx_graph_edges_in_traversal
    ON public.graph_edges (target_node_id, relationship_type, source_node_id);

CREATE INDEX IF NOT EXISTS idx_graph_edges_rel_prov
    ON public.graph_edges (relationship_type, provenance, confidence);

-- Subtype table filter indexes for NocoDB grids
CREATE INDEX IF NOT EXISTS idx_emb3d_kind_maturity
    ON public.emb3d_entities (emb3d_kind, maturity_tier);

CREATE INDEX IF NOT EXISTS idx_d3fend_kind
    ON public.d3fend_entities (d3fend_kind);

CREATE INDEX IF NOT EXISTS idx_asvs_levels
    ON public.asvs_requirements (asvs_version, level_1, level_2, level_3);

CREATE INDEX IF NOT EXISTS idx_iec_component_type
    ON public.iec62443_requirements (standard_part, component_type, is_enhancement);

CREATE INDEX IF NOT EXISTS idx_cwe_ics_ot
    ON public.cwe_weaknesses (is_ics_ot_view_1358)
    WHERE is_ics_ot_view_1358 = TRUE;

-- 3. Native PostgreSQL Full-Text Search (tsvector) + Trigram Fuzzy Search
ALTER TABLE public.graph_nodes
    ADD COLUMN IF NOT EXISTS search_tsv tsvector
    GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(external_id, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(name, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(source_citation, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(description, '')), 'C')
    ) STORED;

CREATE INDEX IF NOT EXISTS idx_graph_nodes_search_tsv
    ON public.graph_nodes USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_name_trgm
    ON public.graph_nodes USING GIN (name gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_graph_nodes_ext_id_trgm
    ON public.graph_nodes USING GIN (external_id gin_trgm_ops);

-- 4. pgvector Transformer Embedding Column & HNSW Cosine Similarity Index
ALTER TABLE public.node_embeddings
    ADD COLUMN IF NOT EXISTS embedding vector(384);

CREATE INDEX IF NOT EXISTS idx_node_embeddings_hnsw_cosine
    ON public.node_embeddings USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- 5. Helper SQL Function: Full-Text Knowledge Graph Search
CREATE OR REPLACE FUNCTION public.search_knowledge_graph(
    query_text TEXT,
    max_results INT DEFAULT 25
)
RETURNS TABLE (
    canonical_id VARCHAR,
    framework_id TEXT,
    entity_type VARCHAR,
    external_id VARCHAR,
    name VARCHAR,
    source_citation VARCHAR,
    reference_url VARCHAR,
    rank REAL
)
LANGUAGE SQL STABLE AS $$
    SELECT
        n.canonical_id,
        n.framework_id::text,
        n.entity_type,
        n.external_id,
        n.name,
        n.source_citation,
        n.reference_url,
        ts_rank_cd(n.search_tsv, websearch_to_tsquery('english', query_text)) AS rank
    FROM public.graph_nodes n
    WHERE n.search_tsv @@ websearch_to_tsquery('english', query_text)
       OR n.external_id ILIKE '%' || query_text || '%'
    ORDER BY rank DESC, n.external_id ASC
    LIMIT max_results;
$$;

-- 6. Helper SQL Function: Semantic Relatedness Search (0.0000 to 1.0000) via pgvector
CREATE OR REPLACE FUNCTION public.find_similar_nodes(
    target_canonical_id VARCHAR,
    max_results INT DEFAULT 15,
    min_score NUMERIC DEFAULT 0.60,
    cross_framework_only BOOLEAN DEFAULT TRUE
)
RETURNS TABLE (
    canonical_id VARCHAR,
    framework_id TEXT,
    entity_type VARCHAR,
    external_id VARCHAR,
    name VARCHAR,
    source_citation VARCHAR,
    reference_url VARCHAR,
    relatedness_score NUMERIC(5,4)
)
LANGUAGE SQL STABLE AS $$
    WITH src AS (
        SELECT e.embedding, n.framework_id
        FROM public.node_embeddings e
        JOIN public.graph_nodes n ON n.canonical_id = e.node_id
        WHERE e.node_id = target_canonical_id
          AND e.embedding IS NOT NULL
    )
    SELECT
        n.canonical_id,
        n.framework_id::text,
        n.entity_type,
        n.external_id,
        n.name,
        n.source_citation,
        n.reference_url,
        ROUND(
            GREATEST(0.0, LEAST(1.0, 1.0 - (e.embedding <=> src.embedding)))::numeric,
            4
        ) AS relatedness_score
    FROM public.node_embeddings e
    JOIN public.graph_nodes n ON n.canonical_id = e.node_id
    CROSS JOIN src
    WHERE e.node_id <> target_canonical_id
      AND e.embedding IS NOT NULL
      AND (NOT cross_framework_only OR n.framework_id <> src.framework_id)
      AND (1.0 - (e.embedding <=> src.embedding)) >= min_score
    ORDER BY e.embedding <=> src.embedding ASC
    LIMIT max_results;
$$;
