"""Optional transformer embedding & semantic relatedness (0.00-1.00) generator for pgvector + NocoDB.

Supports:
  1. Local CPU ONNX transformer via `fastembed` (default: BAAI/bge-small-en-v1.5, 384 dims)
  2. External OpenAI-compatible / Ollama `/v1/embeddings` API (`--api-url`)
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
from typing import Iterable

import psycopg
import requests

log = logging.getLogger(__name__)

DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"


def _embed_fastembed(texts: list[str], model_name: str) -> list[list[float]]:
    from fastembed import TextEmbedding  # type: ignore[import-not-found]

    model = TextEmbedding(model_name=model_name)
    return [vec.tolist() for vec in model.embed(texts)]


def _embed_openai_compatible(texts: list[str], api_url: str, model_name: str, api_key: str | None) -> list[list[float]]:
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    vectors: list[list[float]] = []
    batch_size = 64
    for i in range(0, len(texts), batch_size):
        batch = texts[i : i + batch_size]
        resp = requests.post(
            api_url,
            headers=headers,
            json={"model": model_name, "input": batch},
            timeout=120,
        )
        resp.raise_for_status()
        data = resp.json()["data"]
        vectors.extend([item["embedding"] for item in data])
    return vectors


def _vec_literal(vec: Iterable[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"


def compute_and_store_embeddings(
    dsn: str,
    model_name: str = DEFAULT_MODEL,
    api_url: str | None = None,
    api_key: str | None = None,
    top_k: int = 5,
    min_score: float = 0.72,
    cross_framework_only: bool = True,
) -> dict[str, int]:
    """Generate embeddings for graph_nodes, store in node_embeddings, and materialize top-K node_semantic_links."""
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT n.canonical_id, n.framework_id::text, n.external_id, n.name, coalesce(n.description, ''),
                       e.text_hash
                FROM public.graph_nodes n
                LEFT JOIN public.node_embeddings e ON e.node_id = n.canonical_id
                WHERE n.is_deprecated = FALSE AND n.is_revoked = FALSE
                ORDER BY n.canonical_id
                """
            )
            rows = cur.fetchall()

        to_embed: list[tuple[str, str, str]] = []
        for cid, fw, ext_id, name, desc, existing_hash in rows:
            doc = f"[{fw}] {ext_id}: {name}. {desc[:1200]}".strip()
            thash = hashlib.sha256(f"{model_name}:{doc}".encode("utf-8")).hexdigest()
            if existing_hash != thash:
                to_embed.append((cid, thash, doc))

        log.info("Nodes needing embeddings: %d / %d (model=%s)", len(to_embed), len(rows), model_name)
        if to_embed:
            texts = [t[2] for t in to_embed]
            if api_url:
                vectors = _embed_openai_compatible(texts, api_url, model_name, api_key)
            else:
                vectors = _embed_fastembed(texts, model_name)

            dims = len(vectors[0]) if vectors else 384
            with conn.cursor() as cur:
                for (cid, thash, _), vec in zip(to_embed, vectors):
                    cur.execute(
                        """
                        INSERT INTO public.node_embeddings (node_id, model_name, dimensions, text_hash, embedding, updated_at)
                        VALUES (%s, %s, %s, %s, %s::vector, CURRENT_TIMESTAMP)
                        ON CONFLICT (node_id) DO UPDATE SET
                            model_name = EXCLUDED.model_name,
                            dimensions = EXCLUDED.dimensions,
                            text_hash = EXCLUDED.text_hash,
                            embedding = EXCLUDED.embedding,
                            updated_at = CURRENT_TIMESTAMP
                        """,
                        (cid, model_name, dims, thash, _vec_literal(vec)),
                    )
            conn.commit()

        # Materialize top-K semantic links (0.0000 - 1.0000) into node_semantic_links for NocoDB
        log.info("Materializing top-%d semantic links (min_score=%.2f) ...", top_k, min_score)
        with conn.cursor() as cur:
            cur.execute("DELETE FROM public.node_semantic_links WHERE model_name = %s;", (model_name,))
            cur.execute(
                """
                INSERT INTO public.node_semantic_links (
                    source_node_id, target_node_id, relatedness_score, model_name, is_cross_framework
                )
                SELECT
                    s.node_id,
                    sim.canonical_id,
                    sim.relatedness_score,
                    %s,
                    (sn.framework_id <> tn.framework_id)
                FROM public.node_embeddings s
                JOIN public.graph_nodes sn ON sn.canonical_id = s.node_id
                CROSS JOIN LATERAL public.find_similar_nodes(s.node_id, %s, %s, %s) sim
                JOIN public.graph_nodes tn ON tn.canonical_id = sim.canonical_id
                WHERE s.embedding IS NOT NULL
                ON CONFLICT (source_node_id, target_node_id, model_name) DO NOTHING;
                """,
                (model_name, top_k, min_score, cross_framework_only),
            )
            link_count = cur.rowcount
            cur.execute("ANALYZE public.node_embeddings, public.node_semantic_links;")
        conn.commit()
        log.info("Stored %d embeddings and materialized %d semantic links.", len(to_embed), link_count)
        return {"embedded_nodes": len(to_embed), "semantic_links": link_count}


def main() -> None:
    parser = argparse.ArgumentParser(description="Compute pgvector transformer embeddings and 0.00-1.00 semantic links")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", "postgresql://mitrekg:mitrekg@localhost:5432/mitre_kg"))
    parser.add_argument("--model", default=os.environ.get("EMBEDDING_MODEL", DEFAULT_MODEL))
    parser.add_argument("--api-url", default=os.environ.get("EMBEDDING_API_URL"))
    parser.add_argument("--api-key", default=os.environ.get("EMBEDDING_API_KEY"))
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--min-score", type=float, default=0.72)
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    compute_and_store_embeddings(
        dsn=args.dsn,
        model_name=args.model,
        api_url=args.api_url,
        api_key=args.api_key,
        top_k=args.top_k,
        min_score=args.min_score,
    )


if __name__ == "__main__":
    main()
