# MitreKnowledgeGraph

A unified, PostgreSQL-backed cybersecurity knowledge graph combining **MITRE ATT&CK** (Enterprise, ICS, Mobile), **MITRE D3FEND**, **MITRE EMB3D**, and **OWASP ASVS** (`v5.0.0` & `v4.0.3`), bridged through **CWE**, **CAPEC**, **OWASP OpenCRE**, and **NIST SP 800-53 Rev 5**, and mapped to **STRIDE-LM** threat categories and **IEC 62443** (`62443-3-3` & `62443-4-2`) compliance targets — ready for risk management, threat modeling, SQL analytics, semantic vector search (`pgvector`), and **NocoDB**.

---

## Quickstart (Docker Compose: PostgreSQL 16 + pgvector + NocoDB)

```bash
# 1. Copy environment template (customize passwords/secrets for in-house deployment)
cp .env.example .env

# 2. Start PostgreSQL 16 (with pgvector + auto-applied LoveER schema & indexes) and NocoDB
docker compose up -d postgres nocodb

# 3. Fetch upstream datasets, normalize, and bulk-load ~6,828 nodes & ~51,811 edges
docker compose --profile load run --rm loader
```

### Connecting NocoDB to the Knowledge Graph
1. Open NocoDB at `http://localhost:8080` (or your `NC_PUBLIC_URL`) and create your admin account.
2. Click **Create Base → Connect to External Database → PostgreSQL**:
   - **Host**: `postgres` (inside Docker network)
   - **Port**: `5432`
   - **User / Password / Database**: `mitrekg` / `mitrekg` / `mitre_kg` (from `.env`)
3. Browse the **15 relational/graph tables** and **6 pre-built analytical views** (`v_graph_edges_enriched`, `v_attack_defenses`, `v_stride_lm_threat_matrix`, `v_iec62443_traceability`, `v_asvs_version_crosswalk`, `v_semantic_relatedness`).

---

## Search & Semantic Relatedness (`0.00` – `1.00`)

### 1. Instant Full-Text & Fuzzy Search (Built-In)
`sql/02_indexes_and_search.sql` builds a stored `tsvector` GIN index + `pg_trgm` trigram indexes on `graph_nodes`:
```sql
SELECT * FROM public.search_knowledge_graph('bootloader authentication', 15);
```

### 2. Transformer Vector Search via `pgvector` (Optional)
Enable local CPU embeddings (`BAAI/bge-small-en-v1.5`, 384-dim) or point to an internal Ollama / OpenAI-compatible `/v1/embeddings` endpoint:
```bash
# Local CPU transformer (set INSTALL_EMBEDDINGS=true in .env first)
docker compose --profile load run --rm loader python scripts/compute_embeddings.py

# Or via an internal Ollama / OpenAI-compatible endpoint
EMBEDDING_API_URL=http://ollama:11434/v1/embeddings \
EMBEDDING_MODEL=nomic-embed-text \
docker compose --profile load run --rm loader python scripts/compute_embeddings.py
```
Query live relatedness scores clamped to **`[0.0000, 1.0000]`**:
```sql
SELECT * FROM public.find_similar_nodes('emb3d:TID-101', 10, 0.65, true);
```
Precomputed top-$K$ cross-framework neighbors are also stored in `node_semantic_links` and exposed via `v_semantic_relatedness` for direct NocoDB browsing.

---

## Authoritative Source Traceability

Every record in `graph_nodes` carries both:
- `source_citation` — Normative citation (e.g., `MITRE ATT&CK v20.1 (ENTERPRISE) T1059.001`, `IEC 62443-3-3:2019 Clause 5.3 (SR 1.1)`, `OWASP ASVS v5.0.0 V1.1.1`).
- `reference_url` — Direct link to the authoritative upstream item (MITRE ATT&CK, D3FEND, EMB3D, CWE, CAPEC, OpenCRE, NIST CPRT, OWASP ASVS, or IEC Webstore).

---

## Project Architecture & Rounds Completed

1. **Round 1 — Source Discovery**: [docs/sources.md](docs/sources.md), [sources/manifest.yaml](sources/manifest.yaml).
2. **Round 2 — Python 3.12 Adapters**: [adapters/](adapters/) (`python -m adapters.pipeline`), paraphrased IEC 62443 catalogs in [sources/paraphrased/](sources/paraphrased/).
3. **Round 3 — LoveER (`er-mcp`) Schema Model**: [model/model.json](model/model.json), [model/exports/postgres.sql](model/exports/postgres.sql), [model/exports/schema.dbml](model/exports/schema.dbml), [model/exports/diagram.puml](model/exports/diagram.puml).
4. **Round 4 — PostgreSQL + pgvector + NocoDB Deployment**: [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), [sql/02_indexes_and_search.sql](sql/02_indexes_and_search.sql), [scripts/load_postgres.py](scripts/load_postgres.py), [scripts/compute_embeddings.py](scripts/compute_embeddings.py).

## Licensing & Copyright Notice

- Project code and original mappings are licensed under the **MIT License** ([LICENSE](LICENSE)).
- Upstream open datasets retain their respective upstream licenses and attribution notices (see [sources/manifest.yaml](sources/manifest.yaml)).
- **IEC 62443-3-3 & IEC 62443-4-2**: Licensed source PDFs are strictly gitignored and never committed. Only official identifiers, titles, SL1–SL4 capability vectors, and freshly paraphrased descriptions are included.
