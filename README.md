# MitreKnowledgeGraph

A unified, PostgreSQL-backed cybersecurity knowledge graph combining **MITRE ATT&CK** (Enterprise, ICS, Mobile), **MITRE D3FEND**, **MITRE EMB3D**, and **OWASP ASVS**, mapped to **STRIDE-LM** threat categories and **IEC 62443** (`62443-3-3` & `62443-4-2`) compliance targets — designed for threat modeling, risk management, and interactive exploration via **NocoDB**.

## Project Roadmap

1. **Round 1 — Source Discovery & Manifest** *(Completed)*
   - Locate and verify canonical machine-readable datasets and cross-framework bridges.
   - Establish `.gitignore` protections for licensed IEC 62443 PDFs.
   - See [docs/sources.md](docs/sources.md) and [sources/manifest.yaml](sources/manifest.yaml).
2. **Round 2 — Data Adapters & Normalization** *(Next)*
   - Build reproducible adapters to fetch, parse, resolve revocations, paraphrase licensed IEC 62443 requirements, and emit normalized intermediate datasets.
3. **Round 3 — ER & Graph Schema Modeling (`LoveER` / `er-mcp`)**
   - Use `er-mcp` to design, validate, and export the PostgreSQL relational/graph schema.
4. **Round 4 — PostgreSQL & NocoDB Deployment**
   - Load the normalized knowledge graph into PostgreSQL and expose it through NocoDB for analysts and downstream risk/threat-modeling systems.

## Licensing & Copyright Notice

- Project code and original mappings in this repository are licensed under the **MIT License** ([LICENSE](LICENSE)).
- Upstream open datasets (MITRE ATT&CK, D3FEND, EMB3D, CWE, CAPEC, CTID Mappings Explorer, OWASP ASVS, OWASP OpenCRE) retain their respective upstream licenses and attribution notices (see [sources/manifest.yaml](sources/manifest.yaml)).
- **IEC 62443-3-3 & IEC 62443-4-2**: Official IEC standards are copyrighted. Licensed source PDFs are strictly excluded via `.gitignore` and are never committed. Only official requirement identifiers, titles, security-level mappings, and freshly paraphrased requirement descriptions are included in derived outputs.
