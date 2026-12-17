# Round 1: Knowledge Graph Data Sources & Mapping Strategy

This document catalogs the verified, machine-readable upstream datasets and cross-framework bridges selected to construct the unified **MITRE ATT&CK + D3FEND + EMB3D + OWASP ASVS + STRIDE-LM + IEC 62443** knowledge graph.

---

## 1. End-to-End Graph Connectivity Map

Rather than storing isolated catalogs, the knowledge graph uses official machine-readable bridge taxonomies (**CWE**, **CAPEC**, **OpenCRE**, **NIST SP 800-53 Rev 5**) plus **MITRE EMB3D's native IEC 62443-4-2 mappings** and **D3FEND's native ATT&CK mappings** to connect every layer from threat modeling to compliance.

```mermaid
flowchart LR
    STRIDE["STRIDE-LM\n(7 Threat Categories)"]
    ATTACK["MITRE ATT&CK v20.1\n(Enterprise, ICS, Mobile)"]
    D3FEND["MITRE D3FEND v1.6.0\n(Defenses & Digital Artifacts)"]
    EMB3D["MITRE EMB3D\n(PID, TID, MID)"]
    CWE["MITRE CWE v4.20\n(Weaknesses & Consequences)"]
    CAPEC["MITRE CAPEC v3.9\n(Attack Patterns)"]
    OPENCRE["OWASP OpenCRE\n(Common Requirements)"]
    ASVS["OWASP ASVS v5.0.0\n(345 Verification Reqs)"]
    NIST["NIST SP 800-53 Rev 5\n(Bridge Controls)"]
    IEC42["IEC 62443-4-2:2019\n(Component Reqs — Paraphrased)"]
    IEC33["IEC 62443-3-3:2019\n(System Reqs — Paraphrased)"]

    STRIDE -- "Tactic/Technique rules\n+ SecOpsTM ref" --> ATTACK
    STRIDE -- "Common_Consequences\n(C/I/A/Auth/Acct)" --> CWE
    D3FEND -- "Native\nd3fend-full-mappings.json" --> ATTACK
    CAPEC -- "Native\nTaxonomy_Mappings" --> ATTACK
    CWE -- "Native\nRelated_Attack_Patterns" --> CAPEC
    EMB3D -- "Native\nx_mitre_emb3d_threat_CWEs" --> CWE
    EMB3D -- "Native\nx_mitre_emb3d_mitigation_IEC_62443_mappings" --> IEC42
    IEC42 -- "Shared FR 1-7 &\nCR <-> SR numbering" --> IEC33
    ASVS -- "Native OpenCRE &\nv5.0.be_cwe_mapping" --> OPENCRE
    OPENCRE -- "Native CWE/CAPEC links" --> CWE
    OPENCRE -- "Native NIST links" --> NIST
    ATTACK -- "CTID Mappings Explorer\n(Apache-2.0)" --> NIST
    NIST -- "NIST SP 800-82 Rev 3\ncrosswalk" --> IEC33
```

---

## 2. Primary Datasets

### 2.1 MITRE ATT&CK (Enterprise, ICS, Mobile)
- **Canonical Repository**: [`mitre-attack/attack-stix-data`](https://github.com/mitre-attack/attack-stix-data)
- **Verified Latest Release**: `v20.1` (published `2026-11-05`)
- **Format**: STIX 2.1 JSON (`enterprise-attack-20.1.json`, `ics-attack-20.1.json`, `mobile-attack-20.1.json`, plus `index.json`).
- **License**: Apache-2.0 / MITRE ATT&CK Terms of Use.
- **Why this source**: Official MITRE source of truth (supersedes legacy STIX 2.0 `mitre/cti` for ATT&CK). Includes all three domains, `x-mitre-asset` objects for ICS, data sources/components, mitigations, and `revoked-by` lifecycle edges.

### 2.2 MITRE D3FEND
- **Canonical Repository**: [`d3fend/d3fend-ontology`](https://github.com/d3fend/d3fend-ontology)
- **Verified Latest Version**: `v1.6.0` (actively maintained through Dec 2026)
- **Format**: Pre-built ontology & mapping artifacts at `https://d3fend.mitre.org/ontologies/d3fend/1.6.0/`:
  - `d3fend.json` (JSON-LD) / `d3fend.ttl` (Turtle) — full defensive taxonomy & Digital Artifact ontology.
  - `d3fend-full-mappings.json` / `d3fend-full-mappings.csv` — explicit and ontology-inferred mappings between D3FEND defensive techniques, Digital Artifacts, and MITRE ATT&CK offensive techniques (Enterprise & ICS).
- **License**: MIT License.
- **Adapter Caveat (Round 2)**: Per upstream issue `d3fend/d3fend-ontology#709`, D3FEND `1.6.0` still references ~19 ATT&CK techniques revoked in ATT&CK `v19.0`/`v20.0`. The Round 2 adapter should automatically resolve `revoked-by` edges from ATT&CK STIX data and record provenance.

### 2.3 MITRE EMB3D
- **Canonical Repository**: [`mitre/emb3d`](https://github.com/mitre/emb3d)
- **Verified Latest Snapshot**: `assets/emb3d-stix-2.1.json` (updated `2026-12-07`, 783 KB) + `_data/*.json`.
- **Format**: STIX 2.1 JSON (`573` objects: `81` Threats `TID-*`, `89` Mitigations `MID-*`, `59` Device Properties `PID-*`, `343` relationships).
- **License**: MITRE EMB3D Terms of Use.
- **High-Value Native Fields**:
  - Threats (`vulnerability`): `x_mitre_emb3d_threat_CWEs`, `x_mitre_emb3d_threat_CVEs`, `x_mitre_emb3d_threat_category`, `x_mitre_emb3d_threat_maturity`.
  - Mitigations (`course-of-action`): **`x_mitre_emb3d_mitigation_IEC_62443_mappings`** (direct official mappings to IEC 62443-4-2 `CR`/`EDR`/`HDR`/`NDR`/`SAR` & `RE(n)`!), `x_mitre_emb3d_mitigation_maturity` (`foundational` / `intermediate` / `leading`).

### 2.4 OWASP ASVS
- **Canonical Repository**: [`OWASP/ASVS`](https://github.com/OWASP/ASVS)
- **Verified Latest Release**: **`v5.0.0`** (released `2025-05-30`, `345` requirements across `17` chapters, Levels 1–3).
- **Format**: Official machine-readable exports in `5.0/docs_en/`:
  - `OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json` (clean flat array with `chapter_id`, `section_id`, `req_id`, `req_description`, `L`).
  - `OWASP_Application_Security_Verification_Standard_5.0.0_en.json` (hierarchical) and `.csv` / `.cdx.json`.
- **License**: CC-BY-SA-4.0.
- **Mapping Note**: ASVS `v5.0.0` removed inline CWE and NIST 800-63 columns in favor of **OWASP OpenCRE**. Additionally, `5.0/mappings/` provides `v5.0.be_cwe_mapping.json` + `mapping_v5.0.be_to_v5.0.0.yml` + `mapping_v4.0.3_to_v5.0.0.yml`, enabling deterministic CWE cross-linking alongside OpenCRE.

### 2.5 IEC 62443-3-3:2019 & IEC 62443-4-2:2019
- **Source**: Personally licensed local PDFs (`DS_EN_IEC_62443-3-3_2019_Unprotected.pdf` and `DS_EN_IEC_62443-4-2_2019_Unprotected.pdf`), **strictly excluded from git via `.gitignore`**.
- **Licensing & Paraphrasing Strategy**:
  - Retain exact normative **identifiers** (`FR 1`–`FR 7`, `SR x.y`, `CR x.y`, `EDR`/`HDR`/`NDR`/`SAR x.y`, `RE(n)`), official **titles**, **component types** (Embedded, Host, Network, Software Application), and **Security Level (`SL 1`–`SL 4`)** capability matrices.
  - **Paraphrase** all requirement descriptions and rationales so no copyrighted IEC prose is ever stored in the repository or database.
  - Link `62443-4-2` component requirements to `62443-3-3` system requirements via their shared Foundational Requirements (`FR 1`–`FR 7`) and matching requirement numbers.

---

## 3. Bridge & Crosswalk Datasets

| Bridge Dataset | Canonical Source | Format | License | Graph Role |
| :--- | :--- | :--- | :--- | :--- |
| **MITRE CWE** (`v4.20`) | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` | XML | MITRE ToU | Links EMB3D Threats, ASVS, and CAPEC; `<Common_Consequences>` drives deterministic STRIDE mapping; View-1358 groups ICS/OT weaknesses. |
| **MITRE CAPEC** (`v3.9`) | [`mitre/cti`](https://github.com/mitre/cti/tree/master/capec/2.1) & `capec.mitre.org` | STIX 2.1 JSON / XML | MITRE ToU | Official MITRE bridge between **CWE ↔ CAPEC ↔ ATT&CK** via `Taxonomy_Mappings`. |
| **OWASP OpenCRE** | [`OWASP/OpenCRE`](https://github.com/OWASP/OpenCRE) & `opencre.org/rest/v1/` | REST JSON / YAML | **CC0-1.0** | Bridges **ASVS 5.0 ↔ CRE ↔ CWE ↔ CAPEC ↔ NIST SP 800-53 ↔ ISO 27001**. |
| **MITRE CTID Mappings Explorer** | [`center-for-threat-informed-defense/mappings-explorer`](https://github.com/center-for-threat-informed-defense/mappings-explorer) | JSON / YAML / CSV / STIX | **Apache-2.0** | Official **MITRE ATT&CK ↔ NIST SP 800-53 Rev 5** control mappings (plus CIS, CSA CCM, KEV). |
| **STRIDE-LM Taxonomy & Rules** | In-repo curated + [`ellipse2v/SecOpsTM`](https://github.com/ellipse2v/SecOpsTM) (`Apache-2.0`) & [`izar/pytm`](https://github.com/izar/pytm) (`MIT`) | YAML / JSON | MIT / Apache-2.0 | Maps ATT&CK Tactics/Techniques, CWE Consequences, EMB3D Threats, and ASVS to the 7 STRIDE-LM categories (`S, T, R, I, D, E, LM`). |
| **IEC 62443 Crosswalks** | EMB3D native (`62443-4-2`) + NIST SP 800-82 Rev 3 (`800-53 ↔ 62443-3-3`) + [`dawuds/OT-Security`](https://github.com/dawuds/OT-Security) (validation ref) | STIX / JSON | Mixed (open) | Connects ATT&CK (Enterprise + ICS) and EMB3D countermeasures to IEC 62443-3-3 and 62443-4-2 compliance targets. |

---

## 4. Key Architectural Decisions to Confirm Before Round 2

1. **OWASP ASVS Version**: Target **ASVS `5.0.0`** as primary (latest release, 345 reqs) with OpenCRE + `v5.0.be_cwe_mapping.json` for CWE linkage, or also ingest `4.0.3` for legacy compatibility? *(Recommended: `5.0.0` primary, store `4.0.3` IDs as an optional cross-reference field from `mapping_v5.0.0_to_v4.0.3.yml`.)*
2. **Bridge Entities in the Graph**: Should **CWE**, **CAPEC**, **OpenCRE**, and **NIST SP 800-53 Rev 5** be persisted as first-class nodes in PostgreSQL (making multi-hop traversal & provenance transparent in NocoDB), or only used transiently during ETL? *(Recommended: persist them as first-class nodes with explicit `mapping_source` and `confidence` attributes on edges — critical for risk management auditability.)*
3. **STRIDE-LM Mapping Provenance**: Since STRIDE-LM has no single official STIX feed, every STRIDE-LM edge should carry a `provenance` tag (`deterministic_tactic`, `cwe_consequence`, `curated_override`, `community_ref`) so analysts can filter or override mappings cleanly.
