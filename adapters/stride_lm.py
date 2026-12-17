"""STRIDE-LM taxonomy and deterministic cross-framework mapping engine."""

from __future__ import annotations

from typing import Any

from adapters.models import AdapterResult, NormalizedEdge, NormalizedEntity

STRIDE_LM_CATEGORIES: list[dict[str, Any]] = [
    {
        "code": "S",
        "name": "Spoofing",
        "negated_property": "Authentication",
        "description": "Impersonating a human user, process, device, or network identity to gain unauthorized access or trust.",
    },
    {
        "code": "T",
        "name": "Tampering",
        "negated_property": "Integrity",
        "description": "Unauthorized modification of data in transit, data at rest, firmware, software, or control logic.",
    },
    {
        "code": "R",
        "name": "Repudiation",
        "negated_property": "Non-Repudiation & Accountability",
        "description": "Denying performed actions or evading auditability by disabling, forging, or erasing telemetry and logs.",
    },
    {
        "code": "I",
        "name": "Information Disclosure",
        "negated_property": "Confidentiality",
        "description": "Exposing sensitive operational, cryptographic, configuration, or business data to unauthorized actors.",
    },
    {
        "code": "D",
        "name": "Denial of Service",
        "negated_property": "Availability",
        "description": "Degrading, exhausting, or disrupting system availability, control loops, or essential safety functions.",
    },
    {
        "code": "E",
        "name": "Elevation of Privilege",
        "negated_property": "Authorization",
        "description": "Gaining capabilities, execution rights, or administrative control beyond intended authorization boundaries.",
    },
    {
        "code": "LM",
        "name": "Lateral Movement",
        "negated_property": "Segmentation & Containment",
        "description": "Pivoting across hosts, zones, conduits, or trust boundaries after initial compromise to expand control.",
    },
]

# Deterministic ATT&CK tactic shortname -> STRIDE-LM codes
ATTACK_TACTIC_TO_STRIDE_LM: dict[str, list[str]] = {
    "reconnaissance": ["I"],
    "resource-development": ["S"],
    "initial-access": ["S", "E"],
    "execution": ["T", "E"],
    "persistence": ["T", "E"],
    "privilege-escalation": ["E"],
    "defense-evasion": ["R", "T"],
    "evasion": ["R", "T"],
    "credential-access": ["S", "I"],
    "discovery": ["I"],
    "lateral-movement": ["LM"],
    "collection": ["I"],
    "command-and-control": ["LM", "T"],
    "exfiltration": ["I"],
    "impact": ["D", "T"],
    "inhibit-response-function": ["D", "R"],
    "impair-process-control": ["T", "D"],
    "network-effects": ["T", "I", "D"],
    "remote-service-effects": ["T", "D"],
}

# Deterministic CWE Common_Consequences Scope -> STRIDE-LM codes
CWE_SCOPE_TO_STRIDE_LM: dict[str, list[str]] = {
    "Confidentiality": ["I"],
    "Integrity": ["T"],
    "Availability": ["D"],
    "Access Control": ["E"],
    "Authorization": ["E"],
    "Authentication": ["S"],
    "Accountability": ["R"],
    "Non-Repudiation": ["R"],
}

# Deterministic IEC 62443 Foundational Requirement -> STRIDE-LM codes
IEC_FR_TO_STRIDE_LM: dict[str, list[str]] = {
    "FR 1": ["S"],
    "FR 2": ["E", "R"],
    "FR 3": ["T"],
    "FR 4": ["I"],
    "FR 5": ["LM", "I"],
    "FR 6": ["R"],
    "FR 7": ["D"],
}


def build_stride_lm(
    all_entities: dict[str, NormalizedEntity],
    all_edges: list[NormalizedEdge],
) -> AdapterResult:
    """Create the 7 STRIDE-LM taxonomy nodes and map ATT&CK, CWE, EMB3D, ASVS, and IEC 62443 entities to them."""
    entities: list[NormalizedEntity] = []
    edges: list[NormalizedEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()

    for cat in STRIDE_LM_CATEGORIES:
        code = cat["code"]
        entities.append(
            NormalizedEntity(
                canonical_id=f"stride-lm:{code}",
                framework="stride_lm",
                entity_type="stride_category",
                external_id=code,
                name=cat["name"],
                description=cat["description"],
                version="1.0",
                metadata={"negated_property": cat["negated_property"]},
            )
        )

    def _add_edge(src: str, code: str, provenance: str, confidence: str = "medium", meta: dict[str, Any] | None = None) -> None:
        tgt = f"stride-lm:{code}"
        key = (src, tgt, "maps_to_stride_lm")
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            NormalizedEdge(
                source_id=src,
                target_id=tgt,
                relationship_type="maps_to_stride_lm",
                provenance=provenance,
                confidence=confidence,  # type: ignore[arg-type]
                source_dataset="stride_lm_rules",
                metadata=meta or {},
            )
        )

    # Track CWE -> STRIDE-LM codes for downstream propagation to EMB3D & ASVS
    cwe_stride: dict[str, set[str]] = {}

    for cid, ent in all_entities.items():
        # 1. MITRE ATT&CK Tactics & Techniques
        if ent.framework == "mitre_attack":
            if ent.entity_type == "tactic":
                sn = str(ent.metadata.get("x_mitre_shortname", "")).lower()
                for code in ATTACK_TACTIC_TO_STRIDE_LM.get(sn, []):
                    _add_edge(cid, code, "deterministic_tactic_rule", confidence="high", meta={"tactic": sn})
            elif ent.entity_type in ("technique", "sub_technique"):
                for sn in ent.metadata.get("tactics", []):
                    for code in ATTACK_TACTIC_TO_STRIDE_LM.get(str(sn).lower(), []):
                        _add_edge(cid, code, "deterministic_tactic_rule", confidence="medium", meta={"via_tactic": sn})

        # 2. MITRE CWE via Common_Consequences scopes
        elif ent.framework == "mitre_cwe":
            codes: set[str] = set()
            for scope in ent.metadata.get("consequence_scopes", []):
                codes.update(CWE_SCOPE_TO_STRIDE_LM.get(scope, []))
            if codes:
                cwe_stride[cid] = codes
                for code in sorted(codes):
                    _add_edge(cid, code, "cwe_consequence_rule", confidence="high")

        # 3. IEC 62443-3-3 & 62443-4-2 via Foundational Requirement (FR 1..7)
        elif ent.framework in ("iec_62443_3_3", "iec_62443_4_2"):
            fr_id = ent.external_id if ent.entity_type == "iec_fr" else str(ent.metadata.get("fr_id", ""))
            for code in IEC_FR_TO_STRIDE_LM.get(fr_id, []):
                _add_edge(cid, code, "iec_fr_rule", confidence="high", meta={"fr_id": fr_id})

    # 4. Propagate CWE -> STRIDE-LM to EMB3D Threats and OWASP ASVS Requirements
    for edge in all_edges:
        if edge.target_id in cwe_stride and edge.relationship_type in ("exploits_weakness", "mitigates_weakness"):
            src_ent = all_entities.get(edge.source_id)
            if src_ent and src_ent.framework in ("mitre_emb3d", "owasp_asvs"):
                for code in sorted(cwe_stride[edge.target_id]):
                    _add_edge(
                        edge.source_id,
                        code,
                        "cwe_consequence_propagated",
                        confidence="inferred",
                        meta={"via_cwe": edge.target_id},
                    )

    return AdapterResult(
        dataset="stride_lm",
        entities=entities,
        edges=edges,
        stats={
            "stride_categories": len(entities),
            "edge_count": len(edges),
        },
    )
