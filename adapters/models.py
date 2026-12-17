"""Normalized entity and relationship models for the MitreKnowledgeGraph ETL pipeline."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


FrameworkId = Literal[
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
]

ConfidenceLevel = Literal["high", "medium", "inferred"]


class NormalizedEntity(BaseModel):
    """Canonical node representation shared across all framework adapters."""

    canonical_id: str = Field(..., description="Globally unique deterministic ID, e.g. attack:enterprise:T1059.001")
    framework: FrameworkId
    entity_type: str = Field(..., description="Normalized type, e.g. technique, mitigation, requirement, weakness")
    external_id: str = Field(..., description="Official framework identifier, e.g. T1059.001, D3-PSA, SR 1.1")
    name: str
    description: str = ""
    version: str | None = None
    domain: str | None = None
    deprecated: bool = False
    revoked: bool = False
    url: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedEdge(BaseModel):
    """Canonical directed relationship between two NormalizedEntity nodes."""

    source_id: str
    target_id: str
    relationship_type: str
    provenance: str
    confidence: ConfidenceLevel = "high"
    source_dataset: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AdapterResult(BaseModel):
    """Output bundle returned by each framework adapter."""

    dataset: str
    entities: list[NormalizedEntity] = Field(default_factory=list)
    edges: list[NormalizedEdge] = Field(default_factory=list)
    stats: dict[str, Any] = Field(default_factory=dict)
