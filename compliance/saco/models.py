"""Pydantic models for the embedded SACO compliance engine.

These mirror the originals from the standalone SACO project but are kept
small and self-contained so the Control Tower does not depend on the
SACO source tree at runtime.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class MaturityBand(str, Enum):
    NOT_READY = "not_ready"
    PARTIAL = "partial"
    MOSTLY_READY = "mostly_ready"
    AUDIT_READY = "audit_ready"


class GapType(str, Enum):
    MISSING_LOG = "missing_log"
    STALE_INGESTION = "stale_ingestion"
    HEALTH_FAILURE = "health_failure"
    NO_INCIDENTS = "no_incidents"
    RETENTION_ISSUE = "retention_issue"
    POLICY_MISSING = "policy_missing"
    POLICY_STALE = "policy_stale"
    # EU AI Act specific
    HIGH_RISK_NO_ASSESSMENT = "high_risk_no_assessment"
    MISSING_HUMAN_OVERSIGHT = "missing_human_oversight"
    MISSING_TRANSPARENCY = "missing_transparency"
    MISSING_TECHNICAL_DOC = "missing_technical_doc"


class Framework(str, Enum):
    ISO27001 = "ISO27001"
    ISO42001 = "ISO42001"
    HITRUST = "HITRUST"
    NIST = "NIST"
    NIST_AI_RMF = "NIST_AI_RMF"
    EU_AI_ACT = "EU_AI_ACT"


class GapFinding(BaseModel):
    control_id: str
    framework: Framework
    gap_type: GapType
    description: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    risk: RiskLevel
    remediation: str
    detected_at: datetime = Field(default_factory=utc_now)


class ReadinessScore(BaseModel):
    control_id: str
    framework: Framework
    title: str
    score: int = Field(ge=0, le=100)
    maturity: MaturityBand
    components: Dict[str, int]
    confidence: int = Field(ge=0, le=100)
    explanation: str
    finding_ids: List[str] = Field(default_factory=list)


class ControlDefinition(BaseModel):
    control_id: str
    framework: Framework
    title: str
    family: str
    description: str
    primary_objective: str
    evidence_sources: List[str] = Field(default_factory=list)
    relevant_gap_types: List[GapType] = Field(default_factory=list)
    monitored_tables: List[str] = Field(default_factory=list)
    policy_artifact_required: bool = False
    scoring_weight: int = 100
    # EU AI Act fields (optional)
    article_reference: str | None = None
    risk_class: str | None = None  # "prohibited" | "high_risk" | "limited_risk" | "minimal_risk"


class AssessmentResult(BaseModel):
    """A single SACO assessment run."""

    run_id: str
    framework: Framework
    timestamp: datetime = Field(default_factory=utc_now)
    overall_score: float
    maturity: MaturityBand
    scores: List[ReadinessScore]
    gaps: List[GapFinding]
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @property
    def critical_gap_count(self) -> int:
        return sum(1 for g in self.gaps if g.risk in {RiskLevel.CRITICAL, RiskLevel.HIGH})

    @property
    def control_count(self) -> int:
        return len(self.scores)
