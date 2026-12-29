"""Pydantic models for the embedded ai-soc2-evidence-collector engine.

Mirrors the upstream project's models exactly so a `report_*.json` from
the standalone `soc2-ado scan` CLI can be loaded directly through
`ScanReport.model_validate(...)`.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(str, Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIAL = "partial"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class SOC2Criterion(BaseModel):
    id: str
    category: str
    description: str
    points_of_focus: list[str] = Field(default_factory=list)


class AIAnalysis(BaseModel):
    risk_headline: str
    business_risk_summary: str
    technical_explanation: str
    remediation_steps: list[str]
    auditor_narrative: str
    likelihood: str
    impact: str
    priority: str


class Finding(BaseModel):
    id: str
    scanner: str
    control_ids: list[str]
    status: FindingStatus
    severity: Severity
    resource_type: str
    resource_name: str
    project: str
    evidence: dict[str, Any]
    remediation: str
    ai_analysis: AIAnalysis | None = None
    created_at: datetime = Field(default_factory=datetime.utcnow)


class ControlSummary(BaseModel):
    control_id: str
    status: FindingStatus
    finding_count: int
    compliant_count: int
    non_compliant_count: int
    partial_count: int


class ScanReport(BaseModel):
    report_id: str
    org: str
    projects: list[str]
    audit_period: str
    scan_started_at: datetime
    scan_completed_at: datetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    control_summaries: list[ControlSummary] = Field(default_factory=list)
    overall_readiness_score: float = 0.0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    top_remediation_priorities: list[str] = Field(default_factory=list)
    scanner_errors: list[str] = Field(default_factory=list)
