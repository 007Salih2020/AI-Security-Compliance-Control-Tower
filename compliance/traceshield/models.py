"""Pydantic models for the embedded TraceShield AI engine.

Mirrors the originals from the standalone traceshield-ai project but trims
LLM-related fields and anything not used by the dashboard.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class StrideCategory(str, Enum):
    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


class CRARequirement(str, Enum):
    """EU Cyber Resilience Act Annex I — Essential cybersecurity requirements."""

    SECURE_BY_DEFAULT = "Annex I §1(1) — Secure by default"
    SUPPLY_CHAIN = "Annex I §1(2) — Supply chain security"
    ACCESS_CONTROL = "Annex I §1(3) — Access control"
    DATA_MINIMISATION = "Annex I §1(4) — Data minimisation"
    ENCRYPTION = "Annex I §1(5) — Encryption"
    AUDIT_LOGGING = "Annex I §1(6) — Audit logging"
    VULNERABILITY_HANDLING = "Annex I §2(1) — Vulnerability handling"
    SECURITY_UPDATES = "Annex I §2(2) — Security updates"
    INCIDENT_REPORTING = "Annex I §2(3) — Incident reporting"


class ISO27001Control(str, Enum):
    """ISO/IEC 27001:2022 Annex A controls used by the mapper."""

    A_5_1 = "A.5.1 — Policies for information security"
    A_5_19 = "A.5.19 — Information security in supplier relationships"
    A_5_23 = "A.5.23 — Information security for use of cloud services"
    A_6_8 = "A.6.8 — Information security event reporting"
    A_8_8 = "A.8.8 — Management of technical vulnerabilities"
    A_8_9 = "A.8.9 — Configuration management"
    A_8_20 = "A.8.20 — Networks security"
    A_8_24 = "A.8.24 — Use of cryptography"
    A_8_25 = "A.8.25 — Secure development life cycle"
    A_8_26 = "A.8.26 — Application security requirements"
    A_8_28 = "A.8.28 — Secure coding"
    A_8_29 = "A.8.29 — Security testing in development and acceptance"
    A_8_30 = "A.8.30 — Outsourced development"
    A_12_4 = "A.12.4 — Logging and monitoring"


# --------------------------------------------------------------------------- #
# SBOM models                                                                  #
# --------------------------------------------------------------------------- #


class VulnerabilityRef(BaseModel):
    id: str
    source: str = "OSV"
    severity: RiskLevel = RiskLevel.MEDIUM
    cvss_score: Optional[float] = None
    description: str = ""
    fixed_in: Optional[str] = None


class SBOMComponent(BaseModel):
    bom_ref: str = Field(default_factory=lambda: str(uuid4()))
    name: str
    version: str = "unknown"
    purl: Optional[str] = None
    package_type: str = "library"
    licenses: list[str] = Field(default_factory=list)
    vulnerabilities: list[VulnerabilityRef] = Field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.INFO
    risk_reasons: list[str] = Field(default_factory=list)
    category: str = "library"


class SBOMSummary(BaseModel):
    source_file: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    total_components: int = 0
    high_risk_count: int = 0
    critical_count: int = 0
    components: list[SBOMComponent] = Field(default_factory=list)
    top_risks: list[SBOMComponent] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Threat model                                                                 #
# --------------------------------------------------------------------------- #


class Mitigation(BaseModel):
    id: str = Field(default_factory=lambda: f"MIT-{uuid4().hex[:6].upper()}")
    description: str
    priority: RiskLevel = RiskLevel.MEDIUM
    effort: str = "Medium"


class Threat(BaseModel):
    id: str = Field(default_factory=lambda: f"THR-{uuid4().hex[:6].upper()}")
    stride_category: StrideCategory
    title: str
    description: str
    affected_component: str
    affected_component_ref: Optional[str] = None
    likelihood: int = Field(ge=1, le=5, default=3)
    impact: int = Field(ge=1, le=5, default=3)
    risk_score: float = 0.0
    mitigations: list[Mitigation] = Field(default_factory=list)


class ThreatModel(BaseModel):
    id: str = Field(default_factory=lambda: f"TM-{uuid4().hex[:8].upper()}")
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    system_description: str = ""
    threats: list[Threat] = Field(default_factory=list)
    total_threats: int = 0
    high_risk_threats: int = 0


# --------------------------------------------------------------------------- #
# Risk engine                                                                  #
# --------------------------------------------------------------------------- #


class RiskScenario(BaseModel):
    threat_id: str
    threat_title: str
    affected_component: str
    stride_category: StrideCategory
    likelihood: int
    impact: int
    annual_frequency: float  # mode of PERT distribution
    loss_per_event: float    # mode of PERT distribution
    mean_ale: float          # annualised loss expectancy
    ale_p90: float           # 90th-percentile estimate (max × max as upper bound)


class RiskReport(BaseModel):
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    total_scenarios: int = 0
    total_mean_ale: float = 0.0
    total_ale_p90: float = 0.0
    scenarios: list[RiskScenario] = Field(default_factory=list)
    top_scenarios: list[RiskScenario] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Compliance                                                                   #
# --------------------------------------------------------------------------- #


class ComplianceMapping(BaseModel):
    component: str
    threat_id: str
    threat_title: str
    stride_category: StrideCategory
    risk_level: RiskLevel
    mean_ale: float
    cra_requirements: list[CRARequirement] = Field(default_factory=list)
    iso_controls: list[ISO27001Control] = Field(default_factory=list)
    gap_description: str = ""
    remediation: str = ""


class ComplianceReport(BaseModel):
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    total_mappings: int = 0
    cra_coverage: dict[str, int] = Field(default_factory=dict)
    iso_coverage: dict[str, int] = Field(default_factory=dict)
    mappings: list[ComplianceMapping] = Field(default_factory=list)
    overall_posture: RiskLevel = RiskLevel.MEDIUM


# --------------------------------------------------------------------------- #
# Architecture metadata                                                        #
# --------------------------------------------------------------------------- #


class ArchitectureMetadata(BaseModel):
    project_name: str = "Unknown Project"
    description: str = ""
    tech_stack: list[str] = Field(default_factory=list)
    data_flows: list[dict[str, Any]] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
    external_dependencies: list[str] = Field(default_factory=list)
    deployment_environment: str = "cloud"
    internet_facing: bool = True
    handles_pii: bool = False
    handles_financial_data: bool = False


# --------------------------------------------------------------------------- #
# Pipeline                                                                     #
# --------------------------------------------------------------------------- #


class PipelineResult(BaseModel):
    run_id: str = Field(default_factory=lambda: f"RUN-{uuid4().hex[:8].upper()}")
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    architecture: Optional[ArchitectureMetadata] = None
    sbom_summary: Optional[SBOMSummary] = None
    threat_model: Optional[ThreatModel] = None
    risk_report: Optional[RiskReport] = None
    compliance_report: Optional[ComplianceReport] = None
    errors: list[str] = Field(default_factory=list)
