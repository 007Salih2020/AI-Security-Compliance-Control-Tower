"""TraceShield AI integration.

Brings the SBOM → STRIDE Threat Model → Quantitative Risk → Compliance
pipeline from the standalone `traceshield-ai` project into the AI Control
Tower as a 'Supply Chain Risk' sidebar tab.

Design notes
------------
- Deterministic-only: no LLM calls, no Monte Carlo. Expected-value math
  using PERT modes — close enough for a dashboard demo, no numpy dependency.
- Self-contained: ships its own minimal Pydantic models, STRIDE rules,
  and STRIDE→CRA/ISO mapping tables.
- Mock-first: sample SBOM (CycloneDX 1.4) and architecture YAML live in
  ``data/traceshield/`` so the page renders meaningful data on first load.
"""

from .models import (
    ArchitectureMetadata,
    ComplianceMapping,
    ComplianceReport,
    CRARequirement,
    ISO27001Control,
    Mitigation,
    PipelineResult,
    RiskLevel,
    RiskReport,
    RiskScenario,
    SBOMComponent,
    SBOMSummary,
    StrideCategory,
    Threat,
    ThreatModel,
    VulnerabilityRef,
)
from .pipeline import TraceShieldAssessment, run_demo_assessment

__all__ = [
    "ArchitectureMetadata",
    "ComplianceMapping",
    "ComplianceReport",
    "CRARequirement",
    "ISO27001Control",
    "Mitigation",
    "PipelineResult",
    "RiskLevel",
    "RiskReport",
    "RiskScenario",
    "SBOMComponent",
    "SBOMSummary",
    "StrideCategory",
    "Threat",
    "ThreatModel",
    "TraceShieldAssessment",
    "VulnerabilityRef",
    "run_demo_assessment",
]
