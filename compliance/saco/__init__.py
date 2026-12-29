"""SACO (Sentinel AI Compliance Orchestrator) integration.

Brings the deterministic compliance assessment engine from the standalone
SACO project into the AI Control Tower as a regulatory-frameworks module.
Covers ISO 27001, ISO 42001, HITRUST, NIST 800-53, NIST AI RMF, and
EU AI Act (Regulation 2024/1689).

Design notes
------------
- Deterministic-only: this module never asks an LLM to score controls.
- Mock-first: the default seed data lives in ``data/saco/seed/`` so the
  dashboard runs immediately without Sentinel or any cloud credentials.
- Self-contained: no async or Azure SDK requirements; the original SACO
  project keeps those for live mode but the Control Tower integration
  only needs the synchronous mock pipeline.
"""

from .eu_ai_act_classifier import (
    EuAiActRiskClass,
    RISK_CLASS_LABELS,
    RISK_CLASS_ICONS,
    classify as classify_eu_ai_act_risk,
)
from .models import (
    AssessmentResult,
    ControlDefinition,
    Framework,
    GapFinding,
    GapType,
    MaturityBand,
    ReadinessScore,
    RiskLevel,
)
from .orchestrator import SacoAssessment

__all__ = [
    "AssessmentResult",
    "ControlDefinition",
    "EuAiActRiskClass",
    "Framework",
    "GapFinding",
    "GapType",
    "MaturityBand",
    "ReadinessScore",
    "RISK_CLASS_ICONS",
    "RISK_CLASS_LABELS",
    "RiskLevel",
    "SacoAssessment",
    "classify_eu_ai_act_risk",
]
