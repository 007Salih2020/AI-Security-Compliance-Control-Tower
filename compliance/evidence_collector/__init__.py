"""ai-soc2-evidence-collector integration.

Brings the SOC 2 evidence-collection engine from the standalone
`ai-soc2-evidence-collector` (a.k.a. AI-Evidence-Collector) project into
the AI Control Tower as a 'SOC 2 Evidence' sidebar tab.

Design notes
------------
- Mock-first: the embedded mock scanner produces realistic Azure DevOps
  findings against all four scanners (branch policies, pipeline security,
  permissions, audit log) so the page renders meaningful data on first
  load. No Azure DevOps PAT required.
- Compatible: the data shape matches the upstream project's `ScanReport`
  exactly, so a real `report_*.json` produced by `soc2-ado scan` can be
  uploaded and rendered by the same view.
- Deterministic: scoring and control aggregation are pure Python — no
  LLM calls in this view. AI enrichment from the standalone tool, when
  present in the uploaded report, is rendered through but never produced
  here.
"""

from .models import (
    AIAnalysis,
    ControlSummary,
    Finding,
    FindingStatus,
    ScanReport,
    Severity,
    SOC2Criterion,
)
from .pipeline import EvidenceCollectorAssessment, run_demo_assessment
from .soc2_mapper import (
    compute_control_summaries,
    compute_readiness_score,
    compute_severity_counts,
    compute_top_priorities,
    load_criteria,
)

__all__ = [
    "AIAnalysis",
    "ControlSummary",
    "EvidenceCollectorAssessment",
    "Finding",
    "FindingStatus",
    "ScanReport",
    "SOC2Criterion",
    "Severity",
    "compute_control_summaries",
    "compute_readiness_score",
    "compute_severity_counts",
    "compute_top_priorities",
    "load_criteria",
    "run_demo_assessment",
]
