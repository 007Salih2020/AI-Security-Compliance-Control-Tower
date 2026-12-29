"""End-to-end SOC 2 evidence-collection pipeline.

Runs (or replays) the four upstream scanners and packages the result into
a `ScanReport` that is shape-identical to what `soc2-ado scan` produces.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.config import get_settings

from .mock_scanner import generate_mock_findings, list_demo_projects
from .models import Finding, ScanReport
from .soc2_mapper import (
    compute_control_summaries,
    compute_readiness_score,
    compute_severity_counts,
    compute_top_priorities,
)


class EvidenceCollectorAssessment:
    """Single-call entry point for the SOC 2 evidence pipeline.

    Currently mock-only: the upstream project's real Azure DevOps adapters
    require a live PAT and project list. The Control Tower exposes the
    same view shape so a CISO can still see the SOC 2 readiness picture
    against curated demo evidence, and so a real `report_*.json` produced
    by the standalone CLI can be uploaded and rendered identically.
    """

    def __init__(self) -> None:
        self._settings = get_settings()

    def run(self) -> ScanReport:
        return self._run_mock()

    def _run_mock(self) -> ScanReport:
        started = datetime.now(timezone.utc)
        findings = generate_mock_findings()
        completed = datetime.now(timezone.utc)
        return assemble_report(
            findings=findings,
            org=self._org_label(),
            projects=list(list_demo_projects()),
            audit_period=_default_audit_period(),
            started_at=started,
            completed_at=completed,
        )

    def _org_label(self) -> str:
        # Use whatever the user has populated in .env so the page is
        # visually consistent with their real org, even if we are not
        # actually calling Azure DevOps.
        return self._settings.azure_devops_org or "https://dev.azure.com/your-org"


def run_demo_assessment() -> ScanReport:
    """Convenience wrapper for the dashboard's default render path."""
    return EvidenceCollectorAssessment().run()


def assemble_report(
    *,
    findings: list[Finding],
    org: str,
    projects: list[str],
    audit_period: str,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
    report_id: str | None = None,
    scanner_errors: list[str] | None = None,
) -> ScanReport:
    """Compose a `ScanReport` from a list of findings.

    The maths (control summaries, readiness score, severity counts, top
    priorities) are exactly what the upstream `compute_*` helpers do.
    """
    started = started_at or datetime.now(timezone.utc)
    completed = completed_at or datetime.now(timezone.utc)
    summaries = compute_control_summaries(findings)
    readiness = compute_readiness_score(summaries)
    severities = compute_severity_counts(findings)
    priorities = compute_top_priorities(findings)

    return ScanReport(
        report_id=report_id or uuid4().hex[:8],
        org=org,
        projects=projects,
        audit_period=audit_period,
        scan_started_at=started,
        scan_completed_at=completed,
        findings=findings,
        control_summaries=summaries,
        overall_readiness_score=readiness,
        severity_counts=severities,
        top_remediation_priorities=priorities,
        scanner_errors=scanner_errors or [],
    )


def _default_audit_period() -> str:
    now = datetime.now(timezone.utc)
    quarter = (now.month - 1) // 3 + 1
    return f"Q{quarter} {now.year}"
