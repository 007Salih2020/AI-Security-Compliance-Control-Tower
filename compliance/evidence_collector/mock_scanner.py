"""Deterministic mock scanner.

Produces a realistic Azure DevOps evidence set without any network calls,
so the dashboard renders meaningful data on first load. Same `Finding`
shape that the upstream project's real scanners produce.

Each finding's ``scanner`` field corresponds to one of the four upstream
scanners (branch_policies, pipeline_security, permissions, audit_log) so
the UI can group by scanner and the controls coverage matches the
upstream catalogue.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

from .models import Finding, FindingStatus, Severity


# --------------------------------------------------------------------------- #
# Mock fixtures                                                                #
# --------------------------------------------------------------------------- #


_DEMO_PROJECTS = ("Platform", "ML-Workbench", "Risk-Reporting", "API-Gateway")


_BRANCH_POLICY_FIXTURES: tuple[dict, ...] = (
    {
        "project": "Platform",
        "resource_name": "platform-core",
        "status": FindingStatus.PARTIAL,
        "severity": Severity.MEDIUM,
        "evidence": {"check": "minimum_reviewers", "minimum_approver_count": 2, "branch": "main", "allow_self_approval": True},
        "remediation": "Disable self-approval on `main` so the second reviewer is mandatory.",
    },
    {
        "project": "Platform",
        "resource_name": "platform-core",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "build_validation", "branch": "main", "build_validation_enabled": True},
        "remediation": "No action — build validation is enforced on `main`.",
    },
    {
        "project": "ML-Workbench",
        "resource_name": "model-registry",
        "status": FindingStatus.PARTIAL,
        "severity": Severity.MEDIUM,
        "evidence": {"check": "work_item_linking", "branch": "main", "linking_required": False},
        "remediation": "Enable work-item linking on `main` so PRs are traceable to a tracked work item.",
    },
    {
        "project": "API-Gateway",
        "resource_name": "gateway-public",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "minimum_reviewers", "branch": "main", "minimum_approver_count": 2, "allow_self_approval": False},
        "remediation": "No action — peer review on `main` is enforced.",
    },
    {
        "project": "Risk-Reporting",
        "resource_name": "report-builder",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "branch_protection_enabled", "branch": "main"},
        "remediation": "No action — branch protection is enabled on `main`.",
    },
)


_PIPELINE_SECURITY_FIXTURES: tuple[dict, ...] = (
    {
        "project": "Platform",
        "resource_name": "platform-build-pipeline",
        "status": FindingStatus.NON_COMPLIANT,
        "severity": Severity.HIGH,
        "evidence": {"check": "secret_scanner_step_missing", "pipeline_id": 144},
        "remediation": "Add a Trivy / Gitleaks secret-scanning step to the Platform build pipeline.",
    },
    {
        "project": "Platform",
        "resource_name": "platform-release-pipeline",
        "status": FindingStatus.PARTIAL,
        "severity": Severity.MEDIUM,
        "evidence": {"check": "approval_gate", "pipeline_id": 156, "approvals_required": 1},
        "remediation": "Require at least 2 approvers on the production release stage of platform-release-pipeline.",
    },
    {
        "project": "API-Gateway",
        "resource_name": "gateway-build-pipeline",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "secret_scanner_step", "pipeline_id": 211, "scanner_step_present": True},
        "remediation": "No action — secret scanner is enforced.",
    },
    {
        "project": "Risk-Reporting",
        "resource_name": "report-build-pipeline",
        "status": FindingStatus.NON_COMPLIANT,
        "severity": Severity.HIGH,
        "evidence": {"check": "yaml_drift", "pipeline_id": 305, "drift_detected": True},
        "remediation": "Resolve drift between the YAML pipeline file in repo and the live pipeline definition.",
    },
)


_PERMISSIONS_FIXTURES: tuple[dict, ...] = (
    {
        "project": "Platform",
        "resource_name": "Project Administrators",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "group_size", "group": "Project Administrators", "member_count": 4, "threshold": 5},
        "remediation": "No action — Project Administrators membership is within policy.",
    },
    {
        "project": "ML-Workbench",
        "resource_name": "Service Account: prod-deploy",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "service_connection_scope", "scope": "resource-group", "least_privilege": True},
        "remediation": "No action — service connection is scoped to a single resource group.",
    },
    {
        "project": "API-Gateway",
        "resource_name": "Build Administrators",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "group_size", "group": "Build Administrators", "member_count": 3, "threshold": 5},
        "remediation": "No action — Build Administrators membership is within policy.",
    },
)


_AUDIT_LOG_FIXTURES: tuple[dict, ...] = (
    {
        "project": "Platform",
        "resource_name": "Org-wide audit log",
        "status": FindingStatus.PARTIAL,
        "severity": Severity.MEDIUM,
        "evidence": {"check": "policy_bypass", "events_last_30d": 4, "actor": "build-agent-svc"},
        "remediation": "Investigate the 4 branch-policy bypass events by `build-agent-svc` and remove the bypass permission.",
    },
    {
        "project": "Platform",
        "resource_name": "Org-wide audit log",
        "status": FindingStatus.PARTIAL,
        "severity": Severity.MEDIUM,
        "evidence": {"check": "retention_days", "current": 60, "required": 365},
        "remediation": "Increase Azure DevOps audit-log retention to at least 365 days for SOC 2 evidence preservation.",
    },
    {
        "project": "ML-Workbench",
        "resource_name": "Org-wide audit log",
        "status": FindingStatus.COMPLIANT,
        "severity": Severity.INFO,
        "evidence": {"check": "incident_review_cadence", "last_review": "2026-05-30", "cadence_days": 30},
        "remediation": "No action — security event review cadence is on schedule.",
    },
)


# Scanner → control IDs mapping (matches upstream config).
_SCANNER_CONTROLS: dict[str, list[str]] = {
    "branch_policies": ["CC6.1", "CC6.3", "CC8.1"],
    "pipeline_security": ["CC7.1", "CC7.2", "CC8.1"],
    "permissions": ["CC6.2", "CC6.8"],
    "audit_log": ["CC7.3", "CC9.2"],
}


# --------------------------------------------------------------------------- #
# Public entry point                                                           #
# --------------------------------------------------------------------------- #


def generate_mock_findings() -> list[Finding]:
    """Return a curated set of findings spanning all 4 scanners and 9 SOC2 controls."""
    findings: list[Finding] = []

    findings.extend(_build_findings("branch_policies", "repository", _BRANCH_POLICY_FIXTURES))
    findings.extend(_build_findings("pipeline_security", "pipeline", _PIPELINE_SECURITY_FIXTURES))
    findings.extend(_build_findings("permissions", "group", _PERMISSIONS_FIXTURES))
    findings.extend(_build_findings("audit_log", "audit_log", _AUDIT_LOG_FIXTURES))

    return findings


def list_demo_projects() -> tuple[str, ...]:
    return _DEMO_PROJECTS


def _build_findings(
    scanner: str, resource_type: str, fixtures: tuple[dict, ...]
) -> list[Finding]:
    out: list[Finding] = []
    control_ids = _SCANNER_CONTROLS[scanner]
    for fixture in fixtures:
        out.append(
            Finding(
                id=f"f-{uuid4().hex[:10]}",
                scanner=scanner,
                control_ids=list(control_ids),
                status=fixture["status"],
                severity=fixture["severity"],
                resource_type=resource_type,
                resource_name=fixture["resource_name"],
                project=fixture["project"],
                evidence=fixture["evidence"],
                remediation=fixture["remediation"],
                created_at=datetime.now(timezone.utc),
            )
        )
    return out
