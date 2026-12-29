"""Deterministic gap detection from mock Sentinel telemetry and AI policy.

Synchronous re-implementation of the original SACO gap analyzer. We do not
use asyncio here because the Streamlit dashboard runs synchronously and
mock-mode does not need to call Azure SDKs.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .models import Framework, GapFinding, GapType, RiskLevel


REQUIRED_TABLES = [
    "SigninLogs",
    "SecurityEvent",
    "CommonSecurityLog",
    "AzureActivity",
    "SecurityAlert",
    "SecurityIncident",
]

STALE_INGESTION_THRESHOLD_HOURS = 24
POLICY_REVIEW_THRESHOLD_DAYS = 365

TABLE_CONTROL_MAPPING = {
    "SigninLogs": "ISO27001-A.12.4",
    "SecurityEvent": "ISO27001-A.12.4",
    "CommonSecurityLog": "ISO27001-A.12.4",
    "AzureActivity": "ISO27001-A.12.4",
    "SecurityAlert": "NIST-AU-6",
    "SecurityIncident": "HITRUST-10.m",
}


def _parse_ts(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)


def _control_to_framework(control_id: str) -> Framework:
    if control_id.startswith("HITRUST"):
        return Framework.HITRUST
    if control_id.startswith("NISTAIRMF"):
        return Framework.NIST_AI_RMF
    if control_id.startswith("NIST"):
        return Framework.NIST
    if control_id.startswith("EUAIA"):
        return Framework.EU_AI_ACT
    if control_id.startswith("ISO42001"):
        return Framework.ISO42001
    return Framework.ISO27001


def _table_to_control(table_name: str) -> str:
    return TABLE_CONTROL_MAPPING.get(table_name, "ISO27001-A.12.4")


# --------------------------------------------------------------------------- #
# Sentinel-telemetry gaps                                                     #
# --------------------------------------------------------------------------- #


def detect_sentinel_gaps(seed_data: Dict[str, Any]) -> List[GapFinding]:
    findings: List[GapFinding] = []
    findings.extend(_missing_tables(seed_data))
    findings.extend(_stale_ingestion(seed_data))
    findings.extend(_connector_health(seed_data))
    findings.extend(_orphaned_alerts(seed_data))
    findings.extend(_retention_gaps(seed_data))
    return findings


def _missing_tables(seed_data: Dict[str, Any]) -> List[GapFinding]:
    present = {t["name"] for t in seed_data["tables"] if t.get("last_record")}
    missing = sorted(set(REQUIRED_TABLES) - present)
    out = []
    for table_name in missing:
        control_id = _table_to_control(table_name)
        out.append(
            GapFinding(
                control_id=control_id,
                framework=_control_to_framework(control_id),
                gap_type=GapType.MISSING_LOG,
                description=f"Required table '{table_name}' has no records in the last 7 days.",
                evidence={"table": table_name, "evidence_id": f"TABLE-{table_name}"},
                risk=RiskLevel.HIGH,
                remediation=f"Enable and validate the data connector that populates {table_name}.",
            )
        )
    return out


def _stale_ingestion(seed_data: Dict[str, Any]) -> List[GapFinding]:
    now = datetime.now(timezone.utc)
    out = []
    for table in seed_data["tables"]:
        if table["name"] not in REQUIRED_TABLES or not table.get("last_record"):
            continue
        last = _parse_ts(table["last_record"])
        hours_stale = int((now - last).total_seconds() // 3600)
        if hours_stale <= STALE_INGESTION_THRESHOLD_HOURS:
            continue
        control_id = _table_to_control(table["name"])
        out.append(
            GapFinding(
                control_id=control_id,
                framework=_control_to_framework(control_id),
                gap_type=GapType.STALE_INGESTION,
                description=f"Table '{table['name']}' is stale for {hours_stale} hours.",
                evidence={
                    "table": table["name"],
                    "hours_stale": hours_stale,
                    "evidence_id": f"TABLE-{table['name']}",
                },
                risk=RiskLevel.HIGH if hours_stale > 48 else RiskLevel.MEDIUM,
                remediation=f"Investigate the ingestion pipeline or connector configuration for {table['name']}.",
            )
        )
    return out


def _connector_health(seed_data: Dict[str, Any]) -> List[GapFinding]:
    out = []
    for connector in seed_data["connectors"]:
        if connector["status"].lower() == "success":
            continue
        out.append(
            GapFinding(
                control_id="NIST-AU-6",
                framework=Framework.NIST,
                gap_type=GapType.HEALTH_FAILURE,
                description=(
                    f"Sentinel connector '{connector['name']}' reported "
                    f"{connector['failure_count']} failures."
                ),
                evidence={
                    "resource_name": connector["name"],
                    "failure_count": connector["failure_count"],
                    "last_failure": connector.get("last_failure"),
                    "evidence_id": f"CONNECTOR-{connector['name']}",
                },
                risk=RiskLevel.HIGH,
                remediation=f"Restore connector health for {connector['name']} and validate end-to-end log ingestion.",
            )
        )
    return out


def _orphaned_alerts(seed_data: Dict[str, Any]) -> List[GapFinding]:
    incident_alert_ids = {
        alert_id
        for incident in seed_data["incidents"]
        for alert_id in incident["alert_ids"]
    }
    grouped: Dict[tuple, int] = {}
    for alert in seed_data["alerts"]:
        if alert["system_alert_id"] in incident_alert_ids:
            continue
        key = (alert["rule_name"], alert["severity"])
        grouped[key] = grouped.get(key, 0) + 1
    out = []
    for (rule_name, severity), count in sorted(grouped.items()):
        out.append(
            GapFinding(
                control_id="HITRUST-10.m",
                framework=Framework.HITRUST,
                gap_type=GapType.NO_INCIDENTS,
                description=(
                    f"Rule '{rule_name}' has {count} orphaned alerts with no incident linkage."
                ),
                evidence={
                    "rule_name": rule_name,
                    "severity": severity,
                    "orphaned_count": count,
                    "evidence_id": f"ALERT-{rule_name}",
                },
                risk=RiskLevel.MEDIUM,
                remediation="Tune analytic rules so qualifying alerts are consistently promoted to incidents.",
            )
        )
    return out


def _retention_gaps(seed_data: Dict[str, Any]) -> List[GapFinding]:
    required = {
        "SecurityIncident": 365,
        "SigninLogs": 90,
        "SecurityAlert": 90,
    }
    out = []
    for retention in seed_data["retention"]:
        data_type = retention["data_type"]
        if data_type not in required:
            continue
        if retention["days"] >= required[data_type]:
            continue
        out.append(
            GapFinding(
                control_id="ISO27001-A.12.4",
                framework=Framework.ISO27001,
                gap_type=GapType.RETENTION_ISSUE,
                description=(
                    f"Table '{data_type}' retains {retention['days']} days; "
                    f"at least {required[data_type]} are required."
                ),
                evidence={
                    "data_type": data_type,
                    "current_retention": retention["days"],
                    "required_days": required[data_type],
                    "evidence_id": f"RETENTION-{data_type}",
                },
                risk=RiskLevel.MEDIUM,
                remediation="Increase workspace or table retention so audit evidence remains available.",
            )
        )
    return out


# --------------------------------------------------------------------------- #
# AI policy gaps                                                              #
# --------------------------------------------------------------------------- #


REQUIRED_POLICY_SECTIONS = {
    "purpose",
    "scope",
    "risk_management",
    "human_oversight",
    "data_handling",
    "monitoring",
    "approval",
}


def detect_policy_gaps(policy: Dict[str, Any]) -> List[GapFinding]:
    findings: List[GapFinding] = []
    sections_present = {s.strip().lower() for s in policy.get("sections", [])}
    missing_sections = sorted(REQUIRED_POLICY_SECTIONS - sections_present)
    if missing_sections:
        findings.append(
            GapFinding(
                control_id="ISO27001-A.5.1",
                framework=Framework.ISO27001,
                gap_type=GapType.POLICY_MISSING,
                description="AI policy artifact is missing required governance sections.",
                evidence={
                    "policy_id": policy.get("policy_id"),
                    "missing_sections": missing_sections,
                    "evidence_id": policy.get("evidence_id", "POLICY-AI-001"),
                },
                risk=RiskLevel.HIGH,
                remediation="Update the AI policy and add the missing governance sections before the next review cycle.",
            )
        )

    last_reviewed = _parse_ts(policy["last_reviewed"])
    days_since = (datetime.now(timezone.utc) - last_reviewed).days
    if days_since > POLICY_REVIEW_THRESHOLD_DAYS:
        findings.append(
            GapFinding(
                control_id="ISO27001-A.5.1",
                framework=Framework.ISO27001,
                gap_type=GapType.POLICY_STALE,
                description=(
                    f"AI policy review is overdue by "
                    f"{days_since - POLICY_REVIEW_THRESHOLD_DAYS} days."
                ),
                evidence={
                    "policy_id": policy.get("policy_id"),
                    "days_since_review": days_since,
                    "threshold_days": POLICY_REVIEW_THRESHOLD_DAYS,
                    "evidence_id": policy.get("evidence_id", "POLICY-AI-001"),
                },
                risk=RiskLevel.MEDIUM,
                remediation="Perform the scheduled policy review, re-approve, and publish the updated version.",
            )
        )
    return findings


# --------------------------------------------------------------------------- #
# NIST AI RMF gaps (uses Control Tower model inventory + AI policy)           #
# --------------------------------------------------------------------------- #


def detect_nist_ai_rmf_gaps(models: List[Any], policy: Dict[str, Any]) -> List[GapFinding]:
    """Derive NIST AI RMF starter gaps from the live model inventory.

    The current implementation scores the four core AI RMF functions:
    Govern, Map, Measure, and Manage. It intentionally stays deterministic
    and lightweight so the dashboard can explain every deduction directly
    from inventory or policy fields.
    """

    findings: List[GapFinding] = []

    for policy_gap in detect_policy_gaps(policy):
        if policy_gap.gap_type == GapType.POLICY_MISSING:
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-GOVERN",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.POLICY_MISSING,
                    description=(
                        "The AI policy artifact is missing governance sections required to "
                        "operate the AI RMF Govern function consistently."
                    ),
                    evidence=policy_gap.evidence,
                    risk=policy_gap.risk,
                    remediation=(
                        "Update the AI policy to cover accountable roles, risk management, "
                        "data handling, human oversight, monitoring, and approval workflows."
                    ),
                )
            )
        elif policy_gap.gap_type == GapType.POLICY_STALE:
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-GOVERN",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.POLICY_STALE,
                    description=(
                        "The AI policy review cadence is overdue, weakening the AI RMF Govern "
                        "function and making risk decisions harder to defend."
                    ),
                    evidence=policy_gap.evidence,
                    risk=policy_gap.risk,
                    remediation="Perform the scheduled AI policy review and re-approve the updated version.",
                )
            )

    for model in models:
        model_label = getattr(model, "model_name", "unknown")
        model_id = getattr(model, "model_inventory_id", "unknown")
        env = getattr(model, "environment", "") or ""
        owner = (getattr(model, "owner", "") or "").lower()
        use_case = (getattr(model, "use_case", "") or "").strip().lower()
        approval_status = getattr(model, "approval_status", "") or "unknown"
        sensitive = (
            getattr(model, "processes_personal_data", False)
            or getattr(model, "processes_confidential_data", False)
            or getattr(model, "data_classification", "") in {"confidential", "regulated"}
        )

        if owner == "unknown":
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-GOVERN",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.MISSING_HUMAN_OVERSIGHT,
                    description=(
                        f"Model '{model_label}' has no accountable owner; the AI RMF Govern "
                        "function cannot be fully evidenced."
                    ),
                    evidence={"model_id": model_id, "evidence_id": f"MODEL-{model_id}"},
                    risk=RiskLevel.HIGH if env == "production" else RiskLevel.MEDIUM,
                    remediation="Assign a named business and technical owner in the model inventory.",
                )
            )

        if not use_case or use_case == "unknown":
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-MAP",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.MISSING_TECHNICAL_DOC,
                    description=(
                        f"Model '{model_label}' does not have a documented use case, so the "
                        "AI RMF Map function cannot establish intended use and impact context."
                    ),
                    evidence={"model_id": model_id, "evidence_id": f"MODEL-{model_id}"},
                    risk=RiskLevel.HIGH if sensitive else RiskLevel.MEDIUM,
                    remediation="Document the intended use, affected users, and business process context.",
                )
            )

        if sensitive and not getattr(model, "evaluation_available", False) and not getattr(model, "red_team_tested", False):
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-MEASURE",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.HIGH_RISK_NO_ASSESSMENT,
                    description=(
                        f"Model '{model_label}' handles sensitive or regulated data but has "
                        "no attached evaluation or adversarial testing evidence."
                    ),
                    evidence={"model_id": model_id, "evidence_id": f"MODEL-{model_id}"},
                    risk=RiskLevel.HIGH,
                    remediation="Attach evaluation results and red-team evidence to support the AI RMF Measure function.",
                )
            )

        if env == "production" and not getattr(model, "logging_enabled", False):
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-MEASURE",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.MISSING_LOG,
                    description=(
                        f"Production model '{model_label}' has logging disabled or unknown, "
                        "limiting the AI RMF Measure function."
                    ),
                    evidence={"model_id": model_id, "evidence_id": f"MODEL-{model_id}"},
                    risk=RiskLevel.HIGH,
                    remediation="Enable diagnostic logging and verify retention plus review workflows.",
                )
            )

        if env == "production" and approval_status != "approved":
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-MANAGE",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.POLICY_MISSING,
                    description=(
                        f"Production model '{model_label}' is not in approved status "
                        f"(currently '{approval_status}'); risk response and acceptance cannot be evidenced."
                    ),
                    evidence={
                        "model_id": model_id,
                        "approval_status": approval_status,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation="Complete the approval workflow and capture the final risk acceptance decision.",
                )
            )

        if getattr(model, "used_by_agent", False) and owner == "unknown":
            findings.append(
                GapFinding(
                    control_id="NISTAIRMF-MANAGE",
                    framework=Framework.NIST_AI_RMF,
                    gap_type=GapType.MISSING_HUMAN_OVERSIGHT,
                    description=(
                        f"Agentic model '{model_label}' has no accountable operator or owner, "
                        "weakening the AI RMF Manage function."
                    ),
                    evidence={"model_id": model_id, "evidence_id": f"MODEL-{model_id}"},
                    risk=RiskLevel.HIGH,
                    remediation="Document the operator runbook and human override / shutdown path for the agent.",
                )
            )

    return findings


# --------------------------------------------------------------------------- #
# EU AI Act gaps (uses Control Tower model inventory)                         #
# --------------------------------------------------------------------------- #


def detect_eu_ai_act_gaps(models: List[Any]) -> List[GapFinding]:
    """Derive preliminary control-review signals from inventory metadata.

    These technical triggers do not determine legal high-risk status. The
    broad review filter also covers non-production sensitive/agentic systems;
    it is deliberately broader than the dashboard's production triage bucket.
    Article associations identify review topics, not proven legal violations.
    """

    findings: List[GapFinding] = []
    for model in models:
        needs_control_review = (
            getattr(model, "processes_personal_data", False)
            or getattr(model, "processes_confidential_data", False)
            or getattr(model, "used_by_agent", False)
            or (
                getattr(model, "internet_accessible", False)
                and getattr(model, "environment", "") == "production"
            )
        )
        if not needs_control_review:
            continue

        model_label = getattr(model, "model_name", "unknown")
        model_id = getattr(model, "model_inventory_id", "unknown")

        # Art.9 — risk management system (red team or evaluation evidence)
        if not getattr(model, "red_team_tested", False) and not getattr(
            model, "evaluation_available", False
        ):
            findings.append(
                GapFinding(
                    control_id="EUAIA-Art9",
                    framework=Framework.EU_AI_ACT,
                    gap_type=GapType.HIGH_RISK_NO_ASSESSMENT,
                    description=(
                        f"Model '{model_label}' flagged for review has neither red-team "
                        "nor evaluation evidence on file."
                    ),
                    evidence={
                        "model_id": model_id,
                        "model_name": model_label,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation=(
                        "Review intended purpose and legal applicability, then document "
                        "risk management and relevant test evidence. A report alone does "
                        "not establish Article 9 compliance."
                    ),
                )
            )

        # Art.12 — automatic logging
        if not getattr(model, "logging_enabled", False):
            findings.append(
                GapFinding(
                    control_id="EUAIA-Art12",
                    framework=Framework.EU_AI_ACT,
                    gap_type=GapType.MISSING_LOG,
                    description=(
                        f"Model '{model_label}' flagged for review has logging disabled "
                        "or unknown."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation="Enable diagnostic settings and verify ingestion into Sentinel / Activity Log.",
                )
            )

        # Art.13 — transparency / model card
        approval_status = getattr(model, "approval_status", "")
        if approval_status != "approved":
            findings.append(
                GapFinding(
                    control_id="EUAIA-Art13",
                    framework=Framework.EU_AI_ACT,
                    gap_type=GapType.MISSING_TRANSPARENCY,
                    description=(
                        f"Model '{model_label}' is not in approved status "
                        f"(currently '{approval_status or 'unknown'}'); review its "
                        "documentation. Approval status alone does not establish "
                        "the presence or absence of transparency evidence."
                    ),
                    evidence={
                        "model_id": model_id,
                        "approval_status": approval_status or "unknown",
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.MEDIUM,
                    remediation="Review model documentation and instructions for use; record an accountable approval decision.",
                )
            )

        # Art.14 — human oversight (proxy: agentic models without owner)
        owner = (getattr(model, "owner", "") or "").lower()
        if getattr(model, "used_by_agent", False) and owner == "unknown":
            findings.append(
                GapFinding(
                    control_id="EUAIA-Art14",
                    framework=Framework.EU_AI_ACT,
                    gap_type=GapType.MISSING_HUMAN_OVERSIGHT,
                    description=(
                        f"Agentic model '{model_label}' has no accountable owner; "
                        "human oversight cannot be evidenced."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation="Assign a named owner and document the human-in-the-loop oversight design.",
                )
            )

    return findings


# --------------------------------------------------------------------------- #
# ISO 42001 gaps (AI management system, derived from model inventory)          #
# --------------------------------------------------------------------------- #


def detect_iso42001_gaps(models: List[Any]) -> List[GapFinding]:
    """Derive ISO 42001 management-system gaps from the model inventory.

    ISO 42001 is a management-system standard, so every gap is an
    organizational hygiene signal: ownership, lifecycle status, validation
    evidence, transparency, third-party clarity. This is an opinionated
    starter set; customers can override per-model thresholds in their own
    policy file.
    """
    findings: List[GapFinding] = []

    for model in models:
        model_label = getattr(model, "model_name", "unknown")
        model_id = getattr(model, "model_inventory_id", "unknown")
        env = getattr(model, "environment", "")
        owner = (getattr(model, "owner", "") or "").lower()
        provider = getattr(model, "provider", "") or ""

        # A.3.2 — accountable owner for every model
        if owner == "unknown":
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.3.2",
                    framework=Framework.ISO42001,
                    gap_type=GapType.MISSING_HUMAN_OVERSIGHT,
                    description=(
                        f"Model '{model_label}' has no accountable owner; "
                        "ISO 42001 requires defined AI roles and responsibilities."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH if env == "production" else RiskLevel.MEDIUM,
                    remediation="Assign a named owner in the model inventory and document the governance role.",
                )
            )

        # A.5.2 / A.6.2.4 — impact assessment + verification evidence
        if env == "production" and not getattr(model, "evaluation_available", False) \
                and not getattr(model, "red_team_tested", False):
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.5.2",
                    framework=Framework.ISO42001,
                    gap_type=GapType.HIGH_RISK_NO_ASSESSMENT,
                    description=(
                        f"Production model '{model_label}' has neither an evaluation "
                        "nor an adversarial test on file; impact assessment cannot be "
                        "evidenced."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation=(
                        "Complete an AI impact assessment and attach an evaluation "
                        "or llm-red-team-ci report."
                    ),
                )
            )

        # A.6.2.6 — operational monitoring (logging on)
        if env == "production" and not getattr(model, "logging_enabled", False):
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.6.2.6",
                    framework=Framework.ISO42001,
                    gap_type=GapType.MISSING_LOG,
                    description=(
                        f"Production model '{model_label}' has logging disabled; "
                        "ISO 42001 requires operational monitoring."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation="Enable diagnostic settings on the model deployment and verify ingestion.",
                )
            )

        # A.8.2 — model card / disclosure for customer-facing systems
        if getattr(model, "internet_accessible", False) \
                and getattr(model, "approval_status", "") != "approved":
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.8.2",
                    framework=Framework.ISO42001,
                    gap_type=GapType.MISSING_TRANSPARENCY,
                    description=(
                        f"Internet-accessible model '{model_label}' is not approved; "
                        "model card / instructions for use cannot be confirmed."
                    ),
                    evidence={
                        "model_id": model_id,
                        "approval_status": getattr(model, "approval_status", "unknown"),
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.MEDIUM,
                    remediation="Complete approval workflow including model card and limitations disclosure.",
                )
            )

        # A.9.2 — agentic systems need human oversight design
        if getattr(model, "used_by_agent", False) and owner == "unknown":
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.9.2",
                    framework=Framework.ISO42001,
                    gap_type=GapType.MISSING_HUMAN_OVERSIGHT,
                    description=(
                        f"Agentic model '{model_label}' has no documented operator; "
                        "responsible-use process cannot be confirmed."
                    ),
                    evidence={
                        "model_id": model_id,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.HIGH,
                    remediation="Document the operator runbook and human override path for the agent.",
                )
            )

        # A.10.2 — third-party / supplier responsibility for hosted models
        if provider and provider.lower() not in {"self-hosted", "internal", "in-house", ""} \
                and getattr(model, "approval_status", "") != "approved":
            findings.append(
                GapFinding(
                    control_id="ISO42001-A.10.2",
                    framework=Framework.ISO42001,
                    gap_type=GapType.POLICY_MISSING,
                    description=(
                        f"Third-party model '{model_label}' (provider: {provider}) is "
                        "not in approved status; supplier responsibility allocation "
                        "cannot be evidenced."
                    ),
                    evidence={
                        "model_id": model_id,
                        "provider": provider,
                        "evidence_id": f"MODEL-{model_id}",
                    },
                    risk=RiskLevel.MEDIUM,
                    remediation="Record the supplier AI clauses and complete the third-party model risk review.",
                )
            )

    return findings


# --------------------------------------------------------------------------- #
# IO helpers                                                                  #
# --------------------------------------------------------------------------- #


def load_seed(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_policy(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)
