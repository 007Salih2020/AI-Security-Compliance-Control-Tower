"""Deterministic 0-100 readiness scoring per SACO control."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

from .models import (
    ControlDefinition,
    Framework,
    GapFinding,
    GapType,
    MaturityBand,
    ReadinessScore,
    RiskLevel,
)


DEDUCTIONS: Dict[GapType, int] = {
    GapType.MISSING_LOG: 30,
    GapType.STALE_INGESTION: 20,
    GapType.HEALTH_FAILURE: 15,
    GapType.NO_INCIDENTS: 15,
    GapType.RETENTION_ISSUE: 10,
    GapType.POLICY_MISSING: 35,
    GapType.POLICY_STALE: 15,
    GapType.HIGH_RISK_NO_ASSESSMENT: 30,
    GapType.MISSING_HUMAN_OVERSIGHT: 30,
    GapType.MISSING_TRANSPARENCY: 20,
    GapType.MISSING_TECHNICAL_DOC: 20,
}

RISK_MULTIPLIER: Dict[RiskLevel, float] = {
    RiskLevel.CRITICAL: 1.3,
    RiskLevel.HIGH: 1.15,
    RiskLevel.MEDIUM: 1.0,
    RiskLevel.LOW: 0.75,
}


def _to_maturity(score: int) -> MaturityBand:
    if score < 40:
        return MaturityBand.NOT_READY
    if score < 70:
        return MaturityBand.PARTIAL
    if score < 90:
        return MaturityBand.MOSTLY_READY
    return MaturityBand.AUDIT_READY


def _confidence(findings: List[GapFinding]) -> int:
    if not findings:
        return 93
    return max(70, 88 - min(18, len(findings) * 3))


def _finding_applies_to_control(
    finding: GapFinding, control: ControlDefinition
) -> bool:
    if finding.control_id == control.control_id:
        return True
    # Policy-required controls only react to findings whose control_id
    # explicitly matches; otherwise a single policy gap would cascade across
    # every policy-required control in the catalog and score them all to 0.
    if control.policy_artifact_required:
        return False
    if finding.gap_type not in control.relevant_gap_types:
        return False

    evidence_targets = {
        str(finding.evidence.get("table", "")),
        str(finding.evidence.get("data_type", "")),
    }
    evidence_targets.discard("")
    if evidence_targets and evidence_targets.intersection(control.monitored_tables):
        return True
    if finding.gap_type in {GapType.HEALTH_FAILURE, GapType.NO_INCIDENTS}:
        return True
    if control.family in {"Logging", "Audit and Accountability"} and finding.gap_type in {
        GapType.MISSING_LOG,
        GapType.STALE_INGESTION,
        GapType.RETENTION_ISSUE,
    }:
        return True
    return False


def calculate_control_score(
    control: ControlDefinition, findings: List[GapFinding]
) -> ReadinessScore:
    relevant = [f for f in findings if _finding_applies_to_control(f, control)]

    log_coverage = 100
    freshness = 100
    monitoring = 100
    governance = 100

    for finding in relevant:
        deduction = DEDUCTIONS.get(finding.gap_type, 10)
        weighted = int(round(deduction * RISK_MULTIPLIER[finding.risk]))

        if finding.gap_type in {GapType.MISSING_LOG, GapType.RETENTION_ISSUE}:
            log_coverage = max(0, log_coverage - weighted)
        elif finding.gap_type in {GapType.STALE_INGESTION, GapType.HEALTH_FAILURE}:
            freshness = max(0, freshness - weighted)
            monitoring = max(0, monitoring - max(5, weighted // 2))
        elif finding.gap_type == GapType.NO_INCIDENTS:
            monitoring = max(0, monitoring - weighted)
        elif finding.gap_type in {
            GapType.POLICY_MISSING,
            GapType.POLICY_STALE,
            GapType.MISSING_HUMAN_OVERSIGHT,
            GapType.MISSING_TRANSPARENCY,
            GapType.MISSING_TECHNICAL_DOC,
            GapType.HIGH_RISK_NO_ASSESSMENT,
        }:
            governance = max(0, governance - weighted)

    if control.policy_artifact_required:
        components = {
            "policy_governance": governance,
            "evidence_quality": min(100, governance + 5 if governance < 100 else governance),
            "review_cadence": governance,
        }
    else:
        components = {
            "log_coverage": log_coverage,
            "ingestion_freshness": freshness,
            "monitoring_coverage": monitoring,
            "retention_readiness": int(round((log_coverage + freshness) / 2)),
        }

    final_score = int(round(sum(components.values()) / len(components)))

    if relevant:
        explanation = (
            f"{len(relevant)} deterministic finding(s) affected {control.control_id}. "
            f"Deductions applied to {', '.join(components.keys())}."
        )
    else:
        explanation = f"No deterministic gaps were found for {control.control_id} during this assessment."

    return ReadinessScore(
        control_id=control.control_id,
        framework=control.framework,
        title=control.title,
        score=final_score,
        maturity=_to_maturity(final_score),
        components={k: int(v) for k, v in components.items()},
        confidence=_confidence(relevant),
        explanation=explanation,
        finding_ids=[
            f"{f.control_id}:{f.gap_type.value}:{f.evidence.get('evidence_id', '?')}"
            for f in relevant
        ],
    )


def calculate_scores(
    controls: List[ControlDefinition], findings: List[GapFinding]
) -> List[ReadinessScore]:
    return [calculate_control_score(c, findings) for c in controls]


def load_control_definitions(
    control_dir: Path, framework: Framework | None = None
) -> List[ControlDefinition]:
    """Load all control definitions from JSON files in ``control_dir``.

    If ``framework`` is provided, only controls for that framework are
    returned. The mapping between filename and framework is by content,
    not filename, so a customer can drop in additional JSON files.
    """
    out: List[ControlDefinition] = []
    for json_file in sorted(control_dir.glob("*.json")):
        with json_file.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        for entry in payload:
            ctl = ControlDefinition.model_validate(entry)
            if framework is None or ctl.framework == framework:
                out.append(ctl)
    return out
