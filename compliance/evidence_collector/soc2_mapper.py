"""SOC 2 mapper — aggregates findings by control and computes readiness.

Identical algorithm to the upstream `ai-soc2-evidence-collector` project,
re-implemented locally so the Control Tower has no dependency on the
standalone source tree.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from .models import ControlSummary, Finding, FindingStatus, SOC2Criterion


_DEFAULT_CONTROLS_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "data"
    / "evidence_collector"
    / "soc2_controls.yaml"
)


def load_criteria(config_path: Path | None = None) -> dict[str, SOC2Criterion]:
    path = config_path or _DEFAULT_CONTROLS_PATH
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    criteria: dict[str, SOC2Criterion] = {}
    for item in data.get("controls", []):
        criterion = SOC2Criterion(
            id=item["id"],
            category=item["category"],
            description=str(item["description"]).strip(),
            points_of_focus=item.get("points_of_focus", []),
        )
        criteria[criterion.id] = criterion
    return criteria


def compute_control_summaries(findings: list[Finding]) -> list[ControlSummary]:
    """Aggregate findings per control ID into ControlSummary objects."""
    control_map: dict[str, list[Finding]] = {}

    for finding in findings:
        for ctrl_id in finding.control_ids:
            control_map.setdefault(ctrl_id, []).append(finding)

    summaries: list[ControlSummary] = []
    for ctrl_id, ctrl_findings in control_map.items():
        compliant = sum(1 for f in ctrl_findings if f.status == FindingStatus.COMPLIANT)
        non_compliant = sum(
            1 for f in ctrl_findings if f.status == FindingStatus.NON_COMPLIANT
        )
        partial = sum(1 for f in ctrl_findings if f.status == FindingStatus.PARTIAL)

        if non_compliant > 0:
            status = FindingStatus.NON_COMPLIANT
        elif partial > 0:
            status = FindingStatus.PARTIAL
        elif compliant > 0:
            status = FindingStatus.COMPLIANT
        else:
            status = FindingStatus.UNKNOWN

        summaries.append(
            ControlSummary(
                control_id=ctrl_id,
                status=status,
                finding_count=len(ctrl_findings),
                compliant_count=compliant,
                non_compliant_count=non_compliant,
                partial_count=partial,
            )
        )

    return sorted(summaries, key=lambda s: s.control_id)


def compute_readiness_score(summaries: list[ControlSummary]) -> float:
    """Return a 0-100 readiness score based on control statuses."""
    if not summaries:
        return 0.0

    weights = {
        FindingStatus.COMPLIANT: 1.0,
        FindingStatus.PARTIAL: 0.5,
        FindingStatus.NON_COMPLIANT: 0.0,
        FindingStatus.UNKNOWN: 0.5,
        FindingStatus.NOT_APPLICABLE: 1.0,
    }

    total = sum(weights.get(s.status, 0.0) for s in summaries)
    return round((total / len(summaries)) * 100, 1)


def compute_severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def compute_top_priorities(findings: list[Finding], top_n: int = 5) -> list[str]:
    """Return top remediation priorities sorted by severity, deduped."""
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    non_compliant = [
        f
        for f in findings
        if f.status in (FindingStatus.NON_COMPLIANT, FindingStatus.PARTIAL)
    ]
    sorted_findings = sorted(
        non_compliant,
        key=lambda f: severity_order.get(f.severity.value, 99),
    )
    seen: set[str] = set()
    priorities: list[str] = []
    for f in sorted_findings:
        key = f.remediation[:80]
        if key in seen:
            continue
        seen.add(key)
        priorities.append(f.remediation)
        if len(priorities) >= top_n:
            break
    return priorities
