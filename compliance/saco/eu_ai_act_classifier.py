"""Legacy inventory triage, NOT EU AI Act legal classification.

Return values retain their original names for compatibility. Production,
personal data, agent use and internet exposure are technical review signals;
none establishes an Annex I/III category or an Article 50 obligation. No
metadata trigger also does not establish minimal legal risk. The current
inventory lacks a reviewed, purpose- and role-based legal classification.
"""

from __future__ import annotations

from enum import Enum
from typing import Any


class EuAiActRiskClass(str, Enum):
    PROHIBITED = "prohibited"          # Article 5 — unacceptable risk, banned
    HIGH_RISK = "high_risk"            # Legacy name for higher-priority triage
    LIMITED_RISK = "limited_risk"      # Article 50 — transparency obligations
    MINIMAL_RISK = "minimal_risk"      # Legacy name for no metadata trigger


# Display labels and emoji icons for the dashboard.
RISK_CLASS_LABELS: dict[EuAiActRiskClass, str] = {
    EuAiActRiskClass.PROHIBITED: "Unacceptable / Prohibited",
    EuAiActRiskClass.HIGH_RISK: "High Risk",
    EuAiActRiskClass.LIMITED_RISK: "Limited Risk",
    EuAiActRiskClass.MINIMAL_RISK: "Minimal Risk",
}

RISK_CLASS_ICONS: dict[EuAiActRiskClass, str] = {
    EuAiActRiskClass.PROHIBITED: "⛔",
    EuAiActRiskClass.HIGH_RISK: "🔴",
    EuAiActRiskClass.LIMITED_RISK: "🟡",
    EuAiActRiskClass.MINIMAL_RISK: "🟢",
}

TRIAGE_LABELS: dict[EuAiActRiskClass, str] = {
    EuAiActRiskClass.PROHIBITED: "Prohibited-practice review needed",
    EuAiActRiskClass.HIGH_RISK: "Higher-priority control review",
    EuAiActRiskClass.LIMITED_RISK: "External-interaction review",
    EuAiActRiskClass.MINIMAL_RISK: "No metadata trigger; applicability unassessed",
}

RISK_CLASS_ARTICLE: dict[EuAiActRiskClass, str] = {
    EuAiActRiskClass.PROHIBITED: "Article 5",
    EuAiActRiskClass.HIGH_RISK: "Article 6 + Annex I / III; applicability requires review",
    EuAiActRiskClass.LIMITED_RISK: "Article 50",
    EuAiActRiskClass.MINIMAL_RISK: "(default)",
}


def classify(model: Any) -> EuAiActRiskClass:
    """Return a legacy triage bucket, not a regulatory classification.

    Production plus sensitive data, agent use or internet exposure triggers
    higher-priority review; other internet exposure triggers interaction
    review. All other records have no metadata trigger. Prohibitions are not
    assessed. A reviewed classification/override workflow is future work.
    """

    env = (getattr(model, "environment", "") or "").lower()
    used_by_agent = bool(getattr(model, "used_by_agent", False))
    internet_accessible = bool(getattr(model, "internet_accessible", False))
    sensitive_data = bool(getattr(model, "processes_personal_data", False)) or bool(
        getattr(model, "processes_confidential_data", False)
    )

    if env == "production" and (sensitive_data or used_by_agent or internet_accessible):
        return EuAiActRiskClass.HIGH_RISK

    if internet_accessible:
        return EuAiActRiskClass.LIMITED_RISK

    return EuAiActRiskClass.MINIMAL_RISK
