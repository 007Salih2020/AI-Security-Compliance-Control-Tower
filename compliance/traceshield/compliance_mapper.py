"""STRIDE → EU CRA + ISO 27001:2022 traceability mapper.

Reproduces the lookup tables from the standalone TraceShield project.
Engineering support tool — not legal advice.
"""

from __future__ import annotations

from collections import Counter

from .models import (
    ComplianceMapping,
    ComplianceReport,
    CRARequirement,
    ISO27001Control,
    RiskLevel,
    RiskReport,
    StrideCategory,
    ThreatModel,
)


# --------------------------------------------------------------------------- #
# Mapping tables                                                               #
# --------------------------------------------------------------------------- #

STRIDE_TO_CRA: dict[StrideCategory, list[CRARequirement]] = {
    StrideCategory.SPOOFING: [
        CRARequirement.ACCESS_CONTROL,
        CRARequirement.SECURE_BY_DEFAULT,
    ],
    StrideCategory.TAMPERING: [
        CRARequirement.SECURE_BY_DEFAULT,
        CRARequirement.ENCRYPTION,
        CRARequirement.VULNERABILITY_HANDLING,
    ],
    StrideCategory.REPUDIATION: [
        CRARequirement.AUDIT_LOGGING,
        CRARequirement.INCIDENT_REPORTING,
    ],
    StrideCategory.INFORMATION_DISCLOSURE: [
        CRARequirement.DATA_MINIMISATION,
        CRARequirement.ENCRYPTION,
        CRARequirement.ACCESS_CONTROL,
    ],
    StrideCategory.DENIAL_OF_SERVICE: [
        CRARequirement.SECURE_BY_DEFAULT,
        CRARequirement.VULNERABILITY_HANDLING,
    ],
    StrideCategory.ELEVATION_OF_PRIVILEGE: [
        CRARequirement.ACCESS_CONTROL,
        CRARequirement.SECURE_BY_DEFAULT,
        CRARequirement.VULNERABILITY_HANDLING,
    ],
}

STRIDE_TO_ISO: dict[StrideCategory, list[ISO27001Control]] = {
    StrideCategory.SPOOFING: [
        ISO27001Control.A_8_26,
        ISO27001Control.A_8_28,
        ISO27001Control.A_8_9,
    ],
    StrideCategory.TAMPERING: [
        ISO27001Control.A_8_25,
        ISO27001Control.A_8_28,
        ISO27001Control.A_8_29,
        ISO27001Control.A_8_8,
    ],
    StrideCategory.REPUDIATION: [
        ISO27001Control.A_12_4,
        ISO27001Control.A_6_8,
    ],
    StrideCategory.INFORMATION_DISCLOSURE: [
        ISO27001Control.A_8_24,
        ISO27001Control.A_8_26,
        ISO27001Control.A_8_20,
    ],
    StrideCategory.DENIAL_OF_SERVICE: [
        ISO27001Control.A_8_20,
        ISO27001Control.A_8_9,
    ],
    StrideCategory.ELEVATION_OF_PRIVILEGE: [
        ISO27001Control.A_8_26,
        ISO27001Control.A_8_28,
        ISO27001Control.A_8_25,
    ],
}

GAP_DESCRIPTIONS: dict[StrideCategory, str] = {
    StrideCategory.SPOOFING: (
        "Authentication and identity controls may be insufficient. "
        "Review against CRA secure-by-default and access-control obligations."
    ),
    StrideCategory.TAMPERING: (
        "Data integrity and input validation controls may need strengthening; "
        "ensure vulnerability management covers identified components."
    ),
    StrideCategory.REPUDIATION: (
        "Audit logging and event monitoring may not meet ISO 27001 A.12.4. "
        "Review log completeness, retention, and tamper-evidence."
    ),
    StrideCategory.INFORMATION_DISCLOSURE: (
        "Encryption-in-transit and data-handling controls may be incomplete. "
        "Reconcile against CRA encryption and data-minimisation obligations."
    ),
    StrideCategory.DENIAL_OF_SERVICE: (
        "Resilience and resource-bounding controls may not absorb adversarial load. "
        "Review against CRA secure-by-default obligations."
    ),
    StrideCategory.ELEVATION_OF_PRIVILEGE: (
        "Privilege management and patch hygiene may not block escalation paths. "
        "Reconcile against CRA access-control and vulnerability-handling obligations."
    ),
}

# --------------------------------------------------------------------------- #
# Public entry point                                                           #
# --------------------------------------------------------------------------- #


def map_compliance(
    threat_model: ThreatModel, risk_report: RiskReport
) -> ComplianceReport:
    risk_by_threat = {s.threat_id: s for s in risk_report.scenarios}

    mappings: list[ComplianceMapping] = []
    cra_counter: Counter[str] = Counter()
    iso_counter: Counter[str] = Counter()

    for threat in threat_model.threats:
        cra_reqs = STRIDE_TO_CRA.get(threat.stride_category, [])
        iso_ctrls = STRIDE_TO_ISO.get(threat.stride_category, [])
        # Supply-chain threats also tag the supplier-relationship + vuln-mgmt controls.
        if threat.affected_component == "Software supply chain":
            cra_reqs = list({*cra_reqs, CRARequirement.SUPPLY_CHAIN, CRARequirement.SECURITY_UPDATES})
            iso_ctrls = list({*iso_ctrls, ISO27001Control.A_5_19, ISO27001Control.A_8_30})

        risk_level = _risk_level_from_score(threat.risk_score)
        mean_ale = risk_by_threat[threat.id].mean_ale if threat.id in risk_by_threat else 0.0

        mapping = ComplianceMapping(
            component=threat.affected_component,
            threat_id=threat.id,
            threat_title=threat.title,
            stride_category=threat.stride_category,
            risk_level=risk_level,
            mean_ale=mean_ale,
            cra_requirements=cra_reqs,
            iso_controls=iso_ctrls,
            gap_description=GAP_DESCRIPTIONS.get(threat.stride_category, ""),
            remediation=_top_mitigation(threat),
        )
        mappings.append(mapping)

        for req in cra_reqs:
            cra_counter[req.value] += 1
        for ctrl in iso_ctrls:
            iso_counter[ctrl.value] += 1

    posture = _overall_posture(mappings)

    return ComplianceReport(
        total_mappings=len(mappings),
        cra_coverage=dict(cra_counter),
        iso_coverage=dict(iso_counter),
        mappings=mappings,
        overall_posture=posture,
    )


def _top_mitigation(threat) -> str:
    if threat.mitigations:
        return threat.mitigations[0].description
    return "No automatic mitigation suggestion; review manually."


def _risk_level_from_score(score: float) -> RiskLevel:
    if score >= 20:
        return RiskLevel.CRITICAL
    if score >= 12:
        return RiskLevel.HIGH
    if score >= 6:
        return RiskLevel.MEDIUM
    if score >= 2:
        return RiskLevel.LOW
    return RiskLevel.INFO


def _overall_posture(mappings: list[ComplianceMapping]) -> RiskLevel:
    counts = Counter(m.risk_level for m in mappings)
    if counts.get(RiskLevel.CRITICAL, 0):
        return RiskLevel.CRITICAL
    if counts.get(RiskLevel.HIGH, 0) >= 3:
        return RiskLevel.HIGH
    if counts.get(RiskLevel.HIGH, 0) or counts.get(RiskLevel.MEDIUM, 0) >= 5:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
