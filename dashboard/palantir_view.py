from __future__ import annotations

import json
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

from app.config import Settings
from app.models import EvidenceMetadata, GovernanceDecision, ModelInventoryRecord, NormalizedFinding, utcnow_iso


ONTOLOGY_MAPPING = [
    {"Control Tower object": "AIModel", "Palantir use": "Ontology object", "Key links": "Owner, deployment, risk, application"},
    {"Control Tower object": "SecurityFinding", "Palantir use": "Ontology object", "Key links": "Asset, model, scanner, control"},
    {"Control Tower object": "ComplianceControl", "Palantir use": "Ontology object", "Key links": "Framework, evidence, finding"},
    {"Control Tower object": "EvidenceReport", "Palantir use": "Governed evidence object", "Key links": "SHA256, target, creation time"},
    {"Control Tower object": "GovernanceDecision", "Palantir use": "Decision / action record", "Key links": "Policy, outcome, actor, context"},
    {"Control Tower object": "Remediation", "Palantir use": "Workflow action", "Key links": "Finding, owner, due date, status"},
]


def palantir_connection_state(settings: Settings) -> str:
    if not settings.palantir_foundry_url:
        return "Not configured"
    if settings.palantir_client_id and settings.palantir_client_secret:
        return "OAuth2 configured"
    if settings.palantir_token:
        return "Development token configured"
    return "Hostname only"


def build_palantir_export(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
    reports: List[EvidenceMetadata],
    decisions: List[GovernanceDecision],
) -> Dict[str, Any]:
    return {
        "schema": "ai-control-tower-palantir-export/v1",
        "generated_at": utcnow_iso(),
        "objects": {
            "ai_models": [item.model_dump(mode="json") for item in models],
            "security_findings": [item.model_dump(mode="json") for item in findings],
            "evidence_reports": [item.model_dump(mode="json") for item in reports],
            "governance_decisions": [item.model_dump(mode="json") for item in decisions],
        },
    }


def render_palantir(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
    reports: List[EvidenceMetadata],
    decisions: List[GovernanceDecision],
    settings: Settings,
) -> None:
    st.subheader("Palantir Integration")
    st.caption(
        "A governed operational layer for connecting Control Tower objects to Palantir Foundry Ontology and AIP workflows. "
        "This page does not claim a live connection until credentials and an Ontology are configured."
    )

    state = palantir_connection_state(settings)
    cols = st.columns(4)
    cols[0].metric("Configuration", state)
    cols[1].metric("Models ready to export", len(models))
    cols[2].metric("Findings ready to export", len(findings))
    cols[3].metric("Evidence records", len(reports))

    value_tab, ontology_tab, integration_tab = st.tabs(
        ["Customer value", "Ontology design", "Integration readiness"]
    )
    with value_tab:
        st.markdown("### What Palantir adds")
        st.markdown(
            "- **Foundry** can combine model, cloud, scanner, control, and business data with lineage and governed access.\n"
            "- **Ontology** can represent models, findings, owners, controls, evidence, and remediations as connected operational objects.\n"
            "- **AIP** can support controlled investigation and remediation workflows over those governed objects.\n"
            "- **Operational workflows** can route a high-risk finding to an accountable owner and preserve the decision trail."
        )
        st.markdown("### Best customer outcomes")
        st.markdown(
            "Customers gain one business-aware view of technical risk: which AI service is affected, who owns it, "
            "which obligation applies, what action is due, and what evidence proves completion. Palantir is most useful "
            "when the customer already uses Foundry/AIP or needs cross-department operational workflows; it is not a prerequisite for this Control Tower."
        )

    with ontology_tab:
        st.markdown("### Recommended Ontology mapping")
        st.dataframe(pd.DataFrame(ONTOLOGY_MAPPING), use_container_width=True, hide_index=True)
        st.markdown("### Proposed flow")
        st.markdown(
            "**Control Tower collectors → normalized objects → Foundry datasets → Ontology objects and links → AIP / human workflow → decision and evidence returned to the Control Tower**"
        )

    with integration_tab:
        st.markdown("### Configuration")
        config_rows = [
            {"Setting": "PALANTIR_FOUNDRY_URL", "Status": "Configured" if settings.palantir_foundry_url else "Missing", "Purpose": "Foundry enrollment hostname"},
            {"Setting": "PALANTIR_ONTOLOGY_RID", "Status": "Configured" if settings.palantir_ontology_rid else "Missing", "Purpose": "Target Ontology"},
            {"Setting": "PALANTIR_TOKEN", "Status": "Configured" if settings.palantir_token else "Missing", "Purpose": "Development only"},
            {"Setting": "PALANTIR_CLIENT_ID / SECRET", "Status": "Configured" if settings.palantir_client_id and settings.palantir_client_secret else "Missing", "Purpose": "Production OAuth2 client credentials"},
        ]
        st.dataframe(pd.DataFrame(config_rows), use_container_width=True, hide_index=True)
        st.info(
            "The safe first integration is export-first: validate the object schema and Foundry permissions before enabling writes or remediation actions."
        )
        export = build_palantir_export(models, findings, reports, decisions)
        st.download_button(
            "Download Palantir-ready JSON bundle",
            data=json.dumps(export, indent=2),
            file_name="ai-control-tower-palantir-export.json",
            mime="application/json",
            use_container_width=True,
        )
