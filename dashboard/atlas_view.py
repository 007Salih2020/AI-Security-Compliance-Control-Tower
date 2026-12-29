from __future__ import annotations

from typing import Dict, List

import pandas as pd
import streamlit as st

from app.models import ModelInventoryRecord, NormalizedFinding
from dashboard.mitre_attack import build_model_mitre_rows, build_security_finding_mitre_rows


def build_atlas_rows(models: List[ModelInventoryRecord]) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    for model in models:
        rows.extend(
            row for row in build_model_mitre_rows(model)
            if row.get("Framework") == "MITRE ATLAS (aligned)"
        )
    return rows


def render_mitre_atlas(models: List[ModelInventoryRecord], findings: List[NormalizedFinding]) -> None:
    st.subheader("MITRE ATLAS")
    st.caption(
        "AI-threat taxonomy for turning red-team outcomes into adversary tactics and techniques. "
        "Red-team tests produce the evidence; this subtab classifies it into ATLAS-aligned patterns."
    )

    atlas_rows = build_atlas_rows(models)
    tested_models = [model for model in models if model.red_team_summary is not None]
    mapped_models = {str(row.get("Model")) for row in atlas_rows}
    attack_rows = build_security_finding_mitre_rows(findings)
    attack_rows = [row for row in attack_rows if row.get("Framework") == "MITRE ATT&CK"]

    cols = st.columns(4)
    cols[0].metric("Models in scope", len(models))
    cols[1].metric("Models with red-team evidence", len(tested_models))
    cols[2].metric("Models with ATLAS signals", len(mapped_models))
    cols[3].metric("ATLAS-aligned signals", len(atlas_rows))

    coverage, enterprise, placement = st.tabs(
        ["AI threat coverage", "Enterprise ATT&CK context", "How it fits"]
    )
    with coverage:
        if not atlas_rows:
            st.info(
                "No ATLAS-aligned signals are available in this scope. Attach a red-team report containing prompt "
                "injection, jailbreak, data extraction, tool abuse, or retrieval-injection findings."
            )
        else:
            df = pd.DataFrame(atlas_rows)
            counts = df["Technique"].value_counts().rename_axis("ATLAS pattern")
            st.bar_chart(counts)
            st.dataframe(
                df[["Model", "Evidence", "Severity", "Mapping ID", "Technique", "Tactic", "Confidence"]],
                use_container_width=True,
                hide_index=True,
            )
        st.caption(
            "Current rows are explicitly labelled ATLAS-aligned: they are deterministic Control Tower mappings, "
            "not claims that MITRE supplied or validated the individual finding."
        )

    with enterprise:
        st.markdown("### ATT&CK context around the AI system")
        st.caption(
            "ATLAS covers attacks on AI-enabled systems; ATT&CK covers the surrounding identities, endpoints, "
            "cloud resources, pipelines, credentials, and data stores. Both views are needed for end-to-end threat analysis."
        )
        if attack_rows:
            st.dataframe(pd.DataFrame(attack_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No enterprise ATT&CK mappings are available in this scope.")

    with placement:
        st.markdown("### Control Tower flow")
        st.markdown(
            "1. **AI / LLM Inventory** identifies the model and its owner.\n"
            "2. **Red Team Posture** records the executed tests, passes, failures, and gaps.\n"
            "3. **Red Team Posture → MITRE ATLAS** classifies AI-specific attack evidence into a common threat language.\n"
            "4. **Compliance Coverage and Evidence Reports** connect the resulting risk to controls and auditable evidence."
        )
