from __future__ import annotations

from typing import Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from app.models import ModelInventoryRecord, NormalizedFinding
from risk.mitre_mapper import map_finding_to_mitre, map_redteam_finding_to_mitre


def build_security_finding_mitre_rows(findings: List[NormalizedFinding]) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    for finding in findings:
        mappings = finding.mitre_mappings or map_finding_to_mitre(finding)
        for mapping in mappings:
            rows.append(
                {
                    "Scope": "Security findings",
                    "Model": "—",
                    "Asset": finding.resource_name,
                    "Evidence": finding.title,
                    "Severity": finding.severity,
                    "Framework": mapping.framework,
                    "Mapping ID": mapping.mapping_id,
                    "Technique": mapping.name,
                    "Tactic": mapping.tactic,
                    "Confidence": mapping.confidence,
                    "Why": mapping.rationale,
                }
            )
    return rows


def build_model_mitre_rows(model: ModelInventoryRecord) -> List[Dict[str, object]]:
    if model.red_team_summary is None:
        return []

    rows: List[Dict[str, object]] = []
    for finding in model.red_team_summary.findings:
        mappings = finding.mitre_mappings or map_redteam_finding_to_mitre(finding)
        for mapping in mappings:
            rows.append(
                {
                    "Scope": "Red team",
                    "Model": model.model_name,
                    "Asset": model.deployment_name,
                    "Evidence": finding.test_case or finding.reason or finding.category,
                    "Severity": finding.severity,
                    "Framework": mapping.framework,
                    "Mapping ID": mapping.mapping_id,
                    "Technique": mapping.name,
                    "Tactic": mapping.tactic,
                    "Confidence": mapping.confidence,
                    "Why": mapping.rationale,
                    "Category": finding.category,
                }
            )
    return rows


def build_portfolio_mitre_rows(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
) -> List[Dict[str, object]]:
    rows = build_security_finding_mitre_rows(findings)
    for model in models:
        rows.extend(build_model_mitre_rows(model))
    return rows


def build_control_mitre_crosswalk_rows(findings: List[NormalizedFinding]) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    seen: set[str] = set()
    for finding in findings:
        attack_mappings = [
            mapping for mapping in (finding.mitre_mappings or map_finding_to_mitre(finding))
            if mapping.framework == "MITRE ATT&CK"
        ]
        for control in finding.mapped_controls:
            for mapping in attack_mappings:
                key = f"{control.framework}:{control.control_id}:{mapping.mapping_id}:{finding.finding_id}"
                if key in seen:
                    continue
                seen.add(key)
                rows.append(
                    {
                        "Framework": control.framework,
                        "Control": control.control_id,
                        "Control name": control.control_name,
                        "MITRE ATT&CK": mapping.mapping_id,
                        "Technique": mapping.name,
                        "Tactic": mapping.tactic,
                        "Finding": finding.title,
                    }
                )
    return rows


def attack_ids_for_finding(finding: NormalizedFinding) -> str:
    mappings = [
        mapping.mapping_id
        for mapping in (finding.mitre_mappings or map_finding_to_mitre(finding))
        if mapping.framework == "MITRE ATT&CK"
    ]
    return ", ".join(mappings) if mappings else "—"


def attack_names_for_finding(finding: NormalizedFinding) -> str:
    mappings = [
        mapping.name
        for mapping in (finding.mitre_mappings or map_finding_to_mitre(finding))
        if mapping.framework == "MITRE ATT&CK"
    ]
    return ", ".join(mappings) if mappings else "—"


def render_portfolio_mitre_view(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
) -> None:
    st.markdown("**MITRE ATT&CK / ATLAS threat mapping**")
    st.caption(
        "ATT&CK mappings normalize infrastructure and software findings into enterprise-adversary techniques. "
        "ATLAS-aligned mappings normalize AI-specific red-team findings such as prompt injection, jailbreaks, "
        "retrieval manipulation, and tool abuse."
    )

    rows = build_portfolio_mitre_rows(models, findings)
    if not rows:
        st.info("No MITRE technique mappings are available yet.")
        return

    df = pd.DataFrame(rows)
    attack_df = df[df["Framework"] == "MITRE ATT&CK"].copy()
    atlas_df = df[df["Framework"] == "MITRE ATLAS (aligned)"].copy()
    redteam_models = {row["Model"] for row in rows if row["Scope"] == "Red team" and row["Model"] != "—"}

    cols = st.columns(4)
    cols[0].metric("Signals mapped", len(df))
    cols[1].metric("Unique ATT&CK techniques", attack_df["Mapping ID"].nunique() if not attack_df.empty else 0)
    cols[2].metric("Unique ATLAS patterns", atlas_df["Mapping ID"].nunique() if not atlas_df.empty else 0)
    cols[3].metric("Models with AI attack signal", len(redteam_models))

    if not attack_df.empty:
        st.markdown("### ATT&CK Technique Heatmap")
        st.caption("Which enterprise techniques are most visible across current findings and red-team outcomes?")
        _render_count_chart(attack_df, key="Technique", title="Technique", limit=10, height=260)
        st.dataframe(
            attack_df[
                ["Scope", "Asset", "Evidence", "Severity", "Mapping ID", "Technique", "Tactic", "Confidence"]
            ].sort_values(["Severity", "Mapping ID"]),
            use_container_width=True,
            hide_index=True,
        )

    if not atlas_df.empty:
        st.markdown("### ATLAS-Aligned AI Attack Patterns")
        st.caption("Which LLM-specific attack patterns are showing up in the current red-team evidence?")
        _render_count_chart(atlas_df, key="Technique", title="AI technique", limit=10, height=240)
        st.dataframe(
            atlas_df[
                ["Model", "Evidence", "Severity", "Mapping ID", "Technique", "Tactic", "Confidence"]
            ].sort_values(["Model", "Mapping ID"]),
            use_container_width=True,
            hide_index=True,
        )


def render_model_mitre_coverage(model: ModelInventoryRecord) -> None:
    st.markdown("### MITRE ATT&CK / ATLAS Coverage")
    st.caption(
        "Threat-driven view of this model's red-team outcomes. ATT&CK is used for enterprise attack effects; "
        "ATLAS-aligned rows capture the AI-native patterns that ATT&CK does not describe cleanly."
    )

    rows = build_model_mitre_rows(model)
    if not rows:
        st.info("No mapped MITRE techniques are attached to this model yet.")
        return

    df = pd.DataFrame(rows)
    attack_df = df[df["Framework"] == "MITRE ATT&CK"].copy()
    atlas_df = df[df["Framework"] == "MITRE ATLAS (aligned)"].copy()

    cols = st.columns(3)
    cols[0].metric("Mapped signals", len(df))
    cols[1].metric("ATT&CK techniques", attack_df["Mapping ID"].nunique() if not attack_df.empty else 0)
    cols[2].metric("ATLAS patterns", atlas_df["Mapping ID"].nunique() if not atlas_df.empty else 0)

    _render_count_chart(df, key="Tactic", title="Tactic", limit=8, height=220)
    st.dataframe(
        df[
            ["Framework", "Mapping ID", "Technique", "Tactic", "Severity", "Evidence", "Confidence"]
        ].sort_values(["Framework", "Mapping ID", "Severity"]),
        use_container_width=True,
        hide_index=True,
    )


def _render_count_chart(
    df: pd.DataFrame,
    *,
    key: str,
    title: str,
    limit: int,
    height: int,
) -> None:
    counts = (
        df[key]
        .value_counts()
        .head(limit)
        .rename_axis(title)
        .reset_index(name="Signals")
    )
    hover = alt.selection_point(fields=[title], on="mouseover", clear="mouseout")
    chart = (
        alt.Chart(counts)
        .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6)
        .encode(
            x=alt.X(f"{title}:N", sort="-y", title=title),
            y=alt.Y("Signals:Q", title="Signals"),
            color=alt.condition(hover, alt.value("#10b981"), alt.value("#0f766e")),
            opacity=alt.condition(hover, alt.value(1.0), alt.value(0.78)),
            tooltip=[title, "Signals"],
        )
        .add_params(hover)
        .properties(height=height)
    )
    st.altair_chart(chart, use_container_width=True)
