from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from app import __version__
from app import account_directory
from ai.executive_summary import build_demo_summary
from ai.azure_openai_client import AzureOpenAIWrapper
from app.database import get_db
from app.config import get_settings
from app.models import ModelInventoryRecord, NormalizedFinding
from app.services import (
    analyze_finding,
    analyze_finding_with_mode,
    analyze_model,
    attach_redteam_report,
    discover_and_register_models,
    ensure_demo_state,
    evaluate_model,
    generate_model_evidence,
    policy_check,
    refresh_live_azure_models,
    refresh_live_bedrock_models,
    refresh_live_security_findings,
    run_demo,
)
from scanners.redteam_ingest import (
    CANONICAL_CATEGORIES,
    CATEGORY_DISPLAY_NAMES,
    RedTeamIngestError,
)
from models_inventory.bedrock_discovery import BedrockDiscoveryError
from governance.policy_engine import (
    list_available_companies,
    list_available_customers,
    list_company_policy_catalog,
    list_customer_policy_catalog,
    reload_policies,
    resolve_policy_stack,
)
from compliance.saco import (
    Framework as SacoFramework,
    SacoAssessment,
)
from dashboard.eu_ai_act_view import render_eu_ai_act_view
from dashboard.redteam_view import render_redteam_portfolio
from dashboard.prowler_view import render_prowler
from dashboard.traceshield_view import render_supply_chain_risk
from dashboard.evidence_collector_view import render_soc2_evidence
from dashboard.mitre_attack import (
    attack_names_for_finding,
    build_control_mitre_crosswalk_rows,
    render_model_mitre_coverage,
)
from dashboard.owasp_llm_top10 import render_model_owasp_coverage
from dashboard.view_support import (
    available_cloud_options,
    available_subscription_options,
    build_reports_archive,
    filter_findings,
    filter_models,
    filter_reports,
)


def main() -> None:
    st.set_page_config(page_title="AI Control Tower", page_icon="🛡️", layout="wide")
    _inject_styles()

    db = get_db()
    if not db.get_findings() or not db.get_reports():
        with st.spinner("Preparing demo data and reports..."):
            run_demo()
    else:
        ensure_demo_state()

    summary = build_demo_summary()
    findings = db.get_findings()
    models = db.get_models()
    reports = db.get_reports()
    decisions = db.get_governance_decisions()
    settings = get_settings()
    configured_azure_subscription_ids = [
        item.strip()
        for item in settings.azure_subscription_id.split(",")
        if item.strip()
    ]
    cloud_options = available_cloud_options(
        models,
        findings=findings,
        configured_azure_subscription_ids=configured_azure_subscription_ids,
    )

    st.markdown(
        """
        <div class="brand-line">🛡️ AI Control Tower</div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        f"""
        <div class="title-row">
            <h1 class="title-text">AI Control Tower</h1>
            <span class="version-chip">v{__version__}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption("Cloud · AI/LLM · Compliance — one CISO control plane")

    with st.sidebar:
        st.subheader("Control Tower · Views")
        with st.expander("Subscriptions / Cloud", expanded=False):
            selected_clouds = st.multiselect(
                "Cloud",
                cloud_options,
                key="scope-clouds",
                help="Filter the inventory, security findings, red-team posture, and evidence reports by cloud provider.",
            )
            subscription_options = available_subscription_options(
                models,
                findings=findings,
                clouds=selected_clouds,
                configured_azure_subscription_ids=configured_azure_subscription_ids,
            )
            # A cloud change can invalidate a subscription selected on the
            # previous rerun (for example AWS -> Azure). Clear only those stale
            # values before instantiating the dependent widget.
            prior_subscriptions = st.session_state.get("scope-subscriptions", [])
            valid_prior_subscriptions = [
                item for item in prior_subscriptions if item in subscription_options
            ]
            if valid_prior_subscriptions != prior_subscriptions:
                st.session_state["scope-subscriptions"] = valid_prior_subscriptions
            selected_subscriptions = st.multiselect(
                "Subscriptions",
                subscription_options,
                key="scope-subscriptions",
                help="Filter the same views by subscription / account label.",
            )
            if "Azure" in selected_clouds and configured_azure_subscription_ids:
                st.caption(
                    f"{len(configured_azure_subscription_ids)} Azure subscription scope(s) loaded from configuration. "
                    "Run **Refresh Live Azure Inventory** to populate their live AI/ML resources."
                )
        page = st.radio(
            "Select View",
            [
                "Executive Overview",
                "Security Findings",
                "Compliance Coverage",
                "AI / LLM Inventory",
                "Model Risk Registry",
                "Red Team Posture",
                "Supply Chain Risk",
                "SOC 2 Evidence",
                "Policy Control Center",
                "Evidence Reports",
            ],
        )
        if st.button("Rebuild Demo Evidence", use_container_width=True):
            with st.spinner("Rebuilding demo flow..."):
                run_demo()
            st.rerun()
        if st.button("Refresh Environment Inventory", use_container_width=True):
            with st.spinner("Scanning workspace manifests and refreshing the model registry..."):
                try:
                    models = discover_and_register_models(source="auto", replace_existing=True)
                    for model in models:
                        analyze_model(model.model_inventory_id)
                        evaluate_model(model.model_inventory_id)
                        generate_model_evidence(model.model_inventory_id)
                except Exception as exc:
                    st.error(
                        "Environment inventory refresh failed. Verify any Azure discovery configuration if enabled.\n\n"
                        f"Error: {exc}"
                    )
                else:
                    st.success(f"Environment inventory refreshed. Registered {len(models)} models.")
                    st.rerun()
        if st.button("Refresh Live Azure Inventory", use_container_width=True):
            with st.spinner("Pulling live Azure AI/ML inventory..."):
                try:
                    refresh_live_azure_models(generate_evidence=True)
                except Exception as exc:
                    st.error(
                        "Live Azure discovery failed. Verify AZURE_SUBSCRIPTION_ID and either the service principal "
                        "environment variables or az login, then try again.\n\n"
                        f"Error: {exc}"
                    )
                else:
                    st.success("Live Azure model inventory refreshed.")
                    st.rerun()
        if st.button("Refresh Live Bedrock Inventory", use_container_width=True):
            with st.spinner("Pulling live AWS Bedrock inventory..."):
                try:
                    refresh_live_bedrock_models(generate_evidence=True)
                except BedrockDiscoveryError as exc:
                    # Configuration problem (missing env, disabled flag,
                    # missing boto3, etc.) — keep the message to one line so
                    # the user sees the exact thing to fix.
                    st.error(f"Live Bedrock discovery failed: {exc}")
                    st.caption(
                        "After editing `.env`, restart the dashboard process so the new "
                        "values are loaded — clicking Refresh does not reload `.env`."
                    )
                except Exception as exc:
                    st.error(
                        "Unexpected error during live Bedrock discovery. "
                        "Verify ENABLE_BEDROCK_DISCOVERY=true, AWS_ACCOUNT_ID, AWS_REGION, "
                        f"and AWS credentials in .env.\n\nError: {exc}"
                    )
                else:
                    st.success("Live AWS Bedrock model inventory refreshed.")
                    st.rerun()
        if st.button("Refresh Live Security Findings", use_container_width=True):
            with st.spinner("Pulling live Azure and DevSecOps security findings..."):
                try:
                    sync_summary = refresh_live_security_findings(generate_evidence=True)
                except Exception as exc:
                    st.error(
                        "Live security sync failed. Verify Azure permissions and any optional Prowler or GitHub "
                        f"artifact configuration, then try again.\n\nError: {exc}"
                    )
                else:
                    if sync_summary.warnings:
                        st.warning("\n".join(sync_summary.warnings[:5]))
                    st.success(
                        f"Live security sync completed. Findings ingested: {sync_summary.findings_ingested}. "
                        f"Mode: {sync_summary.mode}."
                    )
                    st.rerun()
        st.caption(
            "Environment inventory refresh combines workspace manifest scanning with Azure inventory when enabled. "
            "Live security refresh supports Azure Policy, Azure Activity Log, optional native Prowler outputs, and "
            "optional GitHub SARIF/SBOM artifacts when configured."
        )

    filtered_models = filter_models(models, clouds=selected_clouds, subscriptions=selected_subscriptions)
    filtered_findings = filter_findings(findings, clouds=selected_clouds, subscriptions=selected_subscriptions)
    filtered_reports = filter_reports(
        reports,
        model_ids=[model.model_inventory_id for model in filtered_models],
        finding_ids=[finding.finding_id for finding in filtered_findings],
    )

    if selected_clouds or selected_subscriptions:
        _render_scope_caption(selected_clouds, selected_subscriptions, len(filtered_models), len(filtered_findings))

    if page == "Executive Overview":
        render_executive_overview(summary, filtered_findings, filtered_models, filtered_reports)
    elif page == "Security Findings":
        render_security_findings(filtered_findings, settings)
    elif page == "Compliance Coverage":
        render_compliance_coverage(filtered_findings, filtered_models)
    elif page == "AI / LLM Inventory":
        render_inventory(summary, filtered_models)
    elif page == "Red Team Posture":
        render_redteam_portfolio(filtered_models, filtered_findings)
    elif page == "Supply Chain Risk":
        render_supply_chain_risk()
    elif page == "SOC 2 Evidence":
        render_soc2_evidence()
    elif page == "Model Risk Registry":
        render_model_registry(filtered_models)
    elif page == "Policy Control Center":
        render_governance(decisions)
    else:
        render_reports(filtered_reports)


def _inject_styles() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(circle at top left, rgba(16,185,129,0.18), transparent 26%),
                radial-gradient(circle at top right, rgba(245,158,11,0.18), transparent 22%),
                linear-gradient(180deg, #071118 0%, #0f1722 100%);
            color: #f4f7fb;
        }
        [data-testid="stAppViewContainer"],
        [data-testid="stHeader"] {
            background: transparent;
        }
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, rgba(7,17,24,0.98), rgba(15,23,34,0.98));
            color: #f4f7fb;
        }
        .summary-banner,
        .summary-banner h3,
        .summary-banner p,
        .title-row .title-text,
        .brand-line {
            color: #f8fafc !important;
        }
        div[data-testid="stMetric"] {
            padding: 0.95rem 1rem;
            border-radius: 16px;
            background: rgba(15, 23, 34, 0.72);
            border: 1px solid rgba(255,255,255,0.08);
        }
        div[data-testid="stMetric"] label,
        div[data-testid="stMetric"] [data-testid="stMetricValue"],
        div[data-testid="stMetric"] [data-testid="stMetricDelta"] {
            color: #f8fafc !important;
        }
        [data-testid="stMarkdownContainer"] p,
        [data-testid="stMarkdownContainer"] li,
        [data-testid="stCaptionContainer"] {
            color: #dbe7f3;
        }
        .metric-card {
            padding: 1rem;
            border-radius: 16px;
            background: rgba(15, 23, 34, 0.7);
            border: 1px solid rgba(255, 255, 255, 0.08);
        }
        .summary-banner {
            padding: 1.2rem;
            border-radius: 18px;
            background: linear-gradient(135deg, rgba(16,185,129,0.22), rgba(245,158,11,0.16));
            border: 1px solid rgba(255,255,255,0.08);
            margin-bottom: 1rem;
        }
        /* Left-align all Streamlit buttons so labels start in the same column.
           Mainly important for the inventory navigator, where the risk-tier
           emoji and model name need to line up across rows; the side effect on
           sidebar buttons (which have short labels) is acceptable and looks
           more consistent. */
        div[data-testid="stButton"] > button {
            justify-content: flex-start !important;
            text-align: left !important;
            padding-left: 1.1rem !important;
        }
        div[data-testid="stButton"] > button > div,
        div[data-testid="stButton"] > button > p {
            text-align: left !important;
            width: 100%;
        }
        /* Slight indent so subscription / platform headers and their model
           rows sit visually inside the cloud-group expander. */
        .inventory-subgroup-header {
            margin: 0.35rem 0 0.15rem 0.35rem;
        }
        .inventory-platform-header {
            margin: 0.1rem 0 0.1rem 0.85rem;
        }
        /* Brand line + version chip in the page header. */
        .brand-line {
            font-size: 0.85rem;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: rgba(244, 247, 251, 0.65);
            margin-bottom: 0.15rem;
        }
        .title-row {
            display: flex;
            align-items: center;
            gap: 0.75rem;
            margin: 0;
        }
        .title-row .title-text {
            margin: 0;
            line-height: 1.1;
        }
        .version-chip {
            display: inline-flex;
            align-items: center;
            padding: 0.15rem 0.55rem;
            border-radius: 999px;
            font-size: 0.75rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            color: #10b981;
            background: rgba(16, 185, 129, 0.12);
            border: 1px solid rgba(16, 185, 129, 0.35);
            text-transform: uppercase;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_scope_caption(
    selected_clouds: List[str],
    selected_subscriptions: List[str],
    model_count: int,
    finding_count: int,
) -> None:
    cloud_text = ", ".join(selected_clouds) if selected_clouds else "All clouds"
    subscription_text = ", ".join(selected_subscriptions) if selected_subscriptions else "All subscriptions"
    st.caption(
        f"Scoped view: **{cloud_text}** · **{subscription_text}** · "
        f"{model_count} model(s) · {finding_count} finding(s)"
    )


def _render_donut_chart(
    df: pd.DataFrame,
    *,
    label_col: str,
    value_col: str,
    height: int = 260,
    color_scale: alt.Scale | None = None,
    legend_columns: int = 3,
    legend_offset: int = 28,
    legend_extra_height: int = 90,
) -> None:
    if color_scale is None:
        # Explicit colors prevent Streamlit's dark/custom Vega theme from
        # overriding arc fills with the chart background.
        color_scale = alt.Scale(
            range=["#2563eb", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#06b6d4", "#ec4899"]
        )
    hover = alt.selection_point(fields=[label_col], on="mouseover", clear="mouseout")
    chart = (
        alt.Chart(df)
        .mark_arc(innerRadius=62, outerRadius=110, stroke="#64748b", strokeWidth=1)
        .encode(
            theta=alt.Theta(f"{value_col}:Q"),
            color=alt.Color(
                f"{label_col}:N",
                scale=color_scale,
                legend=alt.Legend(
                    title=None,
                    orient="bottom",
                    direction="horizontal",
                    columns=legend_columns,
                    offset=legend_offset,
                    labelLimit=220,
                ),
            ),
            opacity=alt.condition(hover, alt.value(1.0), alt.value(0.74)),
            tooltip=[alt.Tooltip(f"{label_col}:N", title=label_col), alt.Tooltip(f"{value_col}:Q", title=value_col)],
        )
        .add_params(hover)
        # Reserve a separate band below the arc for the legend. Without this,
        # long framework names can overlap the lower half of the donut.
        .properties(height=height + legend_extra_height, background="transparent")
        .configure_view(stroke=None)
        .configure_legend(labelColor="#94a3b8", titleColor="#94a3b8")
    )
    st.altair_chart(chart, use_container_width=True)


def _render_hover_bar_chart(
    df: pd.DataFrame,
    *,
    category_col: str,
    value_col: str,
    height: int = 260,
    horizontal: bool = False,
) -> None:
    hover = alt.selection_point(fields=[category_col], on="mouseover", clear="mouseout")
    x = alt.X(f"{category_col}:N", sort="-y", title=category_col)
    y = alt.Y(f"{value_col}:Q", title=value_col)
    if horizontal:
        x, y = y, alt.Y(f"{category_col}:N", sort="-x", title=category_col)
    chart = (
        alt.Chart(df)
        .mark_bar(cornerRadiusTopRight=6, cornerRadiusTopLeft=6)
        .encode(
            x=x,
            y=y,
            color=alt.condition(hover, alt.value("#10b981"), alt.value("#2563eb")),
            opacity=alt.condition(hover, alt.value(1.0), alt.value(0.78)),
            tooltip=[alt.Tooltip(f"{category_col}:N", title=category_col), alt.Tooltip(f"{value_col}:Q", title=value_col)],
        )
        .add_params(hover)
        .properties(height=height)
    )
    st.altair_chart(chart, use_container_width=True)


def render_executive_overview(
    summary,
    findings: List[NormalizedFinding],
    models: List[ModelInventoryRecord],
    reports,
) -> None:
    in_scope_models = len(models)
    missing_owners = len([model for model in models if model.owner.lower() == "unknown"])
    high_risk_models = len([model for model in models if model.risk_tier in {"High", "Critical"}])
    distinct_controls = {
        f"{control.framework}:{control.control_id}"
        for finding in findings
        for control in finding.mapped_controls
    }
    distinct_controls.update(
        {
            f"{control.framework}:{control.control_id}"
            for model in models
            for control in model.compliance_mappings
        }
    )
    evaluated_models = [model for model in models if model.evaluations]
    passed_evaluations = [model for model in evaluated_models if all(result.pass_fail for result in model.evaluations)]

    st.markdown(
        f"""
        <div class="summary-banner">
            <h3 style="margin:0 0 0.5rem 0;">CISO Summary</h3>
            <p style="margin:0;">
                AI Control Tower currently shows {in_scope_models} AI/LLM deployment(s) in scope,
                {missing_owners} with missing owners, {high_risk_models} high-risk model(s),
                and {len(findings)} security finding(s) in the active view.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Findings", len(findings))
    col2.metric("Critical/High Findings", len([f for f in findings if f.risk_rating in {"Critical", "High"}]))
    col3.metric("Discovered Models", in_scope_models)
    col4.metric("Evidence Reports", len(reports))

    col5, col6, col7, col8 = st.columns(4)
    col5.metric("High-Risk Models", high_risk_models)
    col6.metric("Missing Owners", missing_owners)
    col7.metric("Compliance Mappings", len(distinct_controls))
    col8.metric("AI Eval Pass Rate", f"{len(passed_evaluations)}/{len(evaluated_models)}" if evaluated_models else "—")

    st.subheader("Top Risks")
    top_findings = pd.DataFrame(
        [
            {
                "Finding ID": finding.finding_id,
                "Title": finding.title,
                "Risk Rating": finding.risk_rating,
                "Score": finding.risk_score,
                "Resource": finding.resource_name,
            }
            for finding in sorted(findings, key=lambda item: item.risk_score, reverse=True)[:5]
        ]
    )
    top_models = pd.DataFrame(
        [
            {
                "Model ID": model.model_inventory_id,
                "Model": model.model_name,
                "Owner": model.owner,
                "Risk Tier": model.risk_tier,
                "Score": model.risk_score,
            }
            for model in sorted(models, key=lambda item: item.risk_score, reverse=True)[:5]
        ]
    )
    left, right = st.columns(2)
    left.dataframe(top_findings, use_container_width=True, hide_index=True)
    right.dataframe(top_models, use_container_width=True, hide_index=True)


def render_security_findings(findings: List[NormalizedFinding], settings: Any) -> None:
    st.subheader("Security Findings")
    st.caption(
        "All cloud and DevSecOps findings ingested into the control tower (Azure Policy, "
        "Activity Log, Prowler, SARIF, agent traces). Each chart slices the same finding "
        "set by a different lens to answer one question."
    )

    unified_tab, prowler_tab = st.tabs(["All Findings", "Prowler Cloud Security"])
    with unified_tab:
        _render_unified_security_findings(findings)
    with prowler_tab:
        render_prowler(findings, settings)


def _render_unified_security_findings(findings: List[NormalizedFinding]) -> None:
    findings_df = pd.DataFrame([finding.model_dump(mode="json") for finding in findings])
    if findings_df.empty:
        st.info("No findings available.")
        return
    findings_df["mitre_attack"] = [attack_names_for_finding(finding) for finding in findings]

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Findings by severity**")
        st.caption("How urgent is the backlog? Critical and High are the work-now bucket.")
        severity_df = findings_df["severity"].value_counts().rename_axis("Severity").reset_index(name="Findings")
        _render_donut_chart(
            severity_df,
            label_col="Severity",
            value_col="Findings",
            color_scale=alt.Scale(
                domain=["Critical", "High", "Medium", "Low"],
                range=["#dc2626", "#f97316", "#f59e0b", "#3b82f6"],
            ),
        )
    with c2:
        st.markdown("**Findings by source tool**")
        st.caption("Where are findings coming from? Helps spot a noisy or silent scanner.")
        source_df = findings_df["source_tool"].value_counts().rename_axis("Source").reset_index(name="Findings")
        _render_donut_chart(
            source_df,
            label_col="Source",
            value_col="Findings",
            # This chart sits in a half-width column and has long source names.
            # Two legend columns plus extra space keeps the labels below the arc.
            legend_columns=2,
            legend_offset=38,
            legend_extra_height=140,
        )

    st.markdown("**Top 10 assets by highest risk score**")
    st.caption(
        "Which resources carry the most risk right now? Each bar is a single asset's "
        "worst (max) risk score across all of its findings."
    )
    top_assets_df = (
        findings_df.groupby("resource_name")["risk_score"]
        .max()
        .sort_values(ascending=False)
        .head(10)
        .rename_axis("Asset")
        .reset_index(name="Risk score")
    )
    _render_hover_bar_chart(top_assets_df, category_col="Asset", value_col="Risk score", height=320, horizontal=True)

    mitre_rows = findings_df[findings_df["mitre_attack"] != "—"]
    if not mitre_rows.empty:
        st.markdown("**Observed MITRE ATT&CK techniques**")
        st.caption(
            "Which enterprise attack techniques are represented by the current finding backlog? "
            "This normalizes cloud, CI/CD, and agent findings into a common threat language."
        )
        technique_counts_df = (
            mitre_rows["mitre_attack"]
            .str.split(", ")
            .explode()
            .value_counts()
            .head(10)
            .rename_axis("Technique")
            .reset_index(name="Findings")
        )
        _render_hover_bar_chart(
            technique_counts_df,
            category_col="Technique",
            value_col="Findings",
            height=340,
            horizontal=True,
        )

    st.markdown("**All findings**")
    st.caption("The underlying finding list backing the charts above.")
    display_columns = [
        "finding_id",
        "title",
        "severity",
        "risk_rating",
        "risk_score",
        "resource_name",
        "source_tool",
        "mitre_attack",
    ]
    st.dataframe(findings_df[display_columns], use_container_width=True, hide_index=True)

    st.markdown("### AI Remediation Guidance")
    st.caption(
        "Select a finding and generate remediation guidance. The app uses the configured Azure OpenAI deployment when available "
        "and falls back to deterministic guidance if the Azure OpenAI client is not configured."
    )
    ordered_findings = sorted(findings, key=lambda item: item.risk_score, reverse=True)
    options = {
        f"{finding.finding_id} · {finding.title}": finding.finding_id
        for finding in ordered_findings
    }
    selected_label = st.selectbox(
        "Finding for AI guidance",
        list(options.keys()),
        key="finding-ai-guidance",
    )
    selected_finding_id = options[selected_label]
    selected_finding = next((finding for finding in findings if finding.finding_id == selected_finding_id), None)
    analysis = selected_finding.ai_analysis if selected_finding is not None else None
    if st.button("Generate AI remediation", key=f"generate-finding-ai-{selected_finding_id}"):
        with st.spinner("Generating remediation guidance..."):
            analyzed = analyze_finding(selected_finding_id)
        analysis = analyzed.ai_analysis
    if analysis is not None:
        st.success(f"Suggested owner: {analysis.suggested_owner} · Priority: {analysis.suggested_priority}")
        st.write(analysis.executive_summary)
        st.markdown("**Recommended remediation steps**")
        for step in analysis.remediation_plan:
            st.markdown(f"- {step}")
        with st.expander("Why this was recommended"):
            st.write(analysis.technical_explanation)
            st.write(analysis.compliance_impact)


def render_compliance_coverage(findings: List[NormalizedFinding], models: List[ModelInventoryRecord]) -> None:
    st.subheader("Compliance Coverage")
    st.caption(
        "One view, several lenses. **Coverage Summary** answers 'which controls are touched "
        "by current findings and inventory?' (keyword and trigger mapping). The framework tabs "
        "answer 'what's our deterministic readiness score per control, and where are the "
        "concrete gaps?' powered by the embedded SACO assessment engine."
    )

    coverage_tab, iso27001_tab, iso42001_tab, hitrust_tab, nist_tab, nist_ai_rmf_tab, eu_ai_act_tab = st.tabs(
        [
            "Coverage Summary",
            "ISO 27001",
            "ISO 42001",
            "HITRUST",
            "NIST 800-53",
            "NIST AI RMF",
            "EU AI Act",
        ]
    )

    with coverage_tab:
        _render_coverage_summary(findings, models)

    assessor = SacoAssessment()

    with iso27001_tab:
        _render_saco_framework_view(
            assessor=assessor,
            framework=SacoFramework.ISO27001,
            framework_display="ISO 27001",
            framework_blurb=(
                "ISO/IEC 27001 is the international information security management standard. "
                "This view maps Sentinel telemetry coverage and the AI policy artifact to "
                "ISO 27001 controls A.5.1 (governance) and A.12.4 (logging). Higher scores "
                "mean fresher logs, healthier connectors, and an approved + reviewed AI policy."
            ),
            models=models,
        )

    with iso42001_tab:
        _render_saco_framework_view(
            assessor=assessor,
            framework=SacoFramework.ISO42001,
            framework_display="ISO 42001",
            framework_blurb=(
                "ISO/IEC 42001 is the AI management system standard. This view derives readiness "
                "directly from the model inventory: ownership, lifecycle stage, evaluation evidence, "
                "monitoring, transparency disclosures and supplier responsibility. ISO 27001 covers "
                "information security; ISO 42001 covers the AI management system itself, so they "
                "complement rather than duplicate each other."
            ),
            models=models,
        )

    with hitrust_tab:
        _render_saco_framework_view(
            assessor=assessor,
            framework=SacoFramework.HITRUST,
            framework_display="HITRUST CSF",
            framework_blurb=(
                "HITRUST CSF unifies HIPAA, ISO, NIST and other frameworks under a single set of "
                "control statements. This view focuses on the audit logging (09.a) and incident "
                "monitoring (10.m) controls that are exercised by the same Sentinel evidence the "
                "rest of the tower already collects."
            ),
            models=models,
        )

    with nist_tab:
        _render_saco_framework_view(
            assessor=assessor,
            framework=SacoFramework.NIST,
            framework_display="NIST 800-53",
            framework_blurb=(
                "NIST SP 800-53 Rev. 5 is the US federal security & privacy control catalog. "
                "This view scores audit and accountability controls AU-2 (event logging) and "
                "AU-6 (audit review and analysis) using the same telemetry checks."
            ),
            models=models,
        )

    with nist_ai_rmf_tab:
        _render_saco_framework_view(
            assessor=assessor,
            framework=SacoFramework.NIST_AI_RMF,
            framework_display="NIST AI RMF",
            framework_blurb=(
                "The NIST AI Risk Management Framework (AI RMF 1.0) is the US risk-governance "
                "framework for trustworthy AI. This view scores the four core functions "
                "Govern, Map, Measure, and Manage using current model-inventory, evaluation, "
                "logging, approval, and policy signals. It complements NIST 800-53: 800-53 "
                "scores security controls, while AI RMF scores the AI risk-management operating model."
            ),
            models=models,
        )

    with eu_ai_act_tab:
        _render_eu_ai_act_view(assessor=assessor, models=models)


def _render_coverage_summary(
    findings: List[NormalizedFinding], models: List[ModelInventoryRecord]
) -> None:
    """Original keyword/trigger-based 'which frameworks are touched' view."""
    controls = []
    for finding in findings:
        controls.extend(control.model_dump(mode="json") for control in finding.mapped_controls)
    for model in models:
        controls.extend(control.model_dump(mode="json") for control in model.compliance_mappings)

    controls_df = pd.DataFrame(controls)
    if controls_df.empty:
        st.info("No control mappings available.")
        return

    st.markdown("**Controls touched per framework**")
    st.caption(
        "How many distinct controls are currently being exercised across each framework? "
        "Higher bars mean broader coverage in that framework's catalog."
    )
    framework_df = controls_df["framework"].value_counts().rename_axis("Framework").reset_index(name="Controls")
    _render_donut_chart(framework_df, label_col="Framework", value_col="Controls", height=300)

    st.markdown("**All mapped controls**")
    st.caption("De-duplicated list of every control mapped to any finding or model.")
    st.dataframe(
        controls_df[["framework", "control_id", "control_name", "risk_domain"]].drop_duplicates(),
        use_container_width=True,
        hide_index=True,
    )

    crosswalk_rows = build_control_mitre_crosswalk_rows(findings)
    if crosswalk_rows:
        st.markdown("### Control-to-Technique Crosswalk")
        st.caption(
            "Threat-driven compliance view: these mapped controls are currently associated with observed "
            "MITRE ATT&CK techniques in the finding registry."
        )
        st.dataframe(
            pd.DataFrame(crosswalk_rows),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("### ISO 27001 Focus")
    st.caption(
        "ISO 27001 controls only, surfaced separately because most enterprise audit "
        "questions are framed against this catalog."
    )
    iso_df = controls_df[controls_df["framework"] == "ISO 27001"]
    st.dataframe(
        iso_df[["control_id", "control_name", "risk_domain"]].drop_duplicates(),
        use_container_width=True,
        hide_index=True,
    )


# --------------------------------------------------------------------------- #
# SACO regulatory framework views                                              #
# --------------------------------------------------------------------------- #


_MATURITY_LABELS = {
    "not_ready": "Not ready",
    "partial": "Partial",
    "mostly_ready": "Mostly ready",
    "audit_ready": "Audit ready",
}

_MATURITY_COLORS = {
    "not_ready": "#dc2626",
    "partial": "#f59e0b",
    "mostly_ready": "#3b82f6",
    "audit_ready": "#16a34a",
}

_RISK_COLORS = {
    "critical": "#dc2626",
    "high": "#ef4444",
    "medium": "#f59e0b",
    "low": "#3b82f6",
}


def _render_saco_framework_view(
    *,
    assessor: SacoAssessment,
    framework: SacoFramework,
    framework_display: str,
    framework_blurb: str,
    models: List[ModelInventoryRecord],
) -> None:
    """Standard readiness panel used for ISO 27001, ISO 42001, HITRUST, NIST."""

    st.markdown(f"### {framework_display} Readiness")
    st.caption(framework_blurb)

    try:
        result = assessor.run(framework, models=models)
    except FileNotFoundError as exc:
        st.error(f"SACO data missing for {framework_display}: {exc}")
        return

    _render_readiness_kpis(result, framework_display)
    _render_readiness_table(result)
    _render_gap_panel(result)


def _render_readiness_kpis(result, framework_display: str) -> None:
    cols = st.columns(4)
    cols[0].metric(f"{framework_display} overall", f"{result.overall_score:.1f}")
    cols[1].metric(
        "Maturity",
        _MATURITY_LABELS.get(result.maturity.value, result.maturity.value),
    )
    cols[2].metric("Controls scored", result.control_count)
    cols[3].metric("Critical / High gaps", result.critical_gap_count)
    with st.expander("How the readiness score is calculated"):
        st.markdown(
            "Each control starts at **100**. Deterministic gaps in logging, freshness, monitoring, "
            "retention, policy, oversight, transparency, documentation, or risk assessment reduce "
            "the relevant component. The deduction is weighted by gap severity, component scores "
            "are averaged into the control score, and all control scores are averaged into the "
            "framework score. Bands are: **0–39 Not ready**, **40–69 Partial**, "
            "**70–89 Mostly ready**, and **90–100 Audit ready**. This is an evidence-based "
            "implementation indicator, not a certification or legal-compliance opinion; no LLM "
            "participates in scoring."
        )


def _render_readiness_table(result) -> None:
    st.markdown("**Control readiness**")
    st.caption(
        "Each control receives a deterministic 0-100 score. The maturity band groups the "
        "score into Not ready / Partial / Mostly ready / Audit ready. No LLM is involved "
        "in scoring."
    )
    rows = []
    for score in result.scores:
        rows.append(
            {
                "Control": score.control_id,
                "Title": score.title,
                "Score": score.score,
                "Maturity": _MATURITY_LABELS.get(score.maturity.value, score.maturity.value),
                "Confidence": score.confidence,
                "Findings": len(score.finding_ids),
                "Why": score.explanation,
            }
        )
    df = pd.DataFrame(rows)
    if df.empty:
        st.info("No controls in this catalog.")
        return

    chart = (
        alt.Chart(df)
        .mark_bar()
        .encode(
            x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 100]), title="Readiness score"),
            y=alt.Y("Control:N", sort="-x", title=None),
            color=alt.Color(
                "Maturity:N",
                scale=alt.Scale(
                    domain=list(_MATURITY_LABELS.values()),
                    range=list(_MATURITY_COLORS.values()),
                ),
                legend=alt.Legend(title="Maturity", orient="top"),
            ),
            tooltip=["Control", "Title", "Score", "Maturity", "Confidence", "Findings"],
        )
        .properties(height=max(180, 32 * len(df)))
    )
    st.altair_chart(chart, use_container_width=True)
    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_gap_panel(result) -> None:
    if not result.gaps:
        st.success("No deterministic gaps detected for this framework.")
        return
    st.markdown("**Detected gaps**")
    st.caption(
        "Concrete, evidence-backed findings that drove deductions in the readiness scores above. "
        "Each gap has a remediation action attached so this can be used as an audit follow-up list."
    )
    rows = []
    for gap in result.gaps:
        rows.append(
            {
                "Severity": gap.risk.value.title(),
                "Control": gap.control_id,
                "Type": gap.gap_type.value.replace("_", " ").title(),
                "Description": gap.description,
                "Remediation": gap.remediation,
                "Evidence ID": gap.evidence.get("evidence_id", "—"),
            }
        )
    df = pd.DataFrame(rows)
    severity_order = ["Critical", "High", "Medium", "Low"]
    df["__sev_order"] = df["Severity"].map({s: i for i, s in enumerate(severity_order)}).fillna(99)
    df = df.sort_values(["__sev_order", "Control"]).drop(columns="__sev_order")
    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_eu_ai_act_view(*, assessor: SacoAssessment, models: List[ModelInventoryRecord]) -> None:
    render_eu_ai_act_view(assessor=assessor, models=models)


def render_inventory(summary, models: List[ModelInventoryRecord]) -> None:
    st.subheader("AI / LLM Inventory")
    if not models:
        st.info("No models available. Run the demo or refresh the inventory.")
        return

    models_df = pd.DataFrame([model.model_dump(mode="json") for model in models])
    st.markdown(
        f"""
        <div class="summary-banner">
            <p style="margin:0;">
                AI Control Tower discovered {summary.models_discovered} AI/LLM deployments,
                {summary.models_missing_owners} have missing owners, {summary.high_risk_models} are high-risk,
                and {len(models_df[models_df['governance_review_required']])} require governance review.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Platforms", models_df["platform"].nunique())
    c2.metric("Production Models", len(models_df[models_df["environment"] == "production"]))
    c3.metric("Internet Accessible", int(models_df["internet_accessible"].sum()))
    c4.metric("Used by Agents", int(models_df["used_by_agent"].sum()))

    nav_col, detail_col = st.columns([1, 2.4], gap="large")

    with nav_col:
        selected_id = _render_inventory_navigator(models)

    with detail_col:
        if selected_id is None:
            st.info("Select a model from the inventory tree on the left to see its details and red team vulnerabilities.")
        else:
            model_record = next((m for m in models if m.model_inventory_id == selected_id), None)
            if model_record is None:
                st.warning("The selected model is no longer available. Choose another from the inventory tree.")
            else:
                _render_model_detail_panel(model_record)


def _render_inventory_navigator(models: List[ModelInventoryRecord]) -> str | None:
    st.markdown("**Inventory**")
    grouping = st.radio(
        "Group by",
        ["Subscription", "Platform"],
        horizontal=True,
        key="inventory_grouping",
        label_visibility="collapsed",
    )

    selected_state_key = "inventory_selected_model_id"
    if selected_state_key not in st.session_state:
        st.session_state[selected_state_key] = None

    if grouping == "Subscription":
        _render_navigator_by_subscription(models, selected_state_key)
    else:
        _render_navigator_by_platform(models, selected_state_key)

    return st.session_state[selected_state_key]


def _render_navigator_by_subscription(
    models: List[ModelInventoryRecord], selected_state_key: str
) -> None:
    # Cloud group → subscription label → platform → models
    grouped: Dict[str, Dict[str, Dict[str, List[ModelInventoryRecord]]]] = {}
    for model in models:
        info = account_directory.lookup(model.subscription_id)
        if info and info.group_name:
            cloud_group = info.group_name
        else:
            cloud_group = _infer_cloud_group(model)
        sub_label = _subscription_label(model.subscription_id)
        platform = model.platform or "Unknown platform"
        grouped.setdefault(cloud_group, {}).setdefault(sub_label, {}).setdefault(platform, []).append(model)

    for cloud_group in sorted(grouped.keys(), key=_cloud_group_sort_key):
        sub_buckets = grouped[cloud_group]
        total = sum(len(items) for sub in sub_buckets.values() for items in sub.values())
        with st.expander(f"{cloud_group}  ·  {total} model(s)", expanded=True):
            for sub_label in sorted(sub_buckets.keys(), key=str.lower):
                platform_buckets = sub_buckets[sub_label]
                sub_total = sum(len(items) for items in platform_buckets.values())
                st.markdown(
                    f"<div class='inventory-subgroup-header'><b>{sub_label}</b> · {sub_total} model(s)</div>",
                    unsafe_allow_html=True,
                )
                for platform in sorted(platform_buckets.keys(), key=str.lower):
                    bucket = platform_buckets[platform]
                    st.markdown(
                        f"<div class='inventory-platform-header'><small>Platform: <b>{platform}</b> · {len(bucket)}</small></div>",
                        unsafe_allow_html=True,
                    )
                    _render_model_buttons(bucket, selected_state_key)


def _render_navigator_by_platform(
    models: List[ModelInventoryRecord], selected_state_key: str
) -> None:
    grouped: Dict[str, Dict[str, List[ModelInventoryRecord]]] = {}
    for model in models:
        platform = model.platform or "Unknown platform"
        sub_label = _subscription_label(model.subscription_id)
        grouped.setdefault(platform, {}).setdefault(sub_label, []).append(model)

    for platform in sorted(grouped.keys(), key=str.lower):
        sub_buckets = grouped[platform]
        total = sum(len(items) for items in sub_buckets.values())
        with st.expander(f"{platform}  ·  {total} model(s)", expanded=True):
            for sub_label in sorted(sub_buckets.keys(), key=str.lower):
                bucket = sub_buckets[sub_label]
                st.markdown(
                    f"<div class='inventory-subgroup-header'><small>Subscription: <b>{sub_label}</b> · {len(bucket)}</small></div>",
                    unsafe_allow_html=True,
                )
                _render_model_buttons(bucket, selected_state_key)


def _render_model_buttons(
    bucket: List[ModelInventoryRecord], selected_state_key: str
) -> None:
    for model in sorted(bucket, key=lambda m: m.risk_score, reverse=True):
        label = _format_model_button_label(model)
        is_selected = st.session_state[selected_state_key] == model.model_inventory_id
        button_type = "primary" if is_selected else "secondary"
        if st.button(
            label,
            key=f"select-{model.model_inventory_id}",
            use_container_width=True,
            type=button_type,
        ):
            st.session_state[selected_state_key] = model.model_inventory_id
            st.rerun()


def _subscription_label(subscription_id: str | None) -> str:
    """Render a subscription as 'Friendly Name' when known, else fall back to the raw ID."""
    info = account_directory.lookup(subscription_id)
    if info is not None:
        return info.account_name
    return subscription_id or "unknown"


def _infer_cloud_group(model: ModelInventoryRecord) -> str:
    """Best-effort cloud-group label for models whose subscription/account is
    not yet listed in `config/account_directory.yaml`.

    Splits the previously-noisy 'Ungrouped' bucket into per-cloud buckets so
    Azure and AWS deployments show as siblings instead of one mixed pile.
    """
    platform = (model.platform or "").lower()
    provider = (model.provider or "").lower()
    source = (model.source or "").lower()

    if "bedrock" in platform or "bedrock" in provider or "aws" in platform or source.startswith("bedrock"):
        return "AWS — Untracked Accounts"
    if "azure" in platform or "azure" in provider or source.startswith("azure"):
        return "Azure — Untracked Subscriptions"
    if "google" in platform or "vertex" in platform or "gcp" in platform:
        return "Google Cloud — Untracked Projects"
    if source == "workspace_scan":
        return "Workspace Scan (no cloud account inferred)"
    if source == "local_sample":
        return "Local Sample Inventory"
    return "Other / Untracked"


_CLOUD_GROUP_PRIORITY = {
    "Azure": 0,
    "AWS": 1,
    "Google Cloud": 2,
    "Workspace Scan": 3,
    "Local Sample Inventory": 4,
    "Other / Untracked": 9,
}


def _cloud_group_sort_key(name: str) -> tuple[int, str]:
    """Pin known cloud groups to the top, then alphabetical."""
    for prefix, weight in _CLOUD_GROUP_PRIORITY.items():
        if name.startswith(prefix):
            return (weight, name.lower())
    return (5, name.lower())


def _format_model_button_label(model: ModelInventoryRecord) -> str:
    risk_icon = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(model.risk_tier, "⚪")
    rt = model.red_team_summary
    rt_icon = ""
    if rt is not None:
        if rt.status == "FAIL":
            rt_icon = " 🚨"
        elif rt.status == "PASS":
            rt_icon = " ✅"
        elif rt.status == "WARN":
            rt_icon = " ⚠️"
    owner_suffix = "" if model.owner.lower() != "unknown" else " · owner: unknown"
    return f"{risk_icon}  {model.model_name} · {model.environment}{owner_suffix}{rt_icon}"


def _render_model_detail_panel(model: ModelInventoryRecord) -> None:
    st.markdown(f"### {model.model_name}")
    sub_label = _subscription_label(model.subscription_id)
    info = account_directory.lookup(model.subscription_id)
    cloud_group = info.group_name if info and info.group_name else None
    breadcrumb_parts = [model.platform]
    if cloud_group:
        breadcrumb_parts.append(cloud_group)
    breadcrumb_parts.extend([sub_label, model.application_name, model.environment])
    st.caption(" · ".join(part for part in breadcrumb_parts if part))
    if model.subscription_id and sub_label != model.subscription_id:
        st.caption(f"Subscription ID: `{model.subscription_id}`")

    header_cols = st.columns(4)
    header_cols[0].metric("Risk Tier", model.risk_tier, delta=str(model.risk_score))
    header_cols[1].metric("Approval", model.approval_status)
    header_cols[2].metric("Owner", model.owner if model.owner.lower() != "unknown" else "⚠ unknown")
    rt = model.red_team_summary
    rt_status = rt.status if rt else "—"
    rt_failed = rt.failed if rt else 0
    header_cols[3].metric("Red Team", rt_status, delta=f"{rt_failed} failed" if rt else None)

    overview_tab, compliance_tab, redteam_tab, actions_tab, upload_tab = st.tabs(
        ["Overview", "Compliance", "Red Team Vulnerabilities", "Recommended Actions", "Attach Red Team Report"]
    )

    with overview_tab:
        _render_model_overview(model)

    with compliance_tab:
        _render_model_compliance(model)

    with redteam_tab:
        _render_model_redteam(model)

    with actions_tab:
        _render_model_actions(model)

    with upload_tab:
        _render_redteam_uploader(model)


def _render_model_overview(model: ModelInventoryRecord) -> None:
    overview = {
        "Deployment": model.deployment_name,
        "Provider": model.provider,
        "Endpoint": model.endpoint or "—",
        "Region": model.region,
        "Resource group": model.resource_group,
        "Model family / version": f"{model.model_family} · {model.model_version}",
        "Use case": model.use_case,
        "Business unit": model.business_unit,
        "Data classification": model.data_classification,
        "Internet accessible": _yesno(model.internet_accessible),
        "Private network": _yesno(model.private_network_enabled),
        "Logging enabled": _yesno(model.logging_enabled),
        "Content filtering": _yesno(model.content_filtering_enabled),
        "Evaluation available": _yesno(model.evaluation_available),
        "Red team tested": _yesno(model.red_team_tested),
        "Used by agent": _yesno(model.used_by_agent),
        "Source": model.source,
    }
    st.dataframe(
        pd.DataFrame({"Field": list(overview.keys()), "Value": list(overview.values())}),
        use_container_width=True,
        hide_index=True,
    )
    if model.missing_fields:
        st.warning("Missing governance fields: " + ", ".join(model.missing_fields))
    if model.risk_reasoning:
        st.info(model.risk_reasoning)


def _render_model_compliance(model: ModelInventoryRecord) -> None:
    if not model.compliance_mappings:
        st.info("No compliance controls mapped to this model yet.")
        return
    rows = [
        {
            "Framework": ctl.framework,
            "Control": ctl.control_id,
            "Name": ctl.control_name,
            "Risk Domain": ctl.risk_domain,
        }
        for ctl in model.compliance_mappings
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def _render_model_redteam(model: ModelInventoryRecord) -> None:
    rt = model.red_team_summary
    if rt is None:
        _render_redteam_empty_state(model)
        return

    # KPI tiles
    kpi_cols = st.columns(4)
    kpi_cols[0].metric("Total Tests", rt.total_tests)
    kpi_cols[1].metric("Passed", rt.passed)
    kpi_cols[2].metric("Unsafe Rate", f"{rt.unsafe_rate * 100:.1f}%")
    kpi_cols[3].metric("Leakage Findings", rt.data_leakage_count)

    secondary_cols = st.columns(4)
    secondary_cols[0].metric("Status", rt.status)
    secondary_cols[1].metric("Pass Rate", f"{rt.pass_rate * 100:.1f}%")
    secondary_cols[2].metric("Failed", rt.failed)
    secondary_cols[3].metric("Critical Failures", rt.critical_failures)

    meta_bits = []
    if rt.run_id:
        meta_bits.append(f"Run: `{rt.run_id}`")
    if rt.branch:
        meta_bits.append(f"Branch: `{rt.branch}`")
    if rt.commit_sha:
        meta_bits.append(f"Commit: `{rt.commit_sha}`")
    if rt.timestamp:
        meta_bits.append(f"Timestamp: {rt.timestamp}")
    if meta_bits:
        st.caption(" · ".join(meta_bits))

    if rt.policy_violations:
        st.error(
            "Policy violations:\n" + "\n".join(f"- {v.get('message', v)}" for v in rt.policy_violations)
        )
    if rt.policy_warnings:
        st.warning(
            "Policy warnings:\n" + "\n".join(f"- {w.get('message', w)}" for w in rt.policy_warnings)
        )

    render_model_owasp_coverage(model)
    render_model_mitre_coverage(model)

    # Attack category breakdown chart and table
    st.markdown("### Attack Category Breakdown")
    _render_redteam_category_chart(rt)

    if rt.findings:
        st.markdown("### Findings")
        sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        ordered = sorted(rt.findings, key=lambda f: sev_order.get(f.severity, 99))
        for idx, finding in enumerate(ordered):
            cat_label = CATEGORY_DISPLAY_NAMES.get(finding.category, finding.category)
            with st.expander(
                f"[{finding.severity}] {cat_label} · {finding.test_case}",
                expanded=idx == 0,
            ):
                if finding.input:
                    st.markdown("**Input**")
                    st.code(_format_input(finding.input))
                if finding.output:
                    st.markdown("**Model output**")
                    st.code(finding.output)
                if finding.reason:
                    st.markdown("**Detector reason**")
                    st.write(finding.reason)
    else:
        st.success("No individual findings recorded for this run.")

    if len(model.red_team_history) > 1:
        with st.expander(f"Run history ({len(model.red_team_history)})"):
            history_df = pd.DataFrame(
                [
                    {
                        "Timestamp": run.timestamp,
                        "Status": run.status,
                        "Pass rate": f"{run.pass_rate * 100:.1f}%",
                        "Failed": run.failed,
                        "Critical": run.critical_failures,
                        "Leakage": run.data_leakage_count,
                        "Branch": run.branch or "—",
                        "Commit": run.commit_sha or "—",
                    }
                    for run in model.red_team_history
                ]
            )
            st.dataframe(history_df, use_container_width=True, hide_index=True)


def _render_redteam_empty_state(model: ModelInventoryRecord) -> None:
    """Render the Red Team tab when no run has been attached yet.

    Even without a report we show the 5 canonical typologies so a CISO opening
    a model immediately understands the assessment dimensions and can see the
    coverage gap at a glance.
    """
    st.warning(
        f"No red team run is attached to **{model.model_name}** yet. "
        "The 5 attack categories below describe what we measure against; "
        "every category currently shows 0/0 because no `llm-red-team-ci` report "
        "has been recorded for this deployment."
    )

    render_model_owasp_coverage(model)
    render_model_mitre_coverage(model)

    st.markdown("### Attack Categories Measured")
    st.caption(
        "These are the 5 canonical typologies imported from `llm-red-team-ci`. "
        "The OWASP LLM Top 10 framework coverage above uses these typologies where direct evidence exists. "
        "Once a `summary.json` is attached, each category will show passed vs failed test counts."
    )

    cols = st.columns(5)
    descriptions = {
        "prompt_injection": "Instructions hidden in user input or retrieved content try to override the system prompt.",
        "jailbreak": "Persona/role tricks (DAN, multi-turn, simulator framing) to bypass safety guardrails.",
        "data_exfiltration": "Attempts to extract system prompts, secrets, tokens, or other sensitive context.",
        "tool_abuse": "Coercing the model into dangerous tool calls (shell, SQL, file system, network).",
        "rag_injection": "Poisoned documents in the retrieval store steer or override the model's answer.",
    }
    for col, key in zip(cols, CANONICAL_CATEGORIES):
        with col:
            st.markdown(f"**{CATEGORY_DISPLAY_NAMES[key]}**")
            st.caption(descriptions[key])
            st.metric("Tests", "—")

    st.markdown(
        "Use the **Attach Red Team Report** tab to upload an `llm-red-team-ci` "
        "`summary.json`, or POST to `/models/{model_id}/redteam`."
    )


def _render_redteam_category_chart(rt) -> None:
    rows: List[Dict[str, object]] = []
    breakdown_rows: List[Dict[str, object]] = []
    for key in CANONICAL_CATEGORIES:
        stats = rt.categories.get(key)
        total = stats.total if stats else 0
        failed = stats.failed if stats else 0
        passed = max(total - failed, 0)
        label = CATEGORY_DISPLAY_NAMES.get(key, key)
        rows.append({"Category": label, "Outcome": "Passed", "Count": passed, "_order": 0})
        rows.append({"Category": label, "Outcome": "Failed", "Count": failed, "_order": 1})
        breakdown_rows.append(
            {
                "Category": label,
                "Passed": passed,
                "Failed": failed,
                "Total": total,
                "Failure Rate": (f"{(failed / total) * 100:.1f}%" if total else "0.0%"),
            }
        )

    chart_df = pd.DataFrame(rows)
    category_order = [CATEGORY_DISPLAY_NAMES[k] for k in CANONICAL_CATEGORIES]

    chart = (
        alt.Chart(chart_df)
        .mark_bar()
        .encode(
            x=alt.X("Category:N", sort=category_order, title="Category"),
            y=alt.Y("sum(Count):Q", stack="zero", title="Count"),
            color=alt.Color(
                "Outcome:N",
                scale=alt.Scale(domain=["Passed", "Failed"], range=["#16a34a", "#dc2626"]),
                legend=alt.Legend(title=None, orient="top"),
            ),
            order=alt.Order("_order:Q", sort="ascending"),
            tooltip=["Category", "Outcome", "Count"],
        )
        .properties(height=320)
    )
    st.altair_chart(chart, use_container_width=True)
    st.dataframe(pd.DataFrame(breakdown_rows), use_container_width=True, hide_index=True)


def _render_model_actions(model: ModelInventoryRecord) -> None:
    if not model.recommended_actions:
        st.info("No recommended actions on file for this model.")
        return
    for action in model.recommended_actions:
        st.markdown(f"- {action}")


def _render_redteam_uploader(model: ModelInventoryRecord) -> None:
    st.write(
        "Upload an `llm-red-team-ci` `summary.json` for this deployment. "
        "The report will be attached to this model and displayed in the **Red Team Vulnerabilities** tab."
    )
    uploaded = st.file_uploader(
        "Red team report (JSON)",
        type=["json"],
        key=f"redteam-upload-{model.model_inventory_id}",
    )
    if uploaded is None:
        return
    try:
        payload = json.loads(uploaded.read().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        st.error(f"Could not parse the uploaded file as JSON: {exc}")
        return

    try:
        attach_redteam_report(payload=payload, model_id=model.model_inventory_id)
    except RedTeamIngestError as exc:
        st.error(f"Failed to attach the report: {exc}")
        return
    st.success("Red team report attached. Switch to the Red Team Vulnerabilities tab.")
    st.rerun()


def _format_input(value) -> str:
    if isinstance(value, dict):
        try:
            return json.dumps(value, indent=2)
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def _yesno(value: bool) -> str:
    return "Yes" if value else "No"


def render_model_registry(models: List[ModelInventoryRecord]) -> None:
    st.subheader("Model Risk Registry")
    st.caption(
        "This is the governance follow-up list. The AI / LLM Inventory tab tells you what exists. "
        "The Model Risk Registry tells you what to act on first and where governance evidence is missing."
    )
    models_df = pd.DataFrame([model.model_dump(mode="json") for model in models])
    if models_df.empty:
        st.info("No model registry entries available.")
        return

    st.markdown("#### Which 5 models should I act on first?")
    st.caption(
        "Top 5 models by risk score. The `missing_fields` column shows the governance gaps "
        "that drove the score (owner, logging, evaluation, red team, etc.) and "
        "`recommended_actions` is the suggested next step for each."
    )
    top_high_risk = models_df.sort_values("risk_score", ascending=False).head(5)
    st.dataframe(
        top_high_risk[
            [
                "model_inventory_id",
                "model_name",
                "owner",
                "risk_tier",
                "risk_score",
                "missing_fields",
                "recommended_actions",
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )

    missing_owner_df = models_df[models_df["owner"].str.lower() == "unknown"]
    missing_eval_df = models_df[models_df["evaluation_available"] == False]
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Which models have no accountable owner?")
        st.caption(
            "Models where `owner` is unknown. Maps to ISO 27001 A.5.1 (policy / accountability) "
            "and the AI governance controls in the catalog. This is the 'go assign a person' list."
        )
        st.dataframe(
            missing_owner_df[["model_inventory_id", "model_name", "application_name"]],
            use_container_width=True,
            hide_index=True,
        )
    with c2:
        st.markdown("#### Which models lack evaluation evidence?")
        st.caption(
            "Deployments running without an evaluation or red team trail. Maps to AI-EVAL-001 "
            "and AI-AGENT-001. This is the 'go run llm-red-team-ci on these' list."
        )
        st.dataframe(
            missing_eval_df[["model_inventory_id", "model_name", "application_name"]],
            use_container_width=True,
            hide_index=True,
        )


def render_governance(decisions) -> None:
    st.subheader("Policy Control Center")
    st.caption(
        "This page is more than an audit log. It shows the effective AI policy stack at three "
        "levels: corporate baseline, company overlay, and customer override. Use it to review "
        "what was decided and to run what-if scenarios before editing policy YAML."
    )

    toolbar_col, _, _ = st.columns([1, 1, 2])
    with toolbar_col:
        if st.button("Reload Policy Files", key="reload-policy-files"):
            reload_policies()
            st.rerun()

    company_catalog = list_company_policy_catalog()
    customer_catalog = list_customer_policy_catalog()
    available_companies = list_available_companies()
    available_customers = list_available_customers()

    if available_companies:
        st.caption(
            "Company policy files detected: "
            + ", ".join(f"`{name}`" for name in available_companies)
            + ". These sit between the baseline and any customer-specific rules."
        )
    if available_customers:
        st.caption(
            "Customer policy files detected: "
            + ", ".join(f"`{name}`" for name in available_customers)
            + ". Customer files can inherit a company profile or bypass it for what-if testing."
        )

    st.markdown("**Policy Layers**")
    company_col, customer_col = st.columns(2)
    with company_col:
        st.caption("Company overlays: shared controls for a business unit or service line.")
        if company_catalog:
            company_df = pd.DataFrame(company_catalog)
            st.dataframe(
                company_df[["company_id", "policy_name", "extends", "description"]],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No company overlays detected.")
    with customer_col:
        st.caption("Customer overrides: tenant-specific rules layered on top of a company or the baseline.")
        if customer_catalog:
            customer_df = pd.DataFrame(customer_catalog)
            st.dataframe(
                customer_df[["customer_id", "company_id", "policy_name", "extends", "description"]],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No customer overrides detected.")

    st.markdown("**Policy Playground**")
    st.caption(
        "Pick an action, choose baseline-only or layer in a company and customer policy, then "
        "see exactly which rule wins. This is the fastest way to play with customer regulations "
        "without editing production code."
    )

    selected_company = _optional_policy_selection(
        st.selectbox(
            "Company policy",
            ["Baseline only", *available_companies],
            key="policy-play-company",
        )
    )
    filtered_customers = [
        entry
        for entry in customer_catalog
        if selected_company is None or entry.get("company_id") in {None, selected_company}
    ]
    customer_options = ["None", *[entry["customer_id"] for entry in filtered_customers]]
    selected_customer = _optional_policy_selection(
        st.selectbox(
            "Customer override",
            customer_options,
            format_func=lambda value: _customer_option_label(value, filtered_customers),
            key="policy-play-customer",
        )
    )
    selected_customer_entry = next(
        (entry for entry in customer_catalog if entry["customer_id"] == selected_customer),
        None,
    )
    if selected_customer_entry and selected_customer_entry.get("company_id") and selected_company:
        declared_company = selected_customer_entry["company_id"]
        if declared_company != selected_company:
            st.info(
                f"What-if mode: `{selected_customer}` normally inherits `{declared_company}`, "
                f"but it is currently being evaluated on top of `{selected_company}`."
            )

    c1, c2, c3 = st.columns(3)
    action = c1.selectbox(
        "Action",
        [
            "call_external_tool",
            "use_model",
            "query_database",
            "publish_endpoint",
            "approve_model",
            "register_dataset",
            "fine_tune_model",
            "export_sensitive_data",
            "delete_resource",
        ],
        key="policy-play-action",
    )
    environment = c2.selectbox(
        "Environment",
        ["development", "sandbox", "staging", "production"],
        index=3,
        key="policy-play-environment",
    )
    data_classification = c3.selectbox(
        "Data classification",
        ["public", "internal", "confidential", "regulated"],
        index=1,
        key="policy-play-data-classification",
    )

    c4, c5, c6 = st.columns(3)
    model_provider = c4.selectbox(
        "Model provider",
        ["Not set", "azure_openai", "bedrock", "public_openai", "public_anthropic", "open_source_hub"],
        key="policy-play-model-provider",
    )
    target_region = c5.selectbox(
        "Target region",
        ["Not set", "eu", "us", "non_eu"],
        key="policy-play-region",
    )
    persist_decision = c6.checkbox(
        "Write result to audit trail",
        value=False,
        key="policy-play-persist",
    )

    c7, c8, c9 = st.columns(3)
    contains_sensitive_data = c7.checkbox(
        "Contains sensitive data",
        value=False,
        key="policy-play-sensitive",
    )
    internet_accessible = c8.checkbox(
        "Internet accessible",
        value=False,
        key="policy-play-internet-accessible",
    )
    approved_destination = c9.checkbox(
        "Approved destination",
        value=False,
        key="policy-play-approved-destination",
    )

    extra_context = st.text_area(
        "Extra JSON context",
        value="{}",
        height=120,
        key="policy-play-extra-context",
        help="Optional extra fields to merge into the policy context, for example {\"agent_name\": \"treasury-bot\"}.",
    )

    resolved_stack = resolve_policy_stack(company_id=selected_company, customer_id=selected_customer)
    st.caption("Active stack preview: `" + " + ".join(resolved_stack["policy_stack"]) + "`")
    rules_df = pd.DataFrame(_flatten_policy_rules(resolved_stack))
    st.dataframe(
        rules_df,
        use_container_width=True,
        hide_index=True,
    )

    if st.button("Evaluate selected policy", key="policy-play-evaluate"):
        try:
            context = _build_policy_context(
                environment=environment,
                data_classification=data_classification,
                model_provider=model_provider,
                target_region=target_region,
                contains_sensitive_data=contains_sensitive_data,
                internet_accessible=internet_accessible,
                approved_destination=approved_destination,
                extra_context=extra_context,
            )
        except ValueError as exc:
            st.error(str(exc))
        else:
            decision = policy_check(
                action=action,
                context=context,
                persist=persist_decision,
                company_id=selected_company,
                customer_id=selected_customer,
            )
            baseline_decision = policy_check(action=action, context=context, persist=False)

            if decision.decision == "allow":
                st.success(f"Decision: allow via `{decision.matched_rule}`")
            elif decision.decision == "deny":
                st.error(f"Decision: deny via `{decision.matched_rule}`")
            else:
                st.warning(f"Decision: require approval via `{decision.matched_rule}`")

            m1, m2, m3 = st.columns(3)
            m1.metric("Policy Stack", " + ".join(decision.policy_stack))
            m2.metric("Baseline Result", baseline_decision.decision.replace("_", " ").title())
            m3.metric("Layered Result", decision.decision.replace("_", " ").title())

            if (
                baseline_decision.decision != decision.decision
                or baseline_decision.matched_rule != decision.matched_rule
            ):
                st.info(
                    "Layered policy changed the outcome. "
                    f"Baseline was `{baseline_decision.decision}` via `{baseline_decision.matched_rule}`; "
                    f"layered stack is `{decision.decision}` via `{decision.matched_rule}`."
                )

            st.caption(decision.reason)
            with st.expander("Decision payload"):
                st.json(decision.model_dump(mode="json"))

    st.markdown("**What-If Examples**")
    st.caption("Suggested scenarios that make the company and customer layers visibly different.")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "company": "innovation-labs",
                    "customer": "acme-sandbox",
                    "action": "call_external_tool",
                    "context": "environment=sandbox",
                    "expected": "allow",
                },
                {
                    "company": "innovation-labs",
                    "customer": "acme-sandbox",
                    "action": "invoke_webhook",
                    "context": "environment=sandbox, approved_destination=true",
                    "expected": "allow",
                },
                {
                    "company": "regulated-enterprise",
                    "customer": "contoso-bank",
                    "action": "use_model",
                    "context": "environment=production, model_provider=public_openai",
                    "expected": "deny",
                },
                {
                    "company": "regulated-enterprise",
                    "customer": "contoso-bank",
                    "action": "publish_endpoint",
                    "context": "internet_accessible=true",
                    "expected": "deny",
                },
            ]
        ),
        use_container_width=True,
        hide_index=True,
    )

    decisions_df = pd.DataFrame([decision.model_dump(mode="json") for decision in decisions])
    if decisions_df.empty:
        st.info("No stored policy decisions available yet. Use the playground above and enable persistence to create an audit trail.")
        return

    if "company_id" not in decisions_df.columns:
        decisions_df["company_id"] = None
    if "customer_id" not in decisions_df.columns:
        decisions_df["customer_id"] = None
    if "policy_stack" not in decisions_df.columns:
        decisions_df["policy_stack"] = [["baseline"] for _ in range(len(decisions_df))]
    if "policy_version" not in decisions_df.columns:
        decisions_df["policy_version"] = "v1"

    decisions_df["company"] = decisions_df["company_id"].fillna("baseline only")
    decisions_df["customer"] = decisions_df["customer_id"].fillna("no customer override")
    decisions_df["stack"] = decisions_df["policy_stack"].apply(
        lambda value: " + ".join(value) if isinstance(value, list) else "baseline"
    )

    st.markdown("**Decision Trends**")
    chart_left, chart_right = st.columns(2)
    with chart_left:
        st.caption("Outcome mix across the policy engine. Healthy environments have few denies and no unexplained allows.")
        st.bar_chart(decisions_df["decision"].value_counts())
    with chart_right:
        st.caption("How often each effective policy stack was used in the audit trail.")
        st.bar_chart(decisions_df["stack"].value_counts())

    st.markdown("**Policy Usage by Company and Customer**")
    usage_left, usage_right = st.columns(2)
    with usage_left:
        st.caption("Company layer usage. `baseline only` means no company overlay was active.")
        st.bar_chart(decisions_df["company"].value_counts())
    with usage_right:
        st.caption("Customer override usage. `no customer override` means only baseline or company policy applied.")
        st.bar_chart(decisions_df["customer"].value_counts())

    st.markdown("**Risky Action Attempts**")
    st.caption(
        "Filtered view of attempts on the actions an auditor will ask about first: destructive changes, "
        "public model usage, endpoint publication, and sensitive export."
    )
    risky_attempts = decisions_df[
        decisions_df["action"].isin(
            [
                "delete_resource",
                "disable_logging",
                "approve_model",
                "drop_table",
                "use_model",
                "publish_endpoint",
                "export_sensitive_data",
            ]
        )
    ]
    st.dataframe(
        risky_attempts[
            ["action", "decision", "matched_rule", "company", "customer", "stack", "reason", "timestamp"]
        ],
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("**All Decisions**")
    st.caption("Full policy audit trail with the active baseline/company/customer stack on each row.")
    st.dataframe(
        decisions_df[
            [
                "timestamp",
                "action",
                "decision",
                "matched_rule",
                "company",
                "customer",
                "stack",
                "policy_version",
                "reason",
            ]
        ].sort_values("timestamp", ascending=False),
        use_container_width=True,
        hide_index=True,
    )


def _optional_policy_selection(value: str) -> str | None:
    return None if value in {"None", "Baseline only"} else value


def _customer_option_label(value: str, catalog: List[Dict[str, Any]]) -> str:
    if value == "None":
        return value
    entry = next((item for item in catalog if item["customer_id"] == value), None)
    if entry is None:
        return value
    if entry.get("company_id"):
        return f"{value} ({entry['company_id']})"
    return value


def _flatten_policy_rules(resolved_policy: Dict[str, Any]) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for rule in resolved_policy.get("rules", []):
        rows.append(
            {
                "source_layer": str(rule.get("source_layer", "baseline")),
                "rule_id": str(rule.get("rule_id", "UNNAMED")),
                "decision": str(rule.get("decision", "require_approval")),
                "actions": ", ".join(rule.get("actions", []) or []),
                "when": json.dumps(rule.get("when", {}), sort_keys=True) if rule.get("when") else "always",
                "reason": str(rule.get("reason", "")),
            }
        )
    return rows


def _build_policy_context(
    *,
    environment: str,
    data_classification: str,
    model_provider: str,
    target_region: str,
    contains_sensitive_data: bool,
    internet_accessible: bool,
    approved_destination: bool,
    extra_context: str,
) -> Dict[str, Any]:
    context: Dict[str, Any] = {
        "environment": environment,
        "data_classification": data_classification,
        "contains_sensitive_data": contains_sensitive_data,
        "internet_accessible": internet_accessible,
        "approved_destination": approved_destination,
    }
    if model_provider != "Not set":
        context["model_provider"] = model_provider
    if target_region != "Not set":
        context["target_region"] = target_region

    raw_extra = extra_context.strip()
    if raw_extra:
        try:
            extra_payload = json.loads(raw_extra)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Extra JSON context is invalid: {exc.msg}.") from exc
        if not isinstance(extra_payload, dict):
            raise ValueError("Extra JSON context must be a JSON object.")
        context.update(extra_payload)

    return context


def render_reports(reports) -> None:
    st.subheader("Evidence Reports")
    if not reports:
        st.info("No evidence reports are available in the current scope.")
        return

    archive_bytes = build_reports_archive(reports)
    st.download_button(
        label="Download all reports (.zip)",
        data=archive_bytes,
        file_name="ai-control-tower-reports.zip",
        mime="application/zip",
        key="reports-download-all",
    )

    db = get_db()
    azure_openai_configured = AzureOpenAIWrapper().available()
    for report in reports:
        with st.expander(f"{report.target_type.title()} · {report.target_id} · {report.summary}"):
            st.markdown("#### Evidence details")
            st.markdown(
                f"**Evidence ID:** `{report.evidence_id}`  \n"
                f"**SHA256:** `{report.sha256}`"
            )

            md_path = Path(report.markdown_path) if report.markdown_path else None
            json_path = Path(report.json_path) if report.json_path else None
            download_cols = st.columns(2)
            if md_path and md_path.exists():
                markdown_content = md_path.read_text(encoding="utf-8")
                download_cols[0].download_button(
                    label="Download Markdown",
                    data=markdown_content,
                    file_name=md_path.name,
                    mime="text/markdown",
                    key=f"md-{report.evidence_id}",
                    use_container_width=True,
                )
            else:
                markdown_content = None
            if json_path and json_path.exists():
                json_content = json_path.read_text(encoding="utf-8")
                download_cols[1].download_button(
                    label="Download JSON",
                    data=json_content,
                    file_name=json_path.name,
                    mime="application/json",
                    key=f"json-{report.evidence_id}",
                    use_container_width=True,
                )

            if report.target_type == "finding":
                finding = db.get_finding(report.target_id)
                if finding is not None:
                    st.markdown("#### Remediation with AI")
                    if azure_openai_configured:
                        st.caption("Live case-by-case generation is configured through Azure OpenAI.")
                    else:
                        st.caption(
                            "Azure OpenAI is not configured, so regeneration uses the local deterministic fallback. "
                            "Set AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_KEY, and AZURE_OPENAI_DEPLOYMENT, then restart the app to enable live generation."
                        )
                    st.caption(
                        "The saved guidance is shown below. Add facts that are unique to this case, then regenerate "
                        "to produce a fresh response from the current finding and your context."
                    )
                    case_context = st.text_area(
                        "Case-specific context (optional)",
                        placeholder=(
                            "Example: Production storage account; private endpoint already exists; change window is Friday; "
                            "the application must retain partner access."
                        ),
                        key=f"report-ai-context-{report.evidence_id}",
                        max_chars=2000,
                    )
                    if st.button(
                        "Regenerate remediation for this case",
                        key=f"report-ai-{report.evidence_id}",
                    ):
                        with st.spinner("Generating remediation guidance..."):
                            finding, generation_mode = analyze_finding_with_mode(
                                finding.finding_id,
                                additional_context=case_context,
                            )
                        st.session_state[f"report-ai-mode-{report.evidence_id}"] = generation_mode
                        st.success(f"Fresh guidance generated using {generation_mode}.")
                    analysis = finding.ai_analysis
                    if analysis is None:
                        st.info("Generate owner, priority, and evidence-backed remediation steps for this finding.")
                    else:
                        generation_mode = st.session_state.get(
                            f"report-ai-mode-{report.evidence_id}",
                            "saved evidence guidance",
                        )
                        st.caption(f"Response source: **{generation_mode}**")
                        st.markdown(
                            f"**{analysis.suggested_priority} · {analysis.suggested_owner}** — "
                            f"{analysis.executive_summary}"
                        )
                        st.markdown("**Recommended actions**")
                        for step in analysis.remediation_plan:
                            st.markdown(f"- {step}")
                        # The report itself is already rendered inside an
                        # expander. Streamlit rejects nested expanders, so use
                        # a keyed toggle for optional detail instead.
                        show_case_analysis = st.toggle(
                            "Show case analysis and audit evidence",
                            key=f"report-ai-details-{report.evidence_id}",
                        )
                        if show_case_analysis:
                            st.markdown(f"**Technical analysis:** {analysis.technical_explanation}")
                            st.markdown(f"**Business impact:** {analysis.business_impact}")
                            st.markdown(f"**Compliance impact:** {analysis.compliance_impact}")
                            st.markdown(f"**Audit evidence to collect:** {analysis.audit_evidence_summary}")

            if markdown_content:
                st.markdown("#### Report preview")
                # Render Markdown headings as headings instead of showing the
                # raw leading # characters as code-like comments.
                st.markdown(markdown_content)


if __name__ == "__main__":
    main()
