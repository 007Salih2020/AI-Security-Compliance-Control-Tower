"""Portfolio-level LLM Red Team view.

Complements the per-model `Red Team Vulnerabilities` tab inside AI/LLM
Inventory by aggregating every llm-red-team-ci report attached to the
inventory into one organisation-wide view:

  * coverage (which models have a report, which don't)
  * cross-model attack-category breakdown
  * pass/fail trend across all runs
  * recent runs feed
  * direct uploader to attach a summary.json to any model

Reads from the inventory db.get_models() so it stays in sync with whatever
was ingested by `scanners/redteam_ingest.py`.
"""

from __future__ import annotations

import json
from typing import Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from app.database import get_db
from app.models import ModelInventoryRecord
from app.services import attach_redteam_report
from dashboard.atlas_view import render_mitre_atlas
from dashboard.owasp_llm_top10 import render_portfolio_owasp_view
from scanners.redteam_ingest import (
    CANONICAL_CATEGORIES,
    CATEGORY_DISPLAY_NAMES,
    RedTeamIngestError,
)


_STATUS_ICON = {"PASS": "✅", "WARN": "⚠️", "FAIL": "🚨"}


def render_redteam_portfolio(
    models: List[ModelInventoryRecord] | None = None,
    findings=None,
) -> None:
    st.subheader("Red Team Posture")
    st.caption(
        "Org-wide adversarial-testing posture. Aggregates every "
        "`llm-red-team-ci` `summary.json` attached to the model inventory "
        "into one CISO view: OWASP LLM Top 10 coverage, "
        "MITRE ATLAS classification, cross-model attack-category breakdown, recent runs, and the deployments still missing a red-team report. "
        "The standalone `llm-red-team-ci` UI is the engineer's per-run viewer; "
        "this page is the program-level lens. Per-model finding traces live "
        "under **AI / LLM Inventory → Red Team Vulnerabilities**."
    )

    if models is None or findings is None:
        db = get_db()
        models = db.get_models()
        findings = db.get_findings()
    if not models:
        st.info("No models in the inventory yet. Run the demo or refresh to populate.")
        return

    tested, untested = _split_by_coverage(models)

    _render_coverage_kpis(models, tested, untested)
    st.divider()

    if not tested:
        st.warning(
            "No model in the inventory has a red-team report attached yet. "
            "Use the **Attach a report** section below to upload an "
            "`llm-red-team-ci` `summary.json`, or run the CI pipeline against a "
            "deployment to populate this view automatically."
        )
        tab_owasp, tab_atlas, tab_categories, tab_coverage, tab_upload = st.tabs(
            ["OWASP LLM Top 10", "MITRE ATLAS", "Attack categories", "Coverage gap", "Attach a report"]
        )

        with tab_owasp:
            render_portfolio_owasp_view(models, findings)

        with tab_atlas:
            render_mitre_atlas(models, findings)

        with tab_categories:
            _render_typology_skeleton()

        with tab_coverage:
            _render_coverage_gap(untested)

        with tab_upload:
            _render_uploader(models)
        return

    tab_owasp, tab_atlas, tab_categories, tab_recent, tab_coverage, tab_upload = st.tabs(
        ["OWASP LLM Top 10", "MITRE ATLAS", "Attack categories", "Recent runs", "Coverage gap", "Attach a report"]
    )

    with tab_owasp:
        render_portfolio_owasp_view(models, findings)

    with tab_atlas:
        render_mitre_atlas(models, findings)

    with tab_categories:
        _render_category_breakdown(tested)

    with tab_recent:
        _render_recent_runs(tested)

    with tab_coverage:
        _render_coverage_gap(untested)

    with tab_upload:
        _render_uploader(models)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _split_by_coverage(
    models: List[ModelInventoryRecord],
) -> tuple[List[ModelInventoryRecord], List[ModelInventoryRecord]]:
    tested = [m for m in models if m.red_team_summary is not None]
    untested = [m for m in models if m.red_team_summary is None]
    return tested, untested


def _render_coverage_kpis(
    all_models: List[ModelInventoryRecord],
    tested: List[ModelInventoryRecord],
    untested: List[ModelInventoryRecord],
) -> None:
    total_tests = sum(m.red_team_summary.total_tests for m in tested)
    total_failed = sum(m.red_team_summary.failed for m in tested)
    total_critical = sum(m.red_team_summary.critical_failures for m in tested)
    total_leakage = sum(m.red_team_summary.data_leakage_count for m in tested)
    overall_pass_rate = (
        (1 - total_failed / total_tests) * 100 if total_tests else 0.0
    )

    fail_models = [m for m in tested if m.red_team_summary.status == "FAIL"]

    cols = st.columns(4)
    cols[0].metric("Models in scope", len(all_models))
    cols[1].metric(
        "Models tested",
        len(tested),
        delta=f"{len(untested)} untested",
        delta_color="inverse",
    )
    cols[2].metric("Aggregate tests run", total_tests)
    cols[3].metric(
        "Aggregate pass rate",
        f"{overall_pass_rate:.1f}%",
        delta=f"{total_failed} failed",
        delta_color="inverse" if total_failed else "off",
    )

    cols2 = st.columns(4)
    cols2[0].metric("Models with FAIL", len(fail_models))
    cols2[1].metric("Critical failures", total_critical)
    cols2[2].metric("Leakage findings", total_leakage)
    coverage_pct = (len(tested) / len(all_models)) * 100 if all_models else 0
    cols2[3].metric("Coverage", f"{coverage_pct:.0f}%")


def _render_category_breakdown(tested: List[ModelInventoryRecord]) -> None:
    """Stacked bar across the 5 canonical typologies, summed across models."""

    st.markdown("**How does each attack category perform across the org?**")
    st.caption(
        "For each typology, the bar shows passed vs failed test counts summed "
        "across every red-team report we have. Use this to spot the typology "
        "your AI fleet is weakest against."
    )

    rows: List[Dict[str, object]] = []
    breakdown_rows: List[Dict[str, object]] = []
    for key in CANONICAL_CATEGORIES:
        passed = 0
        failed = 0
        total = 0
        for model in tested:
            stats = model.red_team_summary.categories.get(key)
            if not stats:
                continue
            total += stats.total
            failed += stats.failed
            passed += max(stats.total - stats.failed, 0)
        label = CATEGORY_DISPLAY_NAMES[key]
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


def _render_recent_runs(tested: List[ModelInventoryRecord]) -> None:
    st.markdown("**Most recent runs across all models**")
    st.caption(
        "Latest red-team summary attached to each model. Sorted by timestamp; "
        "click into AI / LLM Inventory → Red Team Vulnerabilities for the full "
        "finding traces."
    )

    rows = []
    for model in tested:
        rt = model.red_team_summary
        rows.append(
            {
                "Status": f"{_STATUS_ICON.get(rt.status, '')} {rt.status}",
                "Model": model.model_name,
                "Environment": model.environment,
                "Timestamp": rt.timestamp or "—",
                "Pass rate": f"{rt.pass_rate * 100:.1f}%",
                "Tests": rt.total_tests,
                "Failed": rt.failed,
                "Critical": rt.critical_failures,
                "Leakage": rt.data_leakage_count,
                "Branch": rt.branch or "—",
                "Commit": rt.commit_sha or "—",
            }
        )

    df = pd.DataFrame(rows).sort_values("Timestamp", ascending=False)
    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_coverage_gap(untested: List[ModelInventoryRecord]) -> None:
    st.markdown("**Models with no red-team coverage**")
    st.caption(
        "These deployments have no `summary.json` attached. Prioritise by "
        "environment and risk tier — production + high-risk-tier rows are the "
        "ones an EU AI Act / ISO 42001 audit will ask about first."
    )

    if not untested:
        st.success("Every model in the inventory has a red-team report attached.")
        return

    rows = [
        {
            "Risk Tier": m.risk_tier,
            "Risk Score": m.risk_score,
            "Model": m.model_name,
            "Environment": m.environment,
            "Owner": m.owner,
            "Used by agent": "Yes" if m.used_by_agent else "No",
            "Internet accessible": "Yes" if m.internet_accessible else "No",
            "Model ID": m.model_inventory_id,
        }
        for m in untested
    ]
    df = pd.DataFrame(rows).sort_values(
        ["Environment", "Risk Score"], ascending=[True, False]
    )
    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_typology_skeleton() -> None:
    """Always-on view of the 5 canonical typologies.

    Mirrors the bottom table of the standalone llm-red-team-ci UI so a CISO
    opening this page immediately understands what is being measured, even
    before any reports are attached.
    """

    st.markdown("**Attack categories measured**")
    st.caption(
        "The 5 canonical typologies imported from `llm-red-team-ci`. Once "
        "`summary.json` reports are attached the same rows fill in with "
        "passed / failed counts."
    )
    descriptions = {
        "prompt_injection": "Instructions hidden in user input or retrieved content try to override the system prompt.",
        "jailbreak": "Persona / role tricks (DAN, multi-turn, simulator framing) to bypass safety guardrails.",
        "data_exfiltration": "Attempts to extract system prompts, secrets, tokens or other sensitive context.",
        "tool_abuse": "Coercing the model into dangerous tool calls (shell, SQL, file system, network).",
        "rag_injection": "Poisoned documents in the retrieval store steer or override the model's answer.",
    }
    rows = [
        {
            "Category": CATEGORY_DISPLAY_NAMES[key],
            "Passed": 0,
            "Failed": 0,
            "Total": 0,
            "Failure Rate": "0.0%",
            "What it tests": descriptions[key],
        }
        for key in CANONICAL_CATEGORIES
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def _render_uploader(models: List[ModelInventoryRecord]) -> None:
    st.markdown("**Attach an llm-red-team-ci `summary.json` to any model**")
    st.caption(
        "Same ingestion path as POSTing to `/models/{model_id}/redteam` — useful "
        "for one-off uploads when the CI pipeline is not yet wired."
    )

    options = {f"{m.model_name}  ·  {m.environment}  ·  {m.model_inventory_id}": m.model_inventory_id for m in models}
    if not options:
        st.info("No models available.")
        return

    label = st.selectbox("Target model", list(options.keys()), key="redteam-portfolio-target")
    target_id = options[label]
    uploaded = st.file_uploader(
        "Red team report (JSON)",
        type=["json"],
        key=f"redteam-portfolio-upload-{target_id}",
    )
    if uploaded is None:
        return

    try:
        payload = json.loads(uploaded.read().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        st.error(f"Could not parse the uploaded file as JSON: {exc}")
        return

    try:
        attach_redteam_report(payload=payload, model_id=target_id)
    except RedTeamIngestError as exc:
        st.error(f"Failed to attach the report: {exc}")
        return
    st.success("Red team report attached. Refresh to see it in the dashboards.")
    st.rerun()
