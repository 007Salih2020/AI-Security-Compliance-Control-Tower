"""Streamlit renderer for the embedded ai-soc2-evidence-collector engine.

Lives at the 'SOC 2 Evidence' sidebar entry. Sub-tabs:
  1. Overview   — readiness score, severity counts, top priorities, control heatmap
  2. Findings   — full finding list with project / scanner / severity filters
  3. Controls   — per-control summary table aligned to the SOC 2 catalogue
  4. Upload     — drop in a real `report_*.json` from the standalone CLI

Reuses the same `ScanReport` shape the upstream tool produces, so an
uploaded report renders identically to the embedded mock pipeline.
"""

from __future__ import annotations

import json
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from compliance.evidence_collector import (
    EvidenceCollectorAssessment,
    FindingStatus,
    ScanReport,
    Severity,
    load_criteria,
    run_demo_assessment,
)


# ---------------------------------------------------------------------------
# Visual mapping
# ---------------------------------------------------------------------------


_STATUS_ICON: dict[FindingStatus, str] = {
    FindingStatus.COMPLIANT: "🟢",
    FindingStatus.PARTIAL: "🟡",
    FindingStatus.NON_COMPLIANT: "🔴",
    FindingStatus.NOT_APPLICABLE: "⚪",
    FindingStatus.UNKNOWN: "⚫",
}

_STATUS_LABEL: dict[FindingStatus, str] = {
    FindingStatus.COMPLIANT: "Compliant",
    FindingStatus.PARTIAL: "Partial",
    FindingStatus.NON_COMPLIANT: "Non-compliant",
    FindingStatus.NOT_APPLICABLE: "N/A",
    FindingStatus.UNKNOWN: "Unknown",
}

_STATUS_COLOR: dict[str, str] = {
    "Compliant": "#16a34a",
    "Partial": "#f59e0b",
    "Non-compliant": "#dc2626",
    "N/A": "#9ca3af",
    "Unknown": "#6b7280",
}

_SEVERITY_ICON: dict[Severity, str] = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}

_SCANNER_LABEL: dict[str, str] = {
    "branch_policies": "Branch Policies",
    "pipeline_security": "Pipeline Security",
    "permissions": "Permissions",
    "audit_log": "Audit Log",
}


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def render_soc2_evidence() -> None:
    st.subheader("SOC 2 Evidence · Engineering Controls")
    st.caption(
        "Embedded ai-soc2-evidence-collector pipeline. Maps Azure DevOps "
        "engineering controls (branch policies, pipeline security, permissions, "
        "audit logs) to SOC 2 Trust Services Criteria."
    )

    payload = _resolve_report_payload()
    report = ScanReport.model_validate(payload)
    criteria = load_criteria()

    overview_tab, findings_tab, controls_tab, upload_tab = st.tabs(
        ["Overview", "Findings", "Controls", "Upload Report"]
    )

    with overview_tab:
        _render_overview(report, criteria)
    with findings_tab:
        _render_findings(report)
    with controls_tab:
        _render_controls(report, criteria)
    with upload_tab:
        _render_uploader()


# ---------------------------------------------------------------------------
# Cached pipeline + report resolution
# ---------------------------------------------------------------------------


@st.cache_data(ttl=300, show_spinner=False)
def _run_demo_cached() -> dict:
    """Run the embedded mock pipeline and cache the dict view."""
    return run_demo_assessment().model_dump(mode="json")


def _resolve_report_payload() -> dict:
    """Return the report payload, preferring an uploaded one if present."""
    uploaded = st.session_state.get("evidence_collector_uploaded_payload")
    if uploaded is not None:
        return uploaded
    return _run_demo_cached()


# ---------------------------------------------------------------------------
# Overview tab
# ---------------------------------------------------------------------------


def _render_overview(report: ScanReport, criteria: dict) -> None:
    cols = st.columns(4)
    cols[0].metric("SOC 2 readiness", f"{report.overall_readiness_score:.1f}%")
    cols[1].metric("Findings", len(report.findings))
    high_or_critical = report.severity_counts.get("critical", 0) + report.severity_counts.get("high", 0)
    cols[2].metric(
        "High / Critical",
        high_or_critical,
        delta=f"{report.severity_counts.get('critical', 0)} critical",
        delta_color="off",
    )
    cols[3].metric("Controls assessed", len(report.control_summaries))

    source_label = (
        st.session_state.get("evidence_collector_uploaded_label")
        or "bundled mock pipeline"
    )
    st.caption(
        f"Source: {source_label}  ·  Org: `{report.org}`  ·  "
        f"Audit period: {report.audit_period}  ·  Projects: "
        f"{', '.join(report.projects)}  ·  Run: `{report.report_id}`"
    )

    st.markdown("**Severity distribution**")
    st.caption(
        "Findings by severity. Critical and High are the work-now bucket; "
        "Medium and Low are scheduled remediation; Info is evidence of "
        "compliant controls."
    )
    if report.severity_counts:
        sev_df = pd.DataFrame(
            [
                {"Severity": k.title(), "Count": v}
                for k, v in report.severity_counts.items()
            ]
        ).sort_values("Count", ascending=False)
        st.bar_chart(sev_df.set_index("Severity")["Count"])

    st.markdown("**Control status heatmap**")
    st.caption(
        "Each cell is one SOC 2 criterion. Red = non-compliant (any single "
        "non-compliant finding flips the criterion), amber = partial (only "
        "partial findings), green = compliant."
    )
    heatmap_rows = []
    for s in report.control_summaries:
        criterion = criteria.get(s.control_id)
        heatmap_rows.append(
            {
                "Criterion": s.control_id,
                "Category": criterion.category if criterion else "—",
                "Status": _STATUS_LABEL[s.status],
                "Findings": s.finding_count,
            }
        )
    if heatmap_rows:
        heatmap_df = pd.DataFrame(heatmap_rows)
        chart = (
            alt.Chart(heatmap_df)
            .mark_rect(stroke="#0b1220", strokeWidth=2)
            .encode(
                x=alt.X("Criterion:N", title=None),
                y=alt.Y("Category:N", title=None, sort="-x"),
                color=alt.Color(
                    "Status:N",
                    scale=alt.Scale(
                        domain=list(_STATUS_COLOR.keys()),
                        range=list(_STATUS_COLOR.values()),
                    ),
                    legend=alt.Legend(title=None, orient="top"),
                ),
                tooltip=["Criterion", "Category", "Status", "Findings"],
            )
            .properties(height=200)
        )
        st.altair_chart(chart, use_container_width=True)

    st.markdown("**Top remediation priorities**")
    st.caption("De-duplicated remediations sorted by severity. Start at the top.")
    if report.top_remediation_priorities:
        for priority in report.top_remediation_priorities:
            st.markdown(f"- {priority}")
    else:
        st.success("No outstanding remediation items — every control is compliant.")


# ---------------------------------------------------------------------------
# Findings tab
# ---------------------------------------------------------------------------


def _render_findings(report: ScanReport) -> None:
    if not report.findings:
        st.info("No findings recorded.")
        return

    st.markdown("**All findings**")
    st.caption(
        "Filter by project, scanner, severity and status. Each finding is "
        "tagged with one or more SOC 2 control IDs (CC6.x logical access, "
        "CC7.x system operations, CC8.1 change management, CC9.2 vendor risk)."
    )

    f_cols = st.columns(4)
    project_filter = f_cols[0].multiselect(
        "Project",
        sorted({f.project for f in report.findings}),
        key="ec-project-filter",
    )
    scanner_filter = f_cols[1].multiselect(
        "Scanner",
        sorted({f.scanner for f in report.findings}),
        format_func=lambda s: _SCANNER_LABEL.get(s, s),
        key="ec-scanner-filter",
    )
    severity_filter = f_cols[2].multiselect(
        "Severity",
        ["critical", "high", "medium", "low", "info"],
        key="ec-severity-filter",
    )
    status_filter = f_cols[3].multiselect(
        "Status",
        [s.value for s in FindingStatus],
        format_func=lambda s: _STATUS_LABEL[FindingStatus(s)],
        key="ec-status-filter",
    )

    filtered = report.findings
    if project_filter:
        filtered = [f for f in filtered if f.project in project_filter]
    if scanner_filter:
        filtered = [f for f in filtered if f.scanner in scanner_filter]
    if severity_filter:
        filtered = [f for f in filtered if f.severity.value in severity_filter]
    if status_filter:
        filtered = [f for f in filtered if f.status.value in status_filter]

    rows = []
    for f in filtered:
        rows.append(
            {
                "Severity": f"{_SEVERITY_ICON[f.severity]} {f.severity.value.title()}",
                "Status": f"{_STATUS_ICON[f.status]} {_STATUS_LABEL[f.status]}",
                "Project": f.project,
                "Scanner": _SCANNER_LABEL.get(f.scanner, f.scanner),
                "Resource": f.resource_name,
                "Controls": ", ".join(f.control_ids),
                "Check": str(f.evidence.get("check", "—")),
                "Remediation": f.remediation,
            }
        )
    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        hide_index=True,
    )

    st.caption(f"Showing {len(rows)} of {len(report.findings)} findings.")

    # Drill-down expander for the first 25 to keep the page snappy.
    with st.expander("Inspect finding details"):
        for f in filtered[:25]:
            ai = f.ai_analysis
            st.markdown(
                f"**{_SEVERITY_ICON[f.severity]} {f.severity.value.upper()} · "
                f"{_SCANNER_LABEL.get(f.scanner, f.scanner)} · {f.resource_name}**"
            )
            st.caption(f"Project `{f.project}`  ·  Controls {', '.join(f.control_ids)}")
            st.code(json.dumps(f.evidence, indent=2, default=str), language="json")
            st.markdown(f"_Remediation:_ {f.remediation}")
            if ai is not None:
                st.markdown(
                    f"**AI analysis** — {ai.risk_headline}  "
                    f"(priority {ai.priority}, {ai.likelihood}/{ai.impact})"
                )
                st.caption(ai.business_risk_summary)
            st.divider()


# ---------------------------------------------------------------------------
# Controls tab
# ---------------------------------------------------------------------------


def _render_controls(report: ScanReport, criteria: dict) -> None:
    if not report.control_summaries:
        st.info("No control summaries available.")
        return

    st.markdown("**SOC 2 control catalogue**")
    st.caption(
        "Aggregate of how the engineering evidence rolls up to each Trust "
        "Services Criterion. A criterion is non-compliant the moment any of "
        "its findings is non-compliant — that's the upstream algorithm and "
        "the strict reading SOC 2 auditors expect."
    )

    rows = []
    for s in report.control_summaries:
        criterion = criteria.get(s.control_id)
        rows.append(
            {
                "Status": f"{_STATUS_ICON[s.status]} {_STATUS_LABEL[s.status]}",
                "Criterion": s.control_id,
                "Category": criterion.category if criterion else "—",
                "Description": (criterion.description if criterion else "")[:120] + (
                    "…" if criterion and len(criterion.description) > 120 else ""
                ),
                "Findings": s.finding_count,
                "Compliant": s.compliant_count,
                "Partial": s.partial_count,
                "Non-compliant": s.non_compliant_count,
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Upload tab
# ---------------------------------------------------------------------------


def _render_uploader() -> None:
    st.markdown("**Upload a real `report_*.json` from `soc2-ado scan`**")
    st.caption(
        "The upstream `ai-soc2-evidence-collector` CLI writes a `report_*.json` "
        "for each scan run. Drop it here to render the same view against live "
        "Azure DevOps evidence — no schema conversion needed."
    )

    uploaded = st.file_uploader(
        "Scan report (JSON)", type=["json"], key="ec-report-upload"
    )

    cols = st.columns([1, 1, 4])
    if cols[0].button("Render uploaded report", type="primary", use_container_width=True):
        if uploaded is None:
            st.error("Provide a JSON report file before rendering.")
        else:
            try:
                payload = json.loads(uploaded.read().decode("utf-8"))
                # Validate by round-tripping through ScanReport
                _ = ScanReport.model_validate(payload)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                st.error(f"Could not parse the uploaded file as JSON: {exc}")
                return
            except Exception as exc:  # noqa: BLE001 — surface schema mismatch
                st.error(
                    "Uploaded JSON does not match the expected `ScanReport` "
                    f"schema:\n\n{exc}"
                )
                return
            st.session_state["evidence_collector_uploaded_payload"] = payload
            st.session_state["evidence_collector_uploaded_label"] = uploaded.name
            st.success(
                f"Rendering uploaded report `{uploaded.name}`. Switch back to "
                "the Overview tab."
            )
            st.rerun()

    if cols[1].button("Reset to mock", use_container_width=True):
        st.session_state.pop("evidence_collector_uploaded_payload", None)
        st.session_state.pop("evidence_collector_uploaded_label", None)
        st.info("Reverted to the embedded mock pipeline.")
        st.rerun()
