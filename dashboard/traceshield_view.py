"""Streamlit renderer for the embedded TraceShield AI pipeline.

Lives at the 'Supply Chain Risk' sidebar entry. Four sub-tabs aligned with
the source project's pipeline:
  1. SBOM            — components, vulns, risk distribution
  2. STRIDE Threats  — threat model with mitigations
  3. Risk            — quantitative ALE scenarios
  4. Compliance      — STRIDE → CRA + ISO 27001 traceability matrix

Reads optional uploaded SBOM and architecture YAML; falls back to the
bundled sample so the page is never blank.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
import yaml

from compliance.traceshield import (
    PipelineResult,
    RiskLevel,
    StrideCategory,
    TraceShieldAssessment,
    run_demo_assessment,
)


_RISK_RANK = {
    RiskLevel.CRITICAL: 4,
    RiskLevel.HIGH: 3,
    RiskLevel.MEDIUM: 2,
    RiskLevel.LOW: 1,
    RiskLevel.INFO: 0,
}

_RISK_COLOR = {
    RiskLevel.CRITICAL: "#dc2626",
    RiskLevel.HIGH: "#f97316",
    RiskLevel.MEDIUM: "#f59e0b",
    RiskLevel.LOW: "#3b82f6",
    RiskLevel.INFO: "#9ca3af",
}

_RISK_ICON = {
    RiskLevel.CRITICAL: "🔴",
    RiskLevel.HIGH: "🟠",
    RiskLevel.MEDIUM: "🟡",
    RiskLevel.LOW: "🔵",
    RiskLevel.INFO: "⚪",
}


def render_supply_chain_risk() -> None:
    st.subheader("Supply Chain Risk · TraceShield AI")
    st.caption(
        "Embedded SBOM → STRIDE threat model → quantitative risk → EU CRA & "
        "ISO 27001 traceability pipeline. Uses the same heuristics and mapping "
        "tables as the standalone `traceshield-ai` CLI; the engine is "
        "deterministic so the page is reproducible without LLM calls."
    )

    sbom_payload, arch_payload, source_label = _resolve_inputs()
    payload = _run_assessment_cached(sbom_payload, arch_payload)

    # The cached pipeline returns a dict (so streamlit's cache_data can hash
    # the result). Materialise it into a PipelineResult once for the
    # early-return error check; the sub-tab renderers each call
    # `_materialise_result(payload)` again with the cheaper dict view.
    result = _materialise_result(payload)
    errors = _extract_errors(result)
    if errors:
        st.error("TraceShield pipeline failed:\n" + "\n".join(errors))
        return

    _render_kpis(payload, source_label)

    sbom_tab, threats_tab, risk_tab, compliance_tab, upload_tab = st.tabs(
        ["SBOM", "STRIDE Threats", "Risk Quantification", "Compliance Gaps", "Upload SBOM"]
    )

    with sbom_tab:
        _render_sbom(payload)
    with threats_tab:
        _render_threats(payload)
    with risk_tab:
        _render_risk(payload)
    with compliance_tab:
        _render_compliance(payload)
    with upload_tab:
        _render_uploader()


# ---------------------------------------------------------------------------
# Input resolution + cached assessment
# ---------------------------------------------------------------------------


def _resolve_inputs() -> tuple[str | None, str | None, str]:
    """Return (sbom_json_text, arch_yaml_text, source_label) from session state."""

    sbom_text = st.session_state.get("traceshield_sbom_text")
    arch_text = st.session_state.get("traceshield_arch_text")
    if sbom_text:
        label = st.session_state.get("traceshield_source_label", "uploaded SBOM")
        return sbom_text, arch_text, label
    return None, None, "bundled sample (data/traceshield/sample_sbom.json)"


@st.cache_data(ttl=300, show_spinner=False)
def _run_assessment_cached(sbom_text: str | None, arch_text: str | None) -> dict:
    """Run the pipeline and cache by the inputs.

    Inputs are passed as text so streamlit's hashable-cache key works.
    """
    if sbom_text is None:
        result = run_demo_assessment()
        return result.model_dump(mode="json")

    # Materialise to a temp dir so the existing parsers (which take paths) work.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        sbom_path = tmp_dir / "sbom.json"
        arch_path = tmp_dir / "architecture.yaml"
        sbom_path.write_text(sbom_text, encoding="utf-8")
        if arch_text:
            arch_path.write_text(arch_text, encoding="utf-8")
            architecture_path = arch_path
        else:
            architecture_path = None
        result = TraceShieldAssessment(
            sbom_path=sbom_path,
            architecture_path=architecture_path,
        ).run()
        return result.model_dump(mode="json")


def _materialise_result(payload: dict | PipelineResult) -> PipelineResult:
    if isinstance(payload, PipelineResult):
        return payload
    return PipelineResult.model_validate(payload)


def _extract_errors(payload: dict | PipelineResult) -> list[str]:
    if isinstance(payload, PipelineResult):
        return list(payload.errors)
    if isinstance(payload, dict):
        raw_errors = payload.get("errors", [])
        if isinstance(raw_errors, list):
            return [str(item) for item in raw_errors]
        if raw_errors:
            return [str(raw_errors)]
    return []


# ---------------------------------------------------------------------------
# KPIs
# ---------------------------------------------------------------------------


def _render_kpis(payload: dict, source_label: str) -> None:
    result = _materialise_result(payload)
    sbom = result.sbom_summary
    tm = result.threat_model
    rr = result.risk_report
    cr = result.compliance_report

    cols = st.columns(4)
    cols[0].metric("SBOM components", sbom.total_components if sbom else 0)
    cols[1].metric(
        "High / Critical CVEs",
        (sbom.high_risk_count if sbom else 0),
        delta=f"{sbom.critical_count if sbom else 0} critical",
        delta_color="inverse" if sbom and sbom.critical_count else "off",
    )
    cols[2].metric("STRIDE threats", tm.total_threats if tm else 0)
    cols[3].metric(
        "Annual loss expectancy",
        f"${(rr.total_mean_ale if rr else 0):,.0f}",
        delta=f"P90 ${(rr.total_ale_p90 if rr else 0):,.0f}",
        delta_color="off",
    )

    posture = cr.overall_posture if cr else RiskLevel.INFO
    posture_label = f"{_RISK_ICON[posture]} {posture.value}"
    st.caption(
        f"Source: {source_label}  ·  Project: "
        f"`{result.architecture.project_name if result.architecture else 'unknown'}`  ·  "
        f"Compliance posture: **{posture_label}**  ·  Run: `{result.run_id}`"
    )


# ---------------------------------------------------------------------------
# SBOM tab
# ---------------------------------------------------------------------------


def _render_sbom(payload: dict) -> None:
    result = _materialise_result(payload)
    sbom = result.sbom_summary
    if not sbom:
        st.info("No SBOM parsed.")
        return

    st.markdown("**Risk distribution across the dependency graph**")
    st.caption(
        "Each component is classified into a category (web framework, "
        "database, crypto, etc.) and assigned a deterministic risk level "
        "based on known CVEs and category sensitivity."
    )

    distribution = pd.DataFrame(
        {
            "Risk": [c.risk_level.value for c in sbom.components],
            "Component": [c.name for c in sbom.components],
        }
    )
    counts = distribution["Risk"].value_counts().reindex(
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], fill_value=0
    )
    chart_df = pd.DataFrame({"Risk": counts.index, "Count": counts.values})
    chart = (
        alt.Chart(chart_df)
        .mark_bar()
        .encode(
            x=alt.X("Risk:N", sort=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], title=None),
            y=alt.Y("Count:Q", title="Components"),
            color=alt.Color(
                "Risk:N",
                scale=alt.Scale(
                    domain=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                    range=[_RISK_COLOR[r] for r in [
                        RiskLevel.CRITICAL,
                        RiskLevel.HIGH,
                        RiskLevel.MEDIUM,
                        RiskLevel.LOW,
                        RiskLevel.INFO,
                    ]],
                ),
                legend=None,
            ),
            tooltip=["Risk", "Count"],
        )
        .properties(height=240)
    )
    st.altair_chart(chart, use_container_width=True)

    st.markdown("**Top 10 components by risk**")
    rows = []
    for c in sbom.top_risks:
        worst_cve = next(iter(c.vulnerabilities), None)
        rows.append(
            {
                "Risk": f"{_RISK_ICON[c.risk_level]} {c.risk_level.value}",
                "Component": c.name,
                "Version": c.version,
                "Category": c.category,
                "License(s)": ", ".join(c.licenses) or "—",
                "Top CVE": worst_cve.id if worst_cve else "—",
                "Fixed in": (worst_cve.fixed_in if worst_cve else "—") or "—",
                "Reasoning": " · ".join(c.risk_reasons),
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    with st.expander(f"All {sbom.total_components} components"):
        all_rows = [
            {
                "Risk": f"{_RISK_ICON[c.risk_level]} {c.risk_level.value}",
                "Component": c.name,
                "Version": c.version,
                "Category": c.category,
                "Vulns": len(c.vulnerabilities),
            }
            for c in sorted(sbom.components, key=lambda c: _RISK_RANK[c.risk_level], reverse=True)
        ]
        st.dataframe(pd.DataFrame(all_rows), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# STRIDE Threats tab
# ---------------------------------------------------------------------------


def _render_threats(payload: dict) -> None:
    result = _materialise_result(payload)
    tm = result.threat_model
    if not tm or not tm.threats:
        st.info("No threats inferred.")
        return

    st.markdown("**STRIDE threat distribution**")
    st.caption(
        "STRIDE = Spoofing, Tampering, Repudiation, Information Disclosure, "
        "Denial of Service, Elevation of Privilege. Threats are inferred "
        "rule-based per component category, then likelihood is bumped if the "
        "system is internet-facing or handles PII."
    )
    stride_order = [
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    ]
    observed = pd.Series([t.stride_category.value for t in tm.threats]).value_counts()
    counts = pd.DataFrame(
        {"STRIDE": stride_order, "Threats": [int(observed.get(name, 0)) for name in stride_order]}
    )
    chart = (
        alt.Chart(counts)
        .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, color="#60a5fa")
        .encode(
            x=alt.X("STRIDE:N", sort=stride_order, title=None, axis=alt.Axis(labelAngle=-25, labelLimit=180)),
            y=alt.Y("Threats:Q", title="Threats", axis=alt.Axis(tickMinStep=1)),
            tooltip=["STRIDE:N", "Threats:Q"],
        )
        .properties(height=320, background="transparent")
        .configure_view(stroke=None)
    )
    st.altair_chart(chart, use_container_width=True)

    st.markdown("**All threats (sorted by risk score)**")
    st.caption("Risk score = likelihood × impact (each on a 1-5 scale).")
    rows = []
    for t in tm.threats:
        rows.append(
            {
                "Risk": _risk_band_for_score(t.risk_score),
                "Score": t.risk_score,
                "STRIDE": t.stride_category.value,
                "Title": t.title,
                "Component": t.affected_component,
                "L": t.likelihood,
                "I": t.impact,
                "Mitigations": "  ·  ".join(m.description for m in t.mitigations[:2]),
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def _risk_band_for_score(score: float) -> str:
    if score >= 20:
        return f"{_RISK_ICON[RiskLevel.CRITICAL]} CRITICAL"
    if score >= 12:
        return f"{_RISK_ICON[RiskLevel.HIGH]} HIGH"
    if score >= 6:
        return f"{_RISK_ICON[RiskLevel.MEDIUM]} MEDIUM"
    if score >= 2:
        return f"{_RISK_ICON[RiskLevel.LOW]} LOW"
    return f"{_RISK_ICON[RiskLevel.INFO]} INFO"


# ---------------------------------------------------------------------------
# Risk tab
# ---------------------------------------------------------------------------


def _render_risk(payload: dict) -> None:
    result = _materialise_result(payload)
    rr = result.risk_report
    if not rr or not rr.scenarios:
        st.info("No risk scenarios produced.")
        return

    st.markdown("**Annualised loss expectancy (ALE) per scenario**")
    st.caption(
        "ALE = annual frequency × loss per event, both derived from the "
        "STRIDE likelihood / impact scores using PERT distribution modes. "
        "P90 is a conservative upper-bound estimate for the same scenario."
    )

    cols = st.columns(2)
    cols[0].metric("Total mean ALE", f"${rr.total_mean_ale:,.0f}")
    cols[1].metric("Total ALE P90", f"${rr.total_ale_p90:,.0f}")

    top = rr.top_scenarios
    chart_df = pd.DataFrame(
        [
            {
                "Scenario": (s.threat_title[:60] + "…") if len(s.threat_title) > 60 else s.threat_title,
                "Mean ALE": s.mean_ale,
                "STRIDE": s.stride_category.value,
            }
            for s in top
        ]
    )
    chart = (
        alt.Chart(chart_df)
        .mark_bar()
        .encode(
            x=alt.X("Mean ALE:Q", title="Annualised Loss Expectancy (USD, mode)"),
            y=alt.Y("Scenario:N", sort="-x", title=None),
            color=alt.Color("STRIDE:N", legend=alt.Legend(title="STRIDE", orient="top")),
            tooltip=["Scenario", "STRIDE", "Mean ALE"],
        )
        .properties(height=max(220, 32 * len(chart_df)))
    )
    st.altair_chart(chart, use_container_width=True)

    rows = []
    for s in rr.scenarios:
        rows.append(
            {
                "STRIDE": s.stride_category.value,
                "Component": s.affected_component,
                "L": s.likelihood,
                "I": s.impact,
                "Annual freq.": s.annual_frequency,
                "Loss / event ($)": f"{s.loss_per_event:,.0f}",
                "Mean ALE ($)": f"{s.mean_ale:,.0f}",
                "P90 ALE ($)": f"{s.ale_p90:,.0f}",
                "Threat": s.threat_title,
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Compliance tab
# ---------------------------------------------------------------------------


def _render_compliance(payload: dict) -> None:
    result = _materialise_result(payload)
    cr = result.compliance_report
    if not cr or not cr.mappings:
        st.info("No compliance mappings produced.")
        return

    st.markdown("**EU CRA Annex I coverage**")
    st.caption(
        "How many times each EU Cyber Resilience Act Annex I requirement is "
        "exercised by the threat model. Engineering support tool — not legal advice."
    )
    cra_df = (
        pd.DataFrame(
            [
                {"Requirement": req, "Threats touching": count}
                for req, count in cr.cra_coverage.items()
            ]
        )
        .sort_values("Threats touching", ascending=False)
    )
    if not cra_df.empty:
        st.bar_chart(cra_df.set_index("Requirement")["Threats touching"])
        st.dataframe(cra_df, use_container_width=True, hide_index=True)

    st.markdown("**ISO/IEC 27001:2022 Annex A coverage**")
    st.caption(
        "How many times each ISO 27001:2022 control is exercised by the "
        "threat model. Same caveat — engineering support tool, not legal advice."
    )
    iso_df = (
        pd.DataFrame(
            [
                {"Control": ctrl, "Threats touching": count}
                for ctrl, count in cr.iso_coverage.items()
            ]
        )
        .sort_values("Threats touching", ascending=False)
    )
    if not iso_df.empty:
        st.bar_chart(iso_df.set_index("Control")["Threats touching"])
        st.dataframe(iso_df, use_container_width=True, hide_index=True)

    st.markdown("**Traceability matrix: component → threat → CRA + ISO**")
    st.caption(
        "One row per threat. This is the table an EU CRA / ISO 27001 audit "
        "can be answered against."
    )
    matrix = []
    for m in cr.mappings:
        matrix.append(
            {
                "Risk": f"{_RISK_ICON[m.risk_level]} {m.risk_level.value}",
                "Component": m.component,
                "STRIDE": m.stride_category.value,
                "Threat": m.threat_title,
                "Mean ALE ($)": f"{m.mean_ale:,.0f}",
                "CRA requirements": "  ·  ".join(r.value for r in m.cra_requirements),
                "ISO 27001 controls": "  ·  ".join(c.value for c in m.iso_controls),
                "Top remediation": m.remediation,
            }
        )
    st.dataframe(pd.DataFrame(matrix), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Uploader
# ---------------------------------------------------------------------------


def _render_uploader() -> None:
    st.markdown("**Upload your own SBOM (CycloneDX 1.4) and optional architecture**")
    st.caption(
        "The pipeline runs locally and deterministically. Upload an SBOM to "
        "see the same SBOM → STRIDE → Risk → Compliance flow against your "
        "real dependencies. The architecture YAML is optional but improves "
        "threat-likelihood scoring."
    )
    with st.expander("What Upload SBOM does"):
        st.markdown(
            "1. Reads the components, versions, licenses, and vulnerability references from a "
            "CycloneDX 1.4 JSON SBOM.\n"
            "2. Builds deterministic STRIDE threats for the supplied components.\n"
            "3. Calculates risk scenarios and annualised loss estimates.\n"
            "4. Maps the results to EU Cyber Resilience Act and ISO 27001 controls.\n\n"
            "The optional architecture YAML adds context such as internet exposure and PII handling, "
            "which improves threat-likelihood scoring. Uploads are held only in the current Streamlit "
            "session and temporary assessment directory; this action does **not** add findings to the "
            "Security Findings registry or create Evidence Reports. Use **Reset to sample** to discard "
            "the uploaded assessment and return to the bundled example."
        )

    sbom_file = st.file_uploader("CycloneDX SBOM (JSON)", type=["json"], key="ts-sbom-upload")
    arch_file = st.file_uploader("Architecture metadata (YAML, optional)", type=["yaml", "yml"], key="ts-arch-upload")

    cols = st.columns([1, 1, 4])
    if cols[0].button("Run assessment", type="primary", use_container_width=True):
        if sbom_file is None:
            st.error("Provide an SBOM JSON file before running.")
        else:
            sbom_text = sbom_file.read().decode("utf-8")
            try:
                json.loads(sbom_text)
            except json.JSONDecodeError as exc:
                st.error(f"SBOM is not valid JSON: {exc}")
                return

            arch_text = None
            if arch_file is not None:
                arch_text = arch_file.read().decode("utf-8")
                try:
                    yaml.safe_load(arch_text)
                except yaml.YAMLError as exc:
                    st.error(f"Architecture YAML failed to parse: {exc}")
                    return

            st.session_state["traceshield_sbom_text"] = sbom_text
            st.session_state["traceshield_arch_text"] = arch_text
            st.session_state["traceshield_source_label"] = sbom_file.name
            _run_assessment_cached.clear()
            st.success(f"Assessment queued. Switch back to the SBOM tab to see results from `{sbom_file.name}`.")
            st.rerun()

    if cols[1].button("Reset to sample", use_container_width=True):
        for key in ("traceshield_sbom_text", "traceshield_arch_text", "traceshield_source_label"):
            st.session_state.pop(key, None)
        _run_assessment_cached.clear()
        st.info("Reverted to bundled sample SBOM.")
        st.rerun()
