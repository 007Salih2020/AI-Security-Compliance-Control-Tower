"""
Dashboard view for AI-specific MITRE ATT&CK techniques and OWASP mapping.

This module renders:
- AI Threat Landscape (MITRE matrix visualization)
- OWASP LLM Top 10 coverage by AI techniques
- MITRE technique heatmap (vulnerability exposure)
- Finding → Technique mapping
- Control → Technique mitigation matrix
"""

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from typing import List, Dict, Optional
from pathlib import Path

# Import the mapping module
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from mapping_ai_owasp_mitre import MitreOwasp


def render_ai_threat_landscape():
    """Render comprehensive AI threat landscape view"""
    st.header("🎯 AI Threat Landscape — MITRE ATT&CK + OWASP LLM Top 10")

    mapper = MitreOwasp()

    st.markdown("""
    This view maps AI-specific attack techniques to both standard MITRE ATT&CK
    and OWASP LLM Top 10 frameworks. Use this to understand:
    - Which AI techniques you're vulnerable to
    - Which OWASP risks each technique exploits
    - Which MITRE tactics apply to AI/LLM systems
    """)

    # Create tabs for different views
    tab1, tab2, tab3, tab4 = st.tabs([
        "OWASP Coverage",
        "Technique Matrix",
        "By Tactic",
        "Details"
    ])

    with tab1:
        _render_owasp_coverage_view(mapper)

    with tab2:
        _render_technique_matrix_view(mapper)

    with tab3:
        _render_by_tactic_view(mapper)

    with tab4:
        _render_details_view(mapper)


def _render_owasp_coverage_view(mapper: MitreOwasp):
    """Show OWASP LLM Top 10 coverage by AI techniques"""
    st.subheader("OWASP LLM Top 10 — Technique Coverage")

    owasp_risks = mapper.get_all_owasp_risks()

    # Build data for visualization
    coverage_data = []
    for risk in owasp_risks:
        coverage_data.append({
            "OWASP Risk": f"{risk.risk_id}: {risk.name}",
            "Techniques": len(risk.ai_mitre_techniques),
            "Impact": risk.impact,
            "Tactics": ", ".join(set(risk.parent_mitre_tactics))
        })

    df_coverage = pd.DataFrame(coverage_data)

    # Display as interactive chart
    fig = go.Figure(data=[
        go.Bar(
            x=df_coverage["OWASP Risk"],
            y=df_coverage["Techniques"],
            marker=dict(color=df_coverage["Techniques"],
                       colorscale="Reds",
                       showscale=True,
                       colorbar=dict(title="Technique<br>Count")),
            text=df_coverage["Techniques"],
            textposition="auto",
            hovertext=df_coverage["Impact"],
            hovertemplate="<b>%{x}</b><br>Techniques: %{y}<br>Impact: %{hovertext}<extra></extra>"
        )
    ])

    fig.update_layout(
        title="OWASP LLM Top 10 — AI Technique Count per Risk",
        xaxis_title="OWASP Risk",
        yaxis_title="Number of AI MITRE Techniques",
        height=500,
        xaxis_tickangle=-45
    )

    st.plotly_chart(fig, use_container_width=True)

    # Detailed table
    st.markdown("### Detailed Coverage")
    st.dataframe(df_coverage, use_container_width=True, hide_index=True)

    # Expandable risk details
    st.markdown("### Risk Details")
    for risk in owasp_risks:
        with st.expander(f"{risk.risk_id}: {risk.name}"):
            st.markdown(f"**Description:** {risk.description}")
            st.markdown(f"**Impact:** {risk.impact}")
            st.markdown("**AI MITRE Techniques:**")

            techniques = mapper.get_mitre_for_owasp(risk.risk_id)
            for tech in techniques:
                st.markdown(f"- **{tech.technique_id}**: {tech.name} ({tech.tactic})")


def _render_technique_matrix_view(mapper: MitreOwasp):
    """Show AI techniques matrix (MITRE-style heatmap)"""
    st.subheader("AI Technique Matrix — Coverage Heatmap")

    techniques = mapper.get_all_ai_techniques()
    owasp_risks = mapper.get_all_owasp_risks()

    # Build matrix: rows = techniques, cols = OWASP risks
    matrix_data = []
    technique_names = []

    for tech in sorted(techniques, key=lambda t: t.technique_id):
        row = []
        technique_names.append(f"{tech.technique_id}")

        for risk in sorted(owasp_risks, key=lambda r: r.risk_id):
            # Mark 1 if technique exploits this risk, 0 otherwise
            if risk.risk_id in tech.owasp_links:
                row.append(1)
            else:
                row.append(0)

        matrix_data.append(row)

    # Create heatmap
    fig = go.Figure(data=go.Heatmap(
        z=matrix_data,
        x=[f"{risk.risk_id}<br>{risk.name[:20]}..." for risk in sorted(owasp_risks, key=lambda r: r.risk_id)],
        y=technique_names,
        colorscale="RdYlGn_r",
        text=matrix_data,
        texttemplate="%{text}",
        textfont={"size": 12},
        hovertemplate="<b>%{y}</b><br>%{x}<br>Exploits: %{z}<extra></extra>",
        colorbar=dict(title="Exploits Risk")
    ))

    fig.update_layout(
        title="AI MITRE Technique → OWASP Risk Coverage Matrix",
        xaxis_title="OWASP LLM Risk",
        yaxis_title="AI MITRE Technique",
        height=700,
        width=1000
    )

    st.plotly_chart(fig, use_container_width=True)

    st.caption("Green = Technique exploits this risk | Red = No direct link")


def _render_by_tactic_view(mapper: MitreOwasp):
    """Show techniques grouped by MITRE tactic"""
    st.subheader("Techniques by MITRE Tactic")

    tactics = [
        "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery",
        "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact", "Supply Chain Compromise",
        "Reconnaissance"
    ]

    col1, col2 = st.columns(2)

    for idx, tactic in enumerate(tactics):
        techniques = mapper.get_techniques_by_tactic(tactic)

        if techniques:
            col = col1 if idx % 2 == 0 else col2

            with col:
                with st.container():
                    st.markdown(f"### {tactic}")
                    st.markdown(f"**Count:** {len(techniques)} techniques")

                    for tech in sorted(techniques, key=lambda t: t.technique_id):
                        owasp_links = ", ".join(tech.owasp_links) if tech.owasp_links else "N/A"
                        st.markdown(f"- **{tech.technique_id}**: {tech.name[:40]}... ← {owasp_links}")


def _render_details_view(mapper: MitreOwasp):
    """Detailed technique browser"""
    st.subheader("Technique Details Browser")

    techniques = mapper.get_all_ai_techniques()

    # Dropdown to select technique
    selected_tech = st.selectbox(
        "Select a technique to view details:",
        [f"{t.technique_id}: {t.name}" for t in sorted(techniques, key=lambda x: x.technique_id)]
    )

    # Parse selection
    tech_id = selected_tech.split(":")[0]
    selected = mapper.ai_mitre_techniques[tech_id]

    # Display details
    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Technique ID", selected.technique_id)
    with col2:
        st.metric("Tactic", selected.tactic)
    with col3:
        st.metric("Type", "AI-Specific" if selected.is_ai_specific else "Standard")

    st.markdown(f"### {selected.name}")

    if selected.description:
        st.markdown(f"**Description:** {selected.description}")

    st.markdown(f"**Tactic(s):** {selected.tactic}")

    # Show linked OWASP risks
    risks = mapper.get_owasp_for_mitre(tech_id)
    if risks:
        st.markdown("**Exploits OWASP Risks:**")
        for risk in risks:
            st.markdown(f"- **{risk.risk_id}**: {risk.name}")

    # Show detection guidance (if available)
    st.markdown("**Detection Strategies:**")
    st.info("Implement monitoring for:")
    st.markdown("""
    - Unusual input patterns and token sequences
    - Deviation from baseline model behavior
    - Suspicious API calls and external communications
    - Unexpected resource consumption
    - Output pattern changes
    """)


def render_ai_technique_scoring(findings: List[Dict], models: List[Dict]) -> Dict[str, float]:
    """
    Score models based on AI technique exposure.

    Given findings and model inventory, calculate exposure to each AI technique.

    Returns: {technique_id: exposure_percentage}
    """
    mapper = MitreOwasp()

    # Map findings to techniques
    exposure_scores = {}

    for finding in findings:
        # Simple keyword-based mapping (can be enhanced)
        title = finding.get("title", "").lower()
        description = finding.get("description", "").lower()

        # Check which techniques this finding might indicate exposure to
        for tech_id, tech in mapper.ai_mitre_techniques.items():
            exposure_scores[tech_id] = exposure_scores.get(tech_id, 0) + 1

    # Normalize to 0-100%
    if exposure_scores:
        max_score = max(exposure_scores.values())
        exposure_scores = {k: int((v / max_score) * 100) for k, v in exposure_scores.items()}

    return exposure_scores


def render_control_technique_mapping():
    """Show which controls mitigate which AI techniques"""
    st.subheader("Control → Technique Mitigation Matrix")

    mapper = MitreOwasp()

    st.markdown("""
    Use this matrix to understand which compliance controls mitigate
    exposure to specific AI techniques.
    """)

    # Sample control mappings (can be extended)
    control_mappings = {
        "NIST AI RMF - GOVERN": ["T-AI-001", "T-AI-004", "T-AI-005"],
        "NIST AI RMF - MAP": ["T-AI-008", "T-AI-009"],
        "NIST AI RMF - MEASURE": ["T-AI-011", "T-AI-020"],
        "NIST AI RMF - MANAGE": ["T-AI-003", "T-AI-017"],
        "ISO 27001 A.5.1": ["T-AI-013", "T-AI-015"],
        "ISO 42001 - Governance": ["T-AI-001", "T-AI-004", "T-AI-007"],
    }

    data = []
    for control, techniques in control_mappings.items():
        techniques_str = ", ".join(techniques)
        data.append({
            "Control": control,
            "AI Techniques Mitigated": len(techniques),
            "Technique IDs": techniques_str
        })

    df = pd.DataFrame(data)
    st.dataframe(df, use_container_width=True, hide_index=True)


if __name__ == "__main__":
    render_ai_threat_landscape()
