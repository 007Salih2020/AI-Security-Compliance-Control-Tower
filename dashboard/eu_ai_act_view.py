"""EU AI Act reference and explicitly preliminary inventory review."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from compliance.saco import Framework, SacoAssessment
from compliance.saco.eu_ai_act_classifier import TRIAGE_LABELS, classify


def inventory_review_rows(models: list[Any]) -> list[dict[str, str]]:
    return [
        {
            "Model": model.model_name,
            "Environment": model.environment,
            "Review trigger": TRIAGE_LABELS[classify(model)],
            "Legal classification": "Not assessed",
        }
        for model in models
    ]


def render_eu_ai_act_view(*, assessor: SacoAssessment, models: list[Any]) -> None:
    st.markdown("### EU AI Act — preliminary control review")
    try:
        result = assessor.run(Framework.EU_AI_ACT, models=models)
    except FileNotFoundError as exc:
        st.error(f"EU AI Act reference or assessment data missing: {exc}")
        return

    reference = result.metadata["regulatory_context"]
    st.caption(
        f"{reference['base_regulation']}, amended by {reference['amending_regulation']}. "
        f"Sources reviewed {reference['reviewed_on']}; pinned reference, not a live legal feed."
    )
    st.info(
        "June 2026: Parliament adopted its position on 16 June; Council adopted on 29 June. "
        "The amendment was published on 24 July and entered into force on 27 July 2026. "
        "June adoption and entry into force are separate milestones."
    )
    st.markdown("**Application timetable**")
    st.dataframe(
        pd.DataFrame([
            {
                "Scope": item["scope"],
                "Previous date": item.get("previous_date", "—"),
                "Date": item["date"],
                "Qualification": item["qualification"],
            }
            for item in reference["application_milestones"]
        ]),
        use_container_width=True,
        hide_index=True,
    )
    st.caption(
        "Previous date shows the original high-risk timetable; Date shows the amended timetable. "
        "The general 2 August 2026 milestone remains relevant to other duties, including Article 50."
    )
    with st.expander("Digital Omnibus changes and official sources"):
        st.dataframe(
            pd.DataFrame([
                {"Date": event["date"], "Legislative event": event["event"]}
                for event in reference["legislative_events"]
            ]),
            use_container_width=True,
            hide_index=True,
        )
        for change in reference["change_review"]:
            st.markdown(f"**{change['topic']}:** {change['impact']}")
        for source in reference["sources"].values():
            st.markdown(f"[{source['title']}]({source['url']})")

    st.warning(
        "Legal applicability requires review. Technical metadata cannot establish a prohibited "
        "practice, an Annex I/III high-risk category, or a transparency obligation. These checks "
        "combine inventory flags with mock Sentinel data; their scores do not verify compliance."
    )
    st.caption(reference["control_scope"])
    cols = st.columns(4)
    cols[0].metric("Diagnostic score (0–100)", f"{result.overall_score:.1f}")
    cols[1].metric("System applicability", "Requires review")
    cols[2].metric("Selected controls", result.control_count)
    cols[3].metric("Critical / High signals", result.critical_gap_count)
    with st.expander("What this diagnostic score means"):
        st.write(
            "The existing scoring engine starts each control at 100 and deducts for detected "
            "metadata or seed-data gaps. A score of 100 can mean no check detected a gap; "
            "it does not mean a control was verified. No legal deadlines are assigned to models."
        )
        for limitation in reference["assessment_limitations"]:
            st.write(limitation)

    st.markdown("**Inventory review queue**")
    rows = inventory_review_rows(models)
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.info("No inventory records supplied. Legal applicability remains unassessed.")

    st.markdown("**Selected control diagnostics**")
    st.dataframe(
        pd.DataFrame([
            {
                "Control": score.control_id,
                "Title": score.title,
                "Diagnostic score": score.score,
                "Signals": len(score.finding_ids),
                "Explanation": score.explanation,
            }
            for score in result.scores
        ]),
        use_container_width=True,
        hide_index=True,
    )
    st.markdown("**Signals for review**")
    if result.gaps:
        st.dataframe(
            pd.DataFrame([
                {
                    "Severity": gap.risk.value.title(),
                    "Control": gap.control_id,
                    "Description": gap.description,
                    "Basis": gap.evidence["basis"],
                    "Suggested follow-up": gap.remediation,
                }
                for gap in result.gaps
            ]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No metadata signals detected. Control effectiveness is still unverified.")
