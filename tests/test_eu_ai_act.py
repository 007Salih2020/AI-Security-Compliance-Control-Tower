from datetime import date
from types import SimpleNamespace

import pytest

from compliance.saco import Framework, SacoAssessment
from compliance.saco.eu_ai_act_regulatory import regulatory_context
from dashboard.eu_ai_act_view import inventory_review_rows


@pytest.mark.parametrize(
    ("as_of", "expected"),
    [
        ("2026-06-15", "proposed"),
        ("2026-06-16", "parliament_adopted"),
        ("2026-06-28", "parliament_adopted"),
        ("2026-06-29", "adopted_pending_publication"),
        ("2026-07-23", "adopted_pending_publication"),
        ("2026-07-24", "published_pending_entry_into_force"),
        ("2026-07-26", "published_pending_entry_into_force"),
        ("2026-07-27", "in_force"),
    ],
)
def test_adoption_publication_and_entry_into_force_are_distinct(as_of, expected):
    context = regulatory_context(date.fromisoformat(as_of))
    assert context["amendment_status"] == expected


def test_high_risk_extensions_do_not_replace_general_or_transparency_dates():
    context = regulatory_context()
    milestones = {item["id"]: item for item in context["application_milestones"]}
    assert milestones["general_application"]["date"] == "2026-08-02"
    assert milestones["article_50_2_transition"]["date"] == "2026-12-02"
    assert "before 2 August 2026" in milestones["article_50_2_transition"]["qualification"]
    assert milestones["annex_iii"]["date"] == "2027-12-02"
    assert milestones["annex_iii"]["previous_date"] == "2026-08-02"
    assert milestones["annex_i"]["date"] == "2028-08-02"
    assert milestones["annex_i"]["previous_date"] == "2027-08-02"
    assert "previous_date" not in milestones["general_application"]
    for item in context["application_milestones"] + context["legislative_events"]:
        assert item["source"] in context["sources"]
        if "previous_source" in item:
            assert item["previous_source"] in context["sources"]
        date.fromisoformat(item["date"])
    assert regulatory_context(date(2027, 1, 1))["source_review_required"] is True


def test_metadata_and_no_metadata_triggers_never_assign_legal_classification():
    rows = inventory_review_rows([
        SimpleNamespace(model_name="production-agent", environment="production", used_by_agent=True),
        SimpleNamespace(model_name="public-dev", environment="development", internet_accessible=True),
        SimpleNamespace(model_name="unknown-purpose", environment="development"),
    ])
    assert len({row["Review trigger"] for row in rows}) == 3
    assert {row["Legal classification"] for row in rows} == {"Not assessed"}
    assert all("Risk class" not in row for row in rows)


def test_serialized_assessment_preserves_reference_and_unverified_evidence_basis():
    model = SimpleNamespace(
        model_name="review-me", model_inventory_id="test-model", used_by_agent=True,
        environment="production", owner="unknown",
    )
    payload = SacoAssessment().run(Framework.EU_AI_ACT, models=[model]).model_dump(mode="json")
    metadata = payload["metadata"]
    assert metadata["legal_compliance_determined"] is False
    assert metadata["regulatory_context"]["amending_regulation"] == "Regulation (EU) 2026/1744"
    assert metadata["regulatory_context"]["legal_applicability"] == "requires_review"
    assert {gap["evidence"]["basis"] for gap in payload["gaps"]} == {"inventory_heuristic", "mock_seed"}
    assert all(gap["evidence"]["legal_applicability"] == "not_determined" for gap in payload["gaps"])
    assert not any("High-risk model" in gap["description"] for gap in payload["gaps"])


def test_empty_inventory_does_not_present_audit_readiness_in_dashboard():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_string(
        "from compliance.saco import SacoAssessment\n"
        "from dashboard.eu_ai_act_view import render_eu_ai_act_view\n"
        "render_eu_ai_act_view(assessor=SacoAssessment(), models=[])\n"
    ).run(timeout=20)
    assert not app.exception
    assert any(metric.value == "Requires review" for metric in app.metric)
    assert not any("Audit ready" in str(metric.value) for metric in app.metric)
    assert any("27 July 2026" in info.value for info in app.info)
    timeline = app.dataframe[0].value
    assert {"2026-08-02", "2026-12-02", "2027-12-02", "2028-08-02"} <= set(timeline["Date"])
    stand_alone = timeline[timeline["Scope"].str.contains("Annex III")].iloc[0]
    assert stand_alone["Previous date"] == "2026-08-02"
    assert stand_alone["Date"] == "2027-12-02"
    product = timeline[timeline["Scope"].str.contains("Article 6\\(1\\)")].iloc[0]
    assert product["Previous date"] == "2027-08-02"
    assert product["Date"] == "2028-08-02"
    assert any("mock Sentinel" in warning.value for warning in app.warning)
