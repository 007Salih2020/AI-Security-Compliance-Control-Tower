from app.database import get_db
from app.services import run_demo
from compliance.saco import Framework, SacoAssessment


def test_nist_ai_rmf_assessment_scores_four_core_functions() -> None:
    run_demo()
    models = get_db().get_models()

    result = SacoAssessment().run(Framework.NIST_AI_RMF, models=models)

    assert result.framework == Framework.NIST_AI_RMF
    assert result.control_count == 4
    assert {score.control_id for score in result.scores} == {
        "NISTAIRMF-GOVERN",
        "NISTAIRMF-MAP",
        "NISTAIRMF-MEASURE",
        "NISTAIRMF-MANAGE",
    }
    assert any(gap.control_id == "NISTAIRMF-GOVERN" for gap in result.gaps)
    assert any(gap.control_id == "NISTAIRMF-MEASURE" for gap in result.gaps)
    assert result.overall_score < 100
