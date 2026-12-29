from compliance.traceshield import PipelineResult, run_demo_assessment
from dashboard.traceshield_view import _extract_errors, _materialise_result


def test_materialise_result_accepts_pipeline_result_instance() -> None:
    result = run_demo_assessment()

    materialised = _materialise_result(result)

    assert isinstance(materialised, PipelineResult)
    assert materialised.run_id == result.run_id


def test_extract_errors_accepts_dict_payload() -> None:
    assert _extract_errors({"errors": ["boom"]}) == ["boom"]
    assert _extract_errors({"errors": "boom"}) == ["boom"]
    assert _extract_errors({}) == []
