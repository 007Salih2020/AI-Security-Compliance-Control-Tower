from pathlib import Path

from app.services import (
    analyze_finding_with_mode,
    generate_finding_evidence,
    ingest_demo,
    replay_governance_trace,
    reset_state,
)


def test_finding_evidence_is_generated_with_files():
    reset_state(clear_reports=True)
    ingest_demo()
    replay_governance_trace()
    metadata = generate_finding_evidence("AZURE-003")

    assert metadata.evidence_id.startswith("EVID-")
    assert Path(metadata.json_path).exists()
    assert Path(metadata.markdown_path).exists()


def test_case_specific_remediation_regenerates_with_context(monkeypatch):
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "")
    reset_state(clear_reports=True)
    ingest_demo()

    finding, mode = analyze_finding_with_mode(
        "AZURE-001",
        additional_context="Private endpoint exists; preserve partner access during Friday change window.",
    )

    assert mode == "deterministic fallback"
    assert finding.ai_analysis is not None
    assert any("Friday change window" in step for step in finding.ai_analysis.remediation_plan)
