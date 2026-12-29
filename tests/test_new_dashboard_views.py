from app.config import Settings
from dashboard.palantir_view import build_palantir_export, palantir_connection_state
from dashboard.prowler_view import prowler_connection_mode, prowler_findings, prowler_findings_by_cloud


def test_palantir_export_has_versioned_object_groups():
    payload = build_palantir_export([], [], [], [])

    assert payload["schema"] == "ai-control-tower-palantir-export/v1"
    assert set(payload["objects"]) == {
        "ai_models",
        "security_findings",
        "evidence_reports",
        "governance_decisions",
    }


def test_connection_states_do_not_claim_live_without_credentials(monkeypatch):
    monkeypatch.delenv("PALANTIR_FOUNDRY_URL", raising=False)
    monkeypatch.delenv("PALANTIR_TOKEN", raising=False)
    monkeypatch.delenv("PALANTIR_CLIENT_ID", raising=False)
    monkeypatch.delenv("PALANTIR_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("PROWLER_API_KEY", raising=False)
    monkeypatch.delenv("PROWLER_APP_API_KEY", raising=False)
    monkeypatch.setenv("ENABLE_LOCAL_PROWLER_EXECUTION", "false")
    settings = Settings()

    assert palantir_connection_state(settings) == "Not configured"
    assert prowler_connection_mode(settings) == "Output ingestion"
    assert prowler_findings([]) == []


def test_prowler_api_key_selects_api_only_mode_by_default(monkeypatch):
    monkeypatch.setenv("PROWLER_API_KEY", "test-key")
    monkeypatch.delenv("PROWLER_APP_API_KEY", raising=False)
    monkeypatch.delenv("PROWLER_INCLUDE_LOCAL_OUTPUT", raising=False)

    settings = Settings()

    assert settings.prowler_include_local_output is False
    assert prowler_connection_mode(settings) == "Prowler Cloud API"


def test_prowler_findings_are_split_by_cloud():
    from app.database import get_db
    from app.services import run_demo

    run_demo()
    sample = get_db().get_findings()[0]
    azure = sample.model_copy(
        update={
            "finding_id": "PROWLER-AZURE",
            "source_tool": "Prowler",
            "provider": "Azure",
            "resource_id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/a",
        }
    )
    aws = sample.model_copy(
        update={
            "finding_id": "PROWLER-AWS",
            "source_tool": "Prowler",
            "provider": "AWS",
            "resource_id": "arn:aws:s3:eu-west-1:123456789012:bucket/a",
        }
    )
    google = sample.model_copy(
        update={
            "finding_id": "PROWLER-GCP",
            "source_tool": "Prowler",
            "provider": "Google Cloud",
            "resource_id": "projects/project-1/locations/global/resources/a",
        }
    )

    grouped = prowler_findings_by_cloud([azure, aws, google])

    assert [finding.finding_id for finding in grouped["Azure"]] == ["PROWLER-AZURE"]
    assert [finding.finding_id for finding in grouped["AWS"]] == ["PROWLER-AWS"]
    assert [finding.finding_id for finding in grouped["Google Cloud"]] == ["PROWLER-GCP"]
