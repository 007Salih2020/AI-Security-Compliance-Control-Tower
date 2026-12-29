from app.services import discover_and_register_models, reset_state
from models_inventory.azure_discovery import AzureDiscoveryError
from models_inventory.registry import discover_models_with_metadata
from models_inventory.workspace_discovery import discover_workspace_models


def test_local_model_discovery_returns_five_records():
    reset_state(clear_reports=True)
    models = discover_and_register_models(source="local")

    assert len(models) == 5
    assert sum(1 for model in models if model.owner.lower() == "unknown") == 2


def test_workspace_model_discovery_detects_repo_integrations(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    app_dir = root / "app"
    app_dir.mkdir(parents=True)
    (app_dir / "agent.py").write_text(
        """
from openai import AzureOpenAI

logger.info("audit telemetry enabled")
client = AzureOpenAI(
    azure_endpoint="https://contoso.openai.azure.com/",
    api_version="2024-02-01",
    api_key="test",
)
MODEL = "gpt-4o-mini"
SYSTEM = "Security agent handling pii and incident response workflows"
        """.strip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("WORKSPACE_DISCOVERY_ROOTS", str(root))

    reset_state(clear_reports=True)
    models = discover_and_register_models(source="workspace")

    assert len(models) == 1
    model = models[0]
    assert model.source == "workspace_scan"
    assert model.platform == "Azure OpenAI"
    assert model.model_name == "gpt-4o-mini"
    assert model.used_by_agent is True
    assert model.logging_enabled is True
    assert model.processes_personal_data is True


def test_workspace_discovery_does_not_create_unresolved_or_malformed_models(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "config.py").write_text(
        "from openai import OpenAI\nMODEL = os.getenv('OPENAI_MODEL')\n",
        encoding="utf-8",
    )
    (root / "broken.env").write_text(
        "AZURE_OPENAI_DEPLOYMENT = environment=environment\\n[r]*[\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("WORKSPACE_DISCOVERY_ROOTS", str(root))

    reset_state(clear_reports=True)
    assert discover_and_register_models(source="workspace") == []


def test_workspace_discovery_ignores_its_inventory_adapter_package(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    adapter_dir = root / "models_inventory"
    adapter_dir.mkdir(parents=True)
    (adapter_dir / "azure_discovery.py").write_text(
        'from openai import AzureOpenAI\nMODEL = "gpt-4.1"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("WORKSPACE_DISCOVERY_ROOTS", str(root))

    assert discover_workspace_models() == []


def test_auto_model_discovery_falls_back_to_local_and_workspace_when_azure_fails(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    app_dir = root / "app"
    app_dir.mkdir(parents=True)
    (app_dir / "assistant.py").write_text(
        """
import anthropic

client = anthropic.Anthropic(api_key="test")
MODEL = "claude-3-5-sonnet"
        """.strip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("ENABLE_AZURE_DISCOVERY", "true")
    monkeypatch.setenv("WORKSPACE_DISCOVERY_ROOTS", str(root))
    monkeypatch.setattr(
        "models_inventory.registry.discover_models_via_azure",
        lambda force_live=True: (_ for _ in ()).throw(AzureDiscoveryError("azure auth missing")),
    )

    snapshot = discover_models_with_metadata(source="auto")

    assert "local_fallback" in snapshot.mode
    assert any(model.source == "local_sample" for model in snapshot.models)
    assert any(model.source == "workspace_scan" for model in snapshot.models)
    assert "fell back to local sample data" in snapshot.message
