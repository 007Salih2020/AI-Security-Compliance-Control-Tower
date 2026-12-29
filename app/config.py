from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

ROOT_DIR = Path(__file__).resolve().parent.parent


def _to_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class Settings:
    app_name: str = field(default_factory=lambda: os.getenv("APP_NAME", "AI Control Tower"))
    environment: str = field(default_factory=lambda: os.getenv("APP_ENV", "local"))
    demo_mode: bool = field(default_factory=lambda: _to_bool(os.getenv("DEMO_MODE"), True))
    enable_azure_discovery: bool = field(default_factory=lambda: _to_bool(os.getenv("ENABLE_AZURE_DISCOVERY"), False))
    data_store_path: Path = field(default_factory=lambda: Path(os.getenv("DATA_STORE_PATH", ROOT_DIR / "data" / "store.json")))
    reports_dir: Path = field(default_factory=lambda: Path(os.getenv("REPORTS_DIR", ROOT_DIR / "reports")))
    samples_dir: Path = field(default_factory=lambda: Path(os.getenv("SAMPLES_DIR", ROOT_DIR / "samples")))
    default_ui_port: int = field(default_factory=lambda: int(os.getenv("UI_PORT", "8503")))
    default_api_port: int = field(default_factory=lambda: int(os.getenv("API_PORT", "8000")))

    azure_tenant_id: str = field(default_factory=lambda: os.getenv("AZURE_TENANT_ID", ""))
    azure_client_id: str = field(default_factory=lambda: os.getenv("AZURE_CLIENT_ID", ""))
    azure_client_secret: str = field(default_factory=lambda: os.getenv("AZURE_CLIENT_SECRET", ""))
    azure_subscription_id: str = field(default_factory=lambda: os.getenv("AZURE_SUBSCRIPTION_ID", ""))
    azure_auth_mode: str = field(default_factory=lambda: os.getenv("AZURE_AUTH_MODE", "auto").strip().lower())
    azure_activity_log_lookback_hours: int = field(
        default_factory=lambda: int(os.getenv("AZURE_ACTIVITY_LOG_LOOKBACK_HOURS", "24"))
    )
    azure_policy_query_limit: int = field(default_factory=lambda: int(os.getenv("AZURE_POLICY_QUERY_LIMIT", "200")))

    azure_openai_endpoint: str = field(default_factory=lambda: os.getenv("AZURE_OPENAI_ENDPOINT", ""))
    azure_openai_api_key: str = field(
        default_factory=lambda: os.getenv("AZURE_OPENAI_API_KEY", os.getenv("AZURE_OPENAI_KEY", ""))
    )
    azure_openai_deployment: str = field(default_factory=lambda: os.getenv("AZURE_OPENAI_DEPLOYMENT", ""))
    azure_openai_api_version: str = field(default_factory=lambda: os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-01"))

    # AWS Bedrock — kept fully separate from Azure OpenAI on purpose.
    # The bearer token is for invoking a Bedrock model; AWS account / discovery
    # credentials are tracked separately under AWS_* and only used if/when
    # native Bedrock inventory discovery is enabled.
    enable_bedrock: bool = field(default_factory=lambda: _to_bool(os.getenv("ENABLE_BEDROCK"), False))
    aws_bearer_token_bedrock: str = field(default_factory=lambda: os.getenv("AWS_BEARER_TOKEN_BEDROCK", ""))
    bedrock_model_id: str = field(default_factory=lambda: os.getenv("BEDROCK_MODEL_ID", ""))
    bedrock_region: str = field(default_factory=lambda: os.getenv("BEDROCK_REGION", "us-east-1"))
    bedrock_endpoint: str = field(default_factory=lambda: os.getenv("BEDROCK_ENDPOINT", ""))
    enable_bedrock_discovery: bool = field(
        default_factory=lambda: _to_bool(os.getenv("ENABLE_BEDROCK_DISCOVERY"), False)
    )
    aws_account_id: str = field(default_factory=lambda: os.getenv("AWS_ACCOUNT_ID", ""))
    aws_region: str = field(default_factory=lambda: os.getenv("AWS_REGION", ""))
    aws_access_key_id: str = field(default_factory=lambda: os.getenv("AWS_ACCESS_KEY_ID", ""))
    aws_secret_access_key: str = field(default_factory=lambda: os.getenv("AWS_SECRET_ACCESS_KEY", ""))
    aws_session_token: str = field(default_factory=lambda: os.getenv("AWS_SESSION_TOKEN", ""))
    prowler_output_dir: Path = field(
        default_factory=lambda: Path(os.getenv("PROWLER_OUTPUT_DIR", ROOT_DIR / "data" / "prowler-output"))
    )
    prowler_output_filename_prefix: str = field(
        default_factory=lambda: os.getenv("PROWLER_OUTPUT_FILENAME_PREFIX", "controllens-azure-security")
    )
    prowler_binary: str = field(default_factory=lambda: os.getenv("PROWLER_BINARY", "prowler"))
    enable_local_prowler_execution: bool = field(
        default_factory=lambda: _to_bool(os.getenv("ENABLE_LOCAL_PROWLER_EXECUTION"), False)
    )
    # Prowler CLI does not require a Prowler product key; it authenticates
    # directly to the selected cloud.  These settings are only for the
    # optional Prowler Cloud / self-managed Prowler App API connector.
    prowler_api_key: str = field(
        default_factory=lambda: os.getenv("PROWLER_API_KEY", os.getenv("PROWLER_APP_API_KEY", ""))
    )
    prowler_api_url: str = field(
        default_factory=lambda: os.getenv("PROWLER_API_URL", "https://api.prowler.com/api/v1").rstrip("/")
    )
    prowler_api_page_size: int = field(default_factory=lambda: int(os.getenv("PROWLER_API_PAGE_SIZE", "100")))
    prowler_include_local_output: bool = field(
        default_factory=lambda: _to_bool(
            os.getenv("PROWLER_INCLUDE_LOCAL_OUTPUT"),
            not bool(os.getenv("PROWLER_API_KEY") or os.getenv("PROWLER_APP_API_KEY")),
        )
    )
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    github_repository: str = field(default_factory=lambda: os.getenv("GITHUB_REPOSITORY", ""))
    github_api_url: str = field(default_factory=lambda: os.getenv("GITHUB_API_URL", "https://api.github.com"))
    github_artifacts_dir: Path = field(
        default_factory=lambda: Path(os.getenv("GITHUB_ARTIFACTS_DIR", ROOT_DIR / "data" / "github-artifacts"))
    )
    github_artifact_names: str = field(
        default_factory=lambda: os.getenv("GITHUB_ARTIFACT_NAMES", "sarif,sbom,security,codeql")
    )
    github_artifact_limit: int = field(default_factory=lambda: int(os.getenv("GITHUB_ARTIFACT_LIMIT", "3")))

    # Azure DevOps — separate block from GitHub on purpose. Both are CI
    # platforms, but they have different APIs, auth (PAT vs OAuth), and
    # artifact shapes. Mixing them produced subtle bugs in the past.
    enable_azure_devops: bool = field(default_factory=lambda: _to_bool(os.getenv("ENABLE_AZURE_DEVOPS"), False))
    azure_devops_org: str = field(default_factory=lambda: os.getenv("AZURE_DEVOPS_ORG", ""))
    azure_devops_project: str = field(default_factory=lambda: os.getenv("AZURE_DEVOPS_PROJECT", ""))
    azure_devops_pat: str = field(default_factory=lambda: os.getenv("AZURE_DEVOPS_PAT", ""))
    azure_devops_api_url: str = field(
        default_factory=lambda: os.getenv("AZURE_DEVOPS_API_URL", "https://dev.azure.com")
    )
    azure_devops_artifacts_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("AZURE_DEVOPS_ARTIFACTS_DIR", ROOT_DIR / "data" / "azure-devops-artifacts")
        )
    )
    azure_devops_artifact_names: str = field(
        default_factory=lambda: os.getenv(
            "AZURE_DEVOPS_ARTIFACT_NAMES", "sarif,sbom,security,redteam,llm-red-team-ci"
        )
    )
    azure_devops_artifact_limit: int = field(default_factory=lambda: int(os.getenv("AZURE_DEVOPS_ARTIFACT_LIMIT", "3")))

    # Palantir Foundry / AIP. A temporary token is useful for development;
    # production integrations should use an OAuth2 client-credentials flow.
    palantir_foundry_url: str = field(
        default_factory=lambda: os.getenv("PALANTIR_FOUNDRY_URL", "").rstrip("/")
    )
    palantir_token: str = field(default_factory=lambda: os.getenv("PALANTIR_TOKEN", ""))
    palantir_ontology_rid: str = field(default_factory=lambda: os.getenv("PALANTIR_ONTOLOGY_RID", ""))
    palantir_client_id: str = field(default_factory=lambda: os.getenv("PALANTIR_CLIENT_ID", ""))
    palantir_client_secret: str = field(default_factory=lambda: os.getenv("PALANTIR_CLIENT_SECRET", ""))
    workspace_discovery_roots: str = field(default_factory=lambda: os.getenv("WORKSPACE_DISCOVERY_ROOTS", str(ROOT_DIR)))
    workspace_discovery_ignore_dirs: str = field(
        default_factory=lambda: os.getenv(
            "WORKSPACE_DISCOVERY_IGNORE_DIRS",
            ".git,.pytest_cache,.ruff_cache,.venv,__pycache__,data,docs,node_modules,reports,samples,tests,venv",
        )
    )
    workspace_discovery_max_file_size_kb: int = field(
        default_factory=lambda: int(os.getenv("WORKSPACE_DISCOVERY_MAX_FILE_SIZE_KB", "256"))
    )
    workspace_discovery_max_files: int = field(default_factory=lambda: int(os.getenv("WORKSPACE_DISCOVERY_MAX_FILES", "2500")))


def get_settings() -> Settings:
    settings = Settings()
    settings.data_store_path.parent.mkdir(parents=True, exist_ok=True)
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    settings.samples_dir.mkdir(parents=True, exist_ok=True)
    settings.prowler_output_dir.mkdir(parents=True, exist_ok=True)
    settings.github_artifacts_dir.mkdir(parents=True, exist_ok=True)
    settings.azure_devops_artifacts_dir.mkdir(parents=True, exist_ok=True)
    return settings
