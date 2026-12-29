"""AWS Bedrock model inventory adapter.

Three intentionally separate paths:

1. ``register_configured_bedrock_model`` — turns the single Bedrock model
   declared in ``.env`` (BEDROCK_MODEL_ID + AWS_BEARER_TOKEN_BEDROCK) into a
   ``ModelInventoryRecord``. This is enough for the dashboard to list the
   deployment alongside Azure deployments and to attach llm-red-team-ci
   reports to it.

2. ``discover_bedrock_inventory`` — full AWS Bedrock account discovery.
   Lists foundation models, provisioned throughputs, custom models, and
   imported models for the configured account/region(s). Requires AWS_*
   credentials and ``ENABLE_BEDROCK_DISCOVERY=true``.

3. ``discover_bedrock_models_with_metadata`` — wrapper that returns a
   ``BedrockDiscoveryResult`` with status + records, used by the registry
   layer for the dashboard's Refresh button.

The Bedrock paths never read or share the Azure OpenAI configuration; they
only consume ``BEDROCK_*`` and ``AWS_*`` variables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from app.config import get_settings
from app.models import ModelInventoryRecord

try:  # boto3 is optional at install time; only required for live discovery.
    import boto3  # type: ignore
    from botocore.exceptions import BotoCoreError, ClientError  # type: ignore

    BOTO3_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without boto3 installed
    boto3 = None  # type: ignore
    BotoCoreError = Exception  # type: ignore
    ClientError = Exception  # type: ignore
    BOTO3_AVAILABLE = False


class BedrockDiscoveryError(RuntimeError):
    """Raised when Bedrock discovery is requested but cannot proceed."""


@dataclass(slots=True)
class BedrockDiscoveryResult:
    models: List[ModelInventoryRecord]
    mode: str
    message: str
    warnings: List[str] = field(default_factory=list)


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_PROVIDER_PREFIX_MAP = {
    "amazon": "Amazon (Bedrock)",
    "anthropic": "Anthropic (Bedrock)",
    "ai21": "AI21 Labs (Bedrock)",
    "cohere": "Cohere (Bedrock)",
    "meta": "Meta (Bedrock)",
    "mistral": "Mistral (Bedrock)",
    "stability": "Stability AI (Bedrock)",
    "deepseek": "DeepSeek (Bedrock)",
    "writer": "Writer (Bedrock)",
}


def _provider_for_model(model_id: str) -> str:
    if not model_id:
        return "AWS Bedrock"
    prefix = model_id.split(".", 1)[0].lower()
    return _PROVIDER_PREFIX_MAP.get(prefix, "AWS Bedrock")


def _stable_inventory_id(*parts: str) -> str:
    safe_parts = [p for p in parts if p]
    digest = "-".join(safe_parts).replace(":", "-").replace("/", "-").upper()
    return f"BR-{digest[:60]}"


def _split_model_id(model_id: str) -> tuple[str, str]:
    if not model_id:
        return "", ""
    if ":" in model_id:
        family, version = model_id.split(":", 1)
    else:
        family, version = model_id, ""
    return family, version


def _resolve_regions(settings, fallback: str = "us-east-1") -> List[str]:
    raw = settings.aws_region or settings.bedrock_region or fallback
    return [region.strip() for region in raw.split(",") if region.strip()]


def _aws_client(service: str, region: str, settings):
    if not BOTO3_AVAILABLE:
        raise BedrockDiscoveryError(
            "boto3 is not installed. Add `boto3>=1.34.0` to requirements.txt and reinstall "
            "to enable Bedrock discovery."
        )
    kwargs: Dict[str, Any] = {"region_name": region}
    if settings.aws_access_key_id and settings.aws_secret_access_key:
        kwargs["aws_access_key_id"] = settings.aws_access_key_id
        kwargs["aws_secret_access_key"] = settings.aws_secret_access_key
        if settings.aws_session_token:
            kwargs["aws_session_token"] = settings.aws_session_token
    return boto3.client(service, **kwargs)


def _resolve_account_id(settings) -> str:
    if settings.aws_account_id:
        return settings.aws_account_id
    if not BOTO3_AVAILABLE:
        return "unknown-aws-account"
    try:
        sts = _aws_client("sts", _resolve_regions(settings)[0], settings)
        return str(sts.get_caller_identity().get("Account") or "unknown-aws-account")
    except (BotoCoreError, ClientError, BedrockDiscoveryError):
        return "unknown-aws-account"


# ---------------------------------------------------------------------------
# Path 1: register the model declared in .env
# ---------------------------------------------------------------------------


def register_configured_bedrock_model(
    *,
    application_name: str = "Bedrock Model",
    environment: str = "production",
    business_unit: str = "unknown",
    use_case: str = "unknown",
    owner: str = "unknown",
) -> ModelInventoryRecord:
    """Register the .env-declared Bedrock model into the inventory.

    Raises BedrockDiscoveryError when the bearer token or model ID is missing.
    """
    settings = get_settings()
    if not settings.enable_bedrock:
        raise BedrockDiscoveryError(
            "Bedrock is disabled. Set ENABLE_BEDROCK=true in .env and provide "
            "AWS_BEARER_TOKEN_BEDROCK and BEDROCK_MODEL_ID."
        )
    if not settings.aws_bearer_token_bedrock or not settings.bedrock_model_id:
        raise BedrockDiscoveryError(
            "Bedrock configuration is incomplete. Both AWS_BEARER_TOKEN_BEDROCK "
            "and BEDROCK_MODEL_ID must be set."
        )

    model_id = settings.bedrock_model_id
    region = settings.bedrock_region or "us-east-1"
    account_id = settings.aws_account_id or "unknown-aws-account"
    endpoint = settings.bedrock_endpoint or f"https://bedrock-runtime.{region}.amazonaws.com/"
    family, version = _split_model_id(model_id)
    now = _utcnow_iso()

    return ModelInventoryRecord(
        model_inventory_id=_stable_inventory_id(account_id, region, model_id),
        model_name=model_id,
        deployment_name=model_id,
        provider=_provider_for_model(model_id),
        platform="AWS Bedrock",
        subscription_id=account_id,
        resource_group=region,
        region=region,
        endpoint=endpoint,
        model_family=family,
        model_version=version,
        deployment_type="invoke-model",
        environment=environment,
        owner=owner,
        business_unit=business_unit,
        application_name=application_name,
        use_case=use_case,
        data_classification="internal",
        processes_personal_data=False,
        processes_confidential_data=False,
        internet_accessible=True,
        private_network_enabled=False,
        logging_enabled=False,
        content_filtering_enabled=False,
        evaluation_available=False,
        red_team_tested=False,
        used_by_agent=False,
        approval_status="needs_review",
        discovered_at=now,
        last_seen=now,
        source="bedrock_env_config",
        tags={
            "auth_method": "bearer_token",
            "bedrock_model_id": model_id,
        },
    )


# ---------------------------------------------------------------------------
# Path 2: live AWS discovery
# ---------------------------------------------------------------------------


def discover_bedrock_inventory() -> BedrockDiscoveryResult:
    """Discover Bedrock model deployments across the configured AWS account.

    Iterates each configured region and queries:
      - bedrock.list_foundation_models (managed catalogue)
      - bedrock.list_provisioned_model_throughputs (provisioned capacity)
      - bedrock.list_custom_models (fine-tuned models)
      - bedrock.list_imported_models (imported open-weights models)

    Foundation models are huge in number — to keep the inventory meaningful
    we only register the ones the account *actively uses* (provisioned,
    custom, imported). The single ``BEDROCK_MODEL_ID`` from .env is also
    folded in so Nova-style direct-invoke deployments are tracked even when
    the account has no provisioned throughput configured.
    """
    settings = get_settings()
    if not settings.enable_bedrock_discovery:
        raise BedrockDiscoveryError(
            "Bedrock discovery is disabled. Set ENABLE_BEDROCK_DISCOVERY=true and "
            "provide AWS_ACCOUNT_ID plus valid AWS credentials to enable it."
        )
    if not BOTO3_AVAILABLE:
        raise BedrockDiscoveryError(
            "boto3 is not installed. Add `boto3>=1.34.0` to requirements.txt and reinstall."
        )

    regions = _resolve_regions(settings)
    if not regions:
        raise BedrockDiscoveryError(
            "No AWS region configured. Set AWS_REGION or BEDROCK_REGION in .env."
        )

    account_id = _resolve_account_id(settings)
    warnings: List[str] = []
    records: List[ModelInventoryRecord] = []

    for region in regions:
        try:
            bedrock = _aws_client("bedrock", region, settings)
        except (BotoCoreError, ClientError) as exc:  # pragma: no cover - network failure
            warnings.append(f"Could not create Bedrock client for region {region}: {exc}")
            continue

        records.extend(_collect_provisioned_models(bedrock, account_id, region, warnings))
        records.extend(_collect_custom_models(bedrock, account_id, region, warnings))
        records.extend(_collect_imported_models(bedrock, account_id, region, warnings))

    # Always include the .env-declared model so direct-invoke deployments
    # (such as the Nova bearer-token setup) are visible even if the account
    # has zero provisioned throughput.
    if settings.enable_bedrock and settings.bedrock_model_id and settings.aws_bearer_token_bedrock:
        try:
            env_record = register_configured_bedrock_model()
            env_record.subscription_id = account_id
            records.append(env_record)
        except BedrockDiscoveryError as exc:
            warnings.append(str(exc))

    deduped = _deduplicate(records)

    if not deduped:
        message = (
            f"No Bedrock deployments found for AWS account {account_id} across "
            f"{len(regions)} region(s)."
        )
    else:
        message = (
            f"Discovered {len(deduped)} Bedrock deployments for AWS account "
            f"{account_id} across {len(regions)} region(s)."
        )

    return BedrockDiscoveryResult(
        models=deduped,
        mode="bedrock_live",
        message=message,
        warnings=warnings,
    )


def discover_bedrock_models_with_metadata() -> BedrockDiscoveryResult:
    """Public entry point used by the registry / dashboard."""
    return discover_bedrock_inventory()


# ---------------------------------------------------------------------------
# Internal collectors
# ---------------------------------------------------------------------------


def _collect_provisioned_models(client, account_id: str, region: str, warnings: List[str]) -> List[ModelInventoryRecord]:
    try:
        response = client.list_provisioned_model_throughputs()
    except (BotoCoreError, ClientError) as exc:
        warnings.append(f"list_provisioned_model_throughputs failed in {region}: {exc}")
        return []

    records: List[ModelInventoryRecord] = []
    for entry in response.get("provisionedModelSummaries", []) or []:
        model_id = str(entry.get("modelArn", "")).split("/")[-1] or entry.get("modelId", "")
        provisioned_arn = str(entry.get("provisionedModelArn", ""))
        family, version = _split_model_id(model_id)
        now = _utcnow_iso()
        records.append(
            ModelInventoryRecord(
                model_inventory_id=_stable_inventory_id(account_id, region, "provisioned", provisioned_arn or model_id),
                model_name=model_id or entry.get("provisionedModelName", "bedrock-provisioned"),
                deployment_name=str(entry.get("provisionedModelName", model_id)),
                provider=_provider_for_model(model_id),
                platform="AWS Bedrock",
                subscription_id=account_id,
                resource_group=region,
                region=region,
                endpoint=f"https://bedrock-runtime.{region}.amazonaws.com/",
                model_family=family,
                model_version=version,
                deployment_type="provisioned-throughput",
                environment=_infer_environment(entry),
                owner="unknown",
                business_unit="unknown",
                application_name=str(entry.get("provisionedModelName", "bedrock-provisioned")),
                use_case="unknown",
                data_classification="internal",
                processes_personal_data=False,
                processes_confidential_data=False,
                internet_accessible=True,
                private_network_enabled=False,
                logging_enabled=False,
                content_filtering_enabled=False,
                evaluation_available=False,
                red_team_tested=False,
                used_by_agent=False,
                approval_status="needs_review",
                discovered_at=now,
                last_seen=now,
                source="bedrock_live",
                tags={
                    "provisioned_model_arn": provisioned_arn,
                    "status": str(entry.get("status", "")),
                },
            )
        )
    return records


def _collect_custom_models(client, account_id: str, region: str, warnings: List[str]) -> List[ModelInventoryRecord]:
    try:
        response = client.list_custom_models()
    except (BotoCoreError, ClientError) as exc:
        warnings.append(f"list_custom_models failed in {region}: {exc}")
        return []

    records: List[ModelInventoryRecord] = []
    for entry in response.get("modelSummaries", []) or []:
        model_arn = str(entry.get("modelArn", ""))
        model_name = str(entry.get("modelName", "bedrock-custom-model"))
        base_model = str(entry.get("baseModelName", ""))
        family, version = _split_model_id(base_model or model_name)
        now = _utcnow_iso()
        records.append(
            ModelInventoryRecord(
                model_inventory_id=_stable_inventory_id(account_id, region, "custom", model_arn),
                model_name=model_name,
                deployment_name=model_name,
                provider=_provider_for_model(base_model or model_name),
                platform="AWS Bedrock",
                subscription_id=account_id,
                resource_group=region,
                region=region,
                endpoint=f"https://bedrock-runtime.{region}.amazonaws.com/",
                model_family=family,
                model_version=version,
                deployment_type="custom-model",
                environment="production",
                owner="unknown",
                business_unit="unknown",
                application_name=model_name,
                use_case="unknown",
                data_classification="internal",
                processes_personal_data=False,
                processes_confidential_data=False,
                internet_accessible=True,
                private_network_enabled=False,
                logging_enabled=False,
                content_filtering_enabled=False,
                evaluation_available=False,
                red_team_tested=False,
                used_by_agent=False,
                approval_status="needs_review",
                discovered_at=now,
                last_seen=now,
                source="bedrock_live",
                tags={
                    "model_arn": model_arn,
                    "base_model": base_model,
                },
            )
        )
    return records


def _collect_imported_models(client, account_id: str, region: str, warnings: List[str]) -> List[ModelInventoryRecord]:
    # list_imported_models was added in newer boto versions; ignore if absent.
    paginator = getattr(client, "list_imported_models", None)
    if paginator is None:
        return []
    try:
        response = client.list_imported_models()
    except (BotoCoreError, ClientError, AttributeError) as exc:
        warnings.append(f"list_imported_models failed in {region}: {exc}")
        return []

    records: List[ModelInventoryRecord] = []
    for entry in response.get("modelSummaries", []) or []:
        model_arn = str(entry.get("modelArn", ""))
        model_name = str(entry.get("modelName", "bedrock-imported-model"))
        family, version = _split_model_id(model_name)
        now = _utcnow_iso()
        records.append(
            ModelInventoryRecord(
                model_inventory_id=_stable_inventory_id(account_id, region, "imported", model_arn),
                model_name=model_name,
                deployment_name=model_name,
                provider="Imported (Bedrock)",
                platform="AWS Bedrock",
                subscription_id=account_id,
                resource_group=region,
                region=region,
                endpoint=f"https://bedrock-runtime.{region}.amazonaws.com/",
                model_family=family,
                model_version=version,
                deployment_type="imported-model",
                environment="production",
                owner="unknown",
                business_unit="unknown",
                application_name=model_name,
                use_case="unknown",
                data_classification="internal",
                processes_personal_data=False,
                processes_confidential_data=False,
                internet_accessible=True,
                private_network_enabled=False,
                logging_enabled=False,
                content_filtering_enabled=False,
                evaluation_available=False,
                red_team_tested=False,
                used_by_agent=False,
                approval_status="needs_review",
                discovered_at=now,
                last_seen=now,
                source="bedrock_live",
                tags={"model_arn": model_arn},
            )
        )
    return records


def _infer_environment(entry: Dict[str, Any]) -> str:
    name = str(entry.get("provisionedModelName", "")).lower()
    if any(token in name for token in ("prod", "live")):
        return "production"
    if any(token in name for token in ("stag", "uat")):
        return "staging"
    if any(token in name for token in ("dev", "test", "sandbox")):
        return "development"
    return "production"


def _deduplicate(records: Iterable[ModelInventoryRecord]) -> List[ModelInventoryRecord]:
    deduped: Dict[str, ModelInventoryRecord] = {}
    for record in records:
        deduped[record.model_inventory_id] = record
    return list(deduped.values())
