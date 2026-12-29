from __future__ import annotations

import json
from dataclasses import dataclass
from typing import List

from app.config import get_settings
from app.database import get_db
from app.models import ModelInventoryRecord
from compliance.control_mapper import map_model_to_controls
from models_inventory.azure_discovery import AzureDiscoveryError, AzureDiscoveryResult, discover_models_via_azure
from models_inventory.bedrock_discovery import (
    BedrockDiscoveryError,
    BedrockDiscoveryResult,
    discover_bedrock_models_with_metadata,
)
from models_inventory.local_discovery import discover_local_models
from models_inventory.model_risk_scoring import score_model_risk
from models_inventory.workspace_discovery import discover_workspace_models


@dataclass(slots=True)
class DiscoverySnapshot:
    models: List[ModelInventoryRecord]
    mode: str
    message: str


def discover_models(source: str = "auto") -> List[ModelInventoryRecord]:
    return discover_models_with_metadata(source=source).models


def discover_models_with_metadata(source: str = "auto") -> DiscoverySnapshot:
    normalized = source.strip().lower()
    settings = get_settings()

    if normalized == "local":
        models = discover_local_models()
        return DiscoverySnapshot(
            models=_prepare_models(models),
            mode="local_sample",
            message=f"Discovered {len(models)} models from local sample files.",
        )

    if normalized == "workspace":
        models = discover_workspace_models()
        return DiscoverySnapshot(
            models=_prepare_models(models),
            mode="workspace_scan",
            message=f"Discovered {len(models)} inferred AI/LLM integrations from workspace manifests and code.",
        )

    if normalized == "azure":
        result = discover_models_via_azure(force_live=True)
        return DiscoverySnapshot(
            models=_prepare_models(result.models),
            mode=result.mode,
            message=result.message,
        )

    if normalized == "bedrock":
        result = discover_bedrock_models_with_metadata()
        message = result.message
        if result.warnings:
            message = f"{message} Warnings: {'; '.join(result.warnings[:3])}"
        return DiscoverySnapshot(
            models=_prepare_models(result.models),
            mode=result.mode,
            message=message,
        )

    if normalized in {"auto", "environment"}:
        workspace_models = discover_workspace_models()
        base_models: List[ModelInventoryRecord]
        mode_parts = ["workspace_scan"] if workspace_models else []
        messages: List[str] = []

        if settings.enable_azure_discovery:
            try:
                azure_result = discover_models_via_azure(force_live=True)
                base_models = azure_result.models
                mode_parts.insert(0, azure_result.mode)
                messages.append(azure_result.message)
            except AzureDiscoveryError as exc:
                base_models = discover_local_models()
                mode_parts.insert(0, "local_fallback")
                messages.append(f"Azure discovery failed and fell back to local sample data: {exc}")
        else:
            base_models = discover_local_models()
            mode_parts.insert(0, "local_sample")
            messages.append("Azure discovery is disabled; using local sample inventory.")

        bedrock_models: List[ModelInventoryRecord] = []
        if settings.enable_bedrock_discovery:
            try:
                bedrock_result = discover_bedrock_models_with_metadata()
                bedrock_models = bedrock_result.models
                if bedrock_models:
                    mode_parts.append(bedrock_result.mode)
                messages.append(bedrock_result.message)
                for warning in bedrock_result.warnings[:3]:
                    messages.append(f"Bedrock warning: {warning}")
            except BedrockDiscoveryError as exc:
                messages.append(f"Bedrock discovery skipped: {exc}")

        if workspace_models:
            messages.append(f"Workspace scan added {len(workspace_models)} inferred AI/LLM integrations.")

        prepared = _prepare_models(
            _deduplicate_models([*base_models, *bedrock_models, *workspace_models])
        )
        return DiscoverySnapshot(
            models=prepared,
            mode="+".join(mode_parts),
            message=" ".join(messages),
        )

    raise ValueError(f"Unsupported model discovery source: {source}")


def _prepare_models(models: List[ModelInventoryRecord]) -> List[ModelInventoryRecord]:
    prepared: List[ModelInventoryRecord] = []
    for model in models:
        model = score_model_risk(model)
        model.compliance_mappings = map_model_to_controls(model)
        prepared.append(model)
    return prepared


def _deduplicate_models(models: List[ModelInventoryRecord]) -> List[ModelInventoryRecord]:
    deduped: dict[tuple[str, str, str, str], ModelInventoryRecord] = {}
    for model in models:
        key = (
            model.platform.lower(),
            model.application_name.lower(),
            model.environment.lower(),
            model.model_name.lower(),
        )
        existing = deduped.get(key)
        if existing is None:
            model.tags = {
                **model.tags,
                "sources": sorted({*(model.tags.get("sources") or []), model.source}),
            }
            deduped[key] = model
            continue

        previous_sources = {*(existing.tags.get("sources") or [existing.source]), model.source}
        existing_score = _record_specificity(existing)
        candidate_score = _record_specificity(model)
        if candidate_score > existing_score:
            deduped[key] = model
            existing = model

        existing.tags = {
            **existing.tags,
            "sources": sorted(previous_sources),
        }
    return list(deduped.values())


def _record_specificity(model: ModelInventoryRecord) -> int:
    score = 0
    if model.endpoint:
        score += 3
    if model.owner.lower() != "unknown":
        score += 2
    if model.model_version:
        score += 2
    if model.source == "azure_live":
        score += 4
    if model.source == "bedrock_live":
        score += 4
    if model.source == "workspace_scan":
        score += 1
    return score


# Per-source ownership map. When a refresh runs for a given source, it must
# only delete models that came from one of *its* sources, leaving every other
# platform's records intact. Auto/environment refreshes still wipe everything
# managed by inventory adapters (workspace + cloud) but never the records
# stored manually via cli `register-bedrock-model` or future override paths.
_SOURCE_OWNERSHIP: dict[str, set[str]] = {
    "azure": {"azure_live"},
    "bedrock": {"bedrock_live", "bedrock_env_config"},
    "workspace": {"workspace_scan"},
    "local": {"local_sample"},
    "auto": {"azure_live", "bedrock_live", "bedrock_env_config", "workspace_scan", "local_sample", "local_fallback"},
    "environment": {"azure_live", "bedrock_live", "bedrock_env_config", "workspace_scan", "local_sample", "local_fallback"},
}


def register_discovered_models(source: str = "auto", replace_existing: bool = False) -> List[ModelInventoryRecord]:
    models = discover_models(source=source)
    if not replace_existing:
        return get_db().save_models(models)

    normalized = source.strip().lower()
    owned_sources = _SOURCE_OWNERSHIP.get(normalized)
    if owned_sources is None:
        # Unknown source — fall back to the whole-inventory replace to keep
        # behaviour deterministic.
        return get_db().replace_models(models)
    return get_db().replace_models_for_sources(models, owned_sources)


def discover_azure_models_with_metadata() -> AzureDiscoveryResult:
    return discover_models_via_azure(force_live=True)


def list_models() -> List[ModelInventoryRecord]:
    return get_db().get_models()


def rescore_models() -> List[ModelInventoryRecord]:
    db = get_db()
    rescored: List[ModelInventoryRecord] = []
    for model in db.get_models():
        model = score_model_risk(model)
        model.compliance_mappings = map_model_to_controls(model)
        rescored.append(db.save_model(model))
    return rescored


def unknown_owner_models() -> List[ModelInventoryRecord]:
    return [model for model in get_db().get_models() if model.owner.lower() == "unknown"]


def high_risk_models() -> List[ModelInventoryRecord]:
    return [model for model in get_db().get_models() if model.risk_tier in {"High", "Critical"}]


def export_models(format_name: str = "json") -> str:
    models = [model.model_dump(mode="json") for model in get_db().get_models()]
    if format_name == "json":
        return json.dumps(models, indent=2)
    raise ValueError(f"Unsupported export format: {format_name}")
