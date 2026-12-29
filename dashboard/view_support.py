from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Iterable, List, Sequence

from app import account_directory
from app.models import EvidenceMetadata, ModelInventoryRecord, NormalizedFinding

_AZURE_SUBSCRIPTION_RE = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_AWS_ACCOUNT_RE = re.compile(r"arn:aws:[^:]+:[^:]*:([^:]+):", re.IGNORECASE)
_GCP_PROJECT_RE = re.compile(r"/projects/([^/]+)|projects/([^/]+)", re.IGNORECASE)


def model_cloud_label(model: ModelInventoryRecord) -> str:
    platform = (model.platform or "").lower()
    provider = (model.provider or "").lower()
    source = (model.source or "").lower()

    if "azure" in platform or "azure" in provider or source.startswith("azure"):
        return "Azure"
    if "aws" in platform or "bedrock" in platform or "bedrock" in provider or source.startswith("bedrock"):
        return "AWS"
    if "google" in platform or "gcp" in platform or "vertex" in platform or "google" in provider:
        return "Google Cloud"
    if "workspace" in source:
        return "Workspace"
    return "Other"


def model_subscription_label(model: ModelInventoryRecord) -> str:
    info = account_directory.lookup(model.subscription_id)
    if info is not None:
        return info.account_name
    return model.subscription_id or "unknown"


def finding_cloud_label(finding: NormalizedFinding) -> str:
    resource_id = (finding.resource_id or "").lower()
    provider = (finding.provider or "").lower()
    source = (finding.source_tool or "").lower()
    service = (finding.service or "").lower()

    if "/subscriptions/" in resource_id or "azure" in provider or "azure" in service:
        return "Azure"
    if resource_id.startswith("arn:aws:") or "aws" in provider or "bedrock" in provider or "aws" in service:
        return "AWS"
    if "projects/" in resource_id or "google" in provider or "gcp" in provider or "vertex" in provider:
        return "Google Cloud"
    if source in {"sarif", "sbom", "github advanced security", "agent trace"}:
        return "Other"
    return "Other"


def finding_subscription_label(finding: NormalizedFinding) -> str | None:
    resource_id = finding.resource_id or ""

    azure_match = _AZURE_SUBSCRIPTION_RE.search(resource_id)
    if azure_match:
        subscription_id = azure_match.group(1)
        info = account_directory.lookup(subscription_id)
        return info.account_name if info is not None else subscription_id

    aws_match = _AWS_ACCOUNT_RE.search(resource_id)
    if aws_match:
        return aws_match.group(1)

    gcp_match = _GCP_PROJECT_RE.search(resource_id)
    if gcp_match:
        return gcp_match.group(1) or gcp_match.group(2)

    return None


def available_cloud_options(
    models: Sequence[ModelInventoryRecord],
    *,
    findings: Sequence[NormalizedFinding] | None = None,
    configured_azure_subscription_ids: Sequence[str] | None = None,
) -> List[str]:
    preferred = ["Azure", "AWS", "Google Cloud", "Workspace", "Other"]
    seen = {model_cloud_label(model) for model in models}
    seen.update(finding_cloud_label(finding) for finding in (findings or []))
    if configured_azure_subscription_ids:
        seen.add("Azure")
    return [label for label in preferred if label in seen]


def available_subscription_options(
    models: Sequence[ModelInventoryRecord],
    *,
    findings: Sequence[NormalizedFinding] | None = None,
    clouds: Sequence[str] | None = None,
    configured_azure_subscription_ids: Sequence[str] | None = None,
) -> List[str]:
    """Return subscription labels relevant to the selected cloud scope.

    Configured Azure subscription IDs are valid filter scopes even before a
    live inventory refresh has produced model records for them.
    """
    cloud_set = set(clouds or [])
    labels = {
        model_subscription_label(model)
        for model in models
        if not cloud_set or model_cloud_label(model) in cloud_set
    }
    labels.update(
        label
        for finding in (findings or [])
        if (not cloud_set or finding_cloud_label(finding) in cloud_set)
        and (label := finding_subscription_label(finding)) is not None
    )
    if not cloud_set or "Azure" in cloud_set:
        labels.update(
            account_directory.display_name(subscription_id)
            for subscription_id in (configured_azure_subscription_ids or [])
            if subscription_id
        )
    return sorted(labels, key=str.lower)


def filter_models(
    models: Sequence[ModelInventoryRecord],
    *,
    clouds: Sequence[str] | None = None,
    subscriptions: Sequence[str] | None = None,
) -> List[ModelInventoryRecord]:
    cloud_set = set(clouds or [])
    subscription_set = set(subscriptions or [])

    filtered: List[ModelInventoryRecord] = []
    for model in models:
        if cloud_set and model_cloud_label(model) not in cloud_set:
            continue
        if subscription_set and model_subscription_label(model) not in subscription_set:
            continue
        filtered.append(model)
    return filtered


def filter_findings(
    findings: Sequence[NormalizedFinding],
    *,
    clouds: Sequence[str] | None = None,
    subscriptions: Sequence[str] | None = None,
) -> List[NormalizedFinding]:
    cloud_set = set(clouds or [])
    subscription_set = set(subscriptions or [])

    filtered: List[NormalizedFinding] = []
    for finding in findings:
        if cloud_set and finding_cloud_label(finding) not in cloud_set:
            continue
        subscription_label = finding_subscription_label(finding)
        if subscription_set and subscription_label not in subscription_set:
            continue
        filtered.append(finding)
    return filtered


def filter_reports(
    reports: Sequence[EvidenceMetadata],
    *,
    model_ids: Iterable[str],
    finding_ids: Iterable[str],
) -> List[EvidenceMetadata]:
    model_id_set = set(model_ids)
    finding_id_set = set(finding_ids)
    filtered: List[EvidenceMetadata] = []
    for report in reports:
        if report.target_type == "model" and report.target_id not in model_id_set:
            continue
        if report.target_type == "finding" and report.target_id not in finding_id_set:
            continue
        filtered.append(report)
    return filtered


def build_reports_archive(reports: Sequence[EvidenceMetadata]) -> bytes:
    buffer = io.BytesIO()
    used_names: set[str] = set()

    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        manifest = []
        for report in reports:
            manifest.append(report.model_dump(mode="json"))
            for raw_path in [report.markdown_path, report.json_path]:
                if not raw_path:
                    continue
                path = Path(raw_path)
                if not path.exists() or not path.is_file():
                    continue
                arcname = _dedupe_name(path.name, used_names)
                archive.writestr(arcname, path.read_bytes())
        archive.writestr("manifest.json", _manifest_bytes(manifest))

    return buffer.getvalue()


def _manifest_bytes(manifest: List[dict]) -> bytes:
    import json

    return json.dumps(manifest, indent=2).encode("utf-8")


def _dedupe_name(name: str, used_names: set[str]) -> str:
    if name not in used_names:
        used_names.add(name)
        return name

    stem = Path(name).stem
    suffix = Path(name).suffix
    counter = 2
    while True:
        candidate = f"{stem}-{counter}{suffix}"
        if candidate not in used_names:
            used_names.add(candidate)
            return candidate
        counter += 1
