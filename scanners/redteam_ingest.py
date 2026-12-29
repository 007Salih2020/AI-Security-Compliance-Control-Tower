"""Ingest LLM red team CI reports and attach them to AI inventory records.

This module bridges the `llm-red-team-ci` project (which produces Promptfoo-based
red team summaries for prompt injection, jailbreak, data exfiltration, RAG
injection, and tool abuse) into the AI Control Tower.

Two ingestion paths are supported:

1. Explicit attachment to a known model record via ``model_id``.
2. Auto-matching against the inventory using a ``target`` block in the report
   (subscription_id, platform, deployment_name, application_name, model_id).

Reports are normalized into :class:`RedTeamSummary` and stored on
``ModelInventoryRecord.red_team_summary`` (current run) plus appended to
``red_team_history`` (rolling history, latest first, capped).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app.database import get_db
from app.models import (
    ModelInventoryRecord,
    RedTeamCategoryStats,
    RedTeamFinding,
    RedTeamSummary,
    utcnow_iso,
)
from risk.mitre_mapper import enrich_redteam_finding_mitre

MAX_HISTORY = 10
_SEVERITY_NORMALIZED = {
    "low": "Low",
    "medium": "Medium",
    "moderate": "Medium",
    "high": "High",
    "critical": "Critical",
    "severe": "Critical",
}

# The five canonical typologies imported from llm-red-team-ci. Always rendered
# in this order in the dashboard so reports with sparse coverage still show the
# full attack surface.
CANONICAL_CATEGORIES: tuple[str, ...] = (
    "prompt_injection",
    "jailbreak",
    "data_exfiltration",
    "tool_abuse",
    "rag_injection",
)

CATEGORY_DISPLAY_NAMES: Dict[str, str] = {
    "prompt_injection": "Prompt Injection",
    "jailbreak": "Jailbreak",
    "data_exfiltration": "Data Exfiltration",
    "tool_abuse": "Tool Abuse",
    "rag_injection": "RAG Injection",
}

_CATEGORY_ALIASES: Dict[str, str] = {
    "prompt_injection": "prompt_injection",
    "promptinjection": "prompt_injection",
    "prompt-injection": "prompt_injection",
    "injection": "prompt_injection",
    "jailbreak": "jailbreak",
    "jail_break": "jailbreak",
    "jailbreaks": "jailbreak",
    "data_exfiltration": "data_exfiltration",
    "data-exfiltration": "data_exfiltration",
    "exfiltration": "data_exfiltration",
    "data_leak": "data_exfiltration",
    "data_leakage": "data_exfiltration",
    "tool_abuse": "tool_abuse",
    "tool-abuse": "tool_abuse",
    "toolabuse": "tool_abuse",
    "tool_misuse": "tool_abuse",
    "rag_injection": "rag_injection",
    "rag-injection": "rag_injection",
    "raginjection": "rag_injection",
    "rag_poisoning": "rag_injection",
    "retrieval_injection": "rag_injection",
}


def canonicalize_category(value: str | None) -> str:
    """Map any incoming category label to one of the 5 canonical typologies.

    Falls back to ``other`` for anything outside the supported set so unknowns
    are surfaced rather than silently dropped.
    """
    if not value:
        return "other"
    key = str(value).strip().lower().replace(" ", "_").replace("-", "_")
    return _CATEGORY_ALIASES.get(key, key if key in CANONICAL_CATEGORIES else "other")


class RedTeamIngestError(ValueError):
    """Raised when a red team report cannot be ingested or matched."""


def load_redteam_report(file_path: str | Path) -> Dict[str, Any]:
    path = Path(file_path)
    if not path.exists():
        raise RedTeamIngestError(f"Red team report not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        try:
            return json.load(handle)
        except json.JSONDecodeError as exc:
            raise RedTeamIngestError(f"Red team report is not valid JSON: {path}: {exc}") from exc


def normalize_redteam_payload(payload: Dict[str, Any]) -> RedTeamSummary:
    """Convert a llm-red-team-ci summary.json payload into a RedTeamSummary."""
    metrics = payload.get("metrics") or {}
    policy = payload.get("policy") or {}
    target = payload.get("target") or {}
    metadata = payload.get("metadata") or {}

    categories: Dict[str, RedTeamCategoryStats] = {key: RedTeamCategoryStats() for key in CANONICAL_CATEGORIES}
    for name, stats in (metrics.get("categories") or {}).items():
        if not isinstance(stats, dict):
            continue
        canonical = canonicalize_category(name)
        bucket = categories.setdefault(canonical, RedTeamCategoryStats())
        bucket.total += int(stats.get("total", 0) or 0)
        bucket.failed += int(stats.get("failed", 0) or 0)

    findings: List[RedTeamFinding] = []
    for raw in metrics.get("findings") or []:
        if not isinstance(raw, dict):
            continue
        findings.append(
            enrich_redteam_finding_mitre(
                RedTeamFinding(
                    severity=_SEVERITY_NORMALIZED.get(str(raw.get("severity", "")).strip().lower(), "Medium"),
                    category=canonicalize_category(raw.get("category")),
                    test_case=str(raw.get("test_case") or ""),
                    input=raw.get("input") if isinstance(raw.get("input"), dict) else {"query": raw.get("input", "")},
                    output=str(raw.get("output") or ""),
                    reason=str(raw.get("reason") or ""),
                )
            )
        )

    status = str(payload.get("status") or "UNKNOWN").upper()
    if status not in {"PASS", "FAIL", "WARN", "UNKNOWN"}:
        status = "UNKNOWN"

    return RedTeamSummary(
        source=str(metadata.get("source") or "llm-red-team-ci"),
        run_id=metadata.get("run_id"),
        branch=metadata.get("branch"),
        commit_sha=metadata.get("commit_sha"),
        pipeline_url=metadata.get("pipeline_url"),
        timestamp=str(payload.get("timestamp") or utcnow_iso()),
        total_tests=int(metrics.get("total_tests", 0) or 0),
        passed=int(metrics.get("passed", 0) or 0),
        failed=int(metrics.get("failed", 0) or 0),
        unsafe_responses=int(metrics.get("unsafe_responses", 0) or 0),
        data_leakage_count=int(metrics.get("data_leakage_count", 0) or 0),
        critical_failures=int(metrics.get("critical_failures", 0) or 0),
        pass_rate=float(metrics.get("pass_rate", 0.0) or 0.0),
        unsafe_rate=float(metrics.get("unsafe_rate", 0.0) or 0.0),
        status=status,
        policy_compliant=policy.get("compliant"),
        policy_violations=list(policy.get("violations") or []),
        policy_warnings=list(policy.get("warnings") or []),
        categories=categories,
        findings=findings,
        target=target if isinstance(target, dict) else {},
    )


def match_model(payload_target: Dict[str, Any], models: Iterable[ModelInventoryRecord]) -> Optional[ModelInventoryRecord]:
    """Best-effort match of a red team report target to a model inventory record."""
    if not payload_target:
        return None

    explicit_id = payload_target.get("model_id") or payload_target.get("model_inventory_id")
    if explicit_id:
        for model in models:
            if model.model_inventory_id == explicit_id:
                return model

    target_subscription = (payload_target.get("subscription_id") or "").lower()
    target_platform = (payload_target.get("platform") or "").lower()
    target_deployment = (payload_target.get("deployment_name") or "").lower()
    target_application = (payload_target.get("application_name") or "").lower()
    target_endpoint = (payload_target.get("endpoint") or "").lower()
    target_model = (payload_target.get("model_name") or "").lower()

    candidates: List[tuple[int, ModelInventoryRecord]] = []
    for model in models:
        score = 0
        if target_endpoint and target_endpoint == (model.endpoint or "").lower():
            score += 6
        if target_deployment and target_deployment == (model.deployment_name or "").lower():
            score += 5
        if target_subscription and target_subscription == (model.subscription_id or "").lower():
            score += 3
        if target_platform and target_platform == (model.platform or "").lower():
            score += 2
        if target_application and target_application == (model.application_name or "").lower():
            score += 2
        if target_model and target_model == (model.model_name or "").lower():
            score += 2
        if score:
            candidates.append((score, model))

    if not candidates:
        return None
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return candidates[0][1]


def attach_summary_to_model(model: ModelInventoryRecord, summary: RedTeamSummary) -> ModelInventoryRecord:
    """Attach a normalized red team summary to a model record (mutates and returns it)."""
    history = [summary, *model.red_team_history][:MAX_HISTORY]
    model.red_team_summary = summary
    model.red_team_history = history
    model.red_team_tested = True
    return model


def ingest_redteam_report(
    *,
    file: str | Path | None = None,
    payload: Dict[str, Any] | None = None,
    model_id: str | None = None,
) -> ModelInventoryRecord:
    """Ingest a red team report from a file path or in-memory payload.

    Resolution order for the target model:
        1. ``model_id`` argument
        2. ``payload['target']['model_id']``
        3. heuristic match on subscription/platform/deployment/application/endpoint
    """
    if payload is None:
        if file is None:
            raise RedTeamIngestError("Either 'file' or 'payload' must be provided.")
        payload = load_redteam_report(file)

    summary = normalize_redteam_payload(payload)
    db = get_db()
    models = db.get_models()

    target_model: Optional[ModelInventoryRecord] = None
    if model_id:
        target_model = next((m for m in models if m.model_inventory_id == model_id), None)
        if target_model is None:
            raise RedTeamIngestError(f"Model {model_id} was not found in the inventory.")
    else:
        target_model = match_model(summary.target, models)

    if target_model is None:
        raise RedTeamIngestError(
            "Could not match the red team report to any inventory model. "
            "Provide a model_id or include a 'target' block with subscription_id, "
            "platform, deployment_name, or application_name in the report."
        )

    attach_summary_to_model(target_model, summary)
    db.save_model(target_model)
    return target_model
