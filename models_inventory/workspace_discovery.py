from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Pattern, Sequence

from app.config import get_settings
from app.models import ModelInventoryRecord, utcnow_iso

SUPPORTED_EXTENSIONS = {
    ".env",
    ".cfg",
    ".conf",
    ".ini",
    ".json",
    ".js",
    ".jsx",
    ".py",
    ".sh",
    ".tf",
    ".toml",
    ".ts",
    ".tsx",
    ".yaml",
    ".yml",
}

DEFAULT_IGNORED_DIRS = {
    ".git",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "data",
    "docs",
    "models_inventory",
    "node_modules",
    "reports",
    "samples",
    "tests",
    "venv",
}

LOGGING_TERMS = ("logging", "logger", "audit", "telemetry", "trace", "appinsights", "opentelemetry")
CONTENT_FILTER_TERMS = ("content filter", "content_filter", "moderation", "guardrail", "safety")
EVALUATION_TERMS = ("eval", "evaluation", "benchmark", "braintrust", "openevals", "pytest")
RED_TEAM_TERMS = ("red team", "jailbreak", "prompt injection", "adversarial")
AGENT_TERMS = ("agent", "assistant", "copilot", "tool_call", "function_call", "autonomous")
PERSONAL_DATA_TERMS = ("pii", "personal data", "customer", "identity", "passport", "ssn", "kyc", "sanctions")
CONFIDENTIAL_DATA_TERMS = ("secret", "confidential", "financial", "payment", "source code", "incident", "audit")
REGULATED_DATA_TERMS = ("pci", "phi", "hipaa", "gdpr", "aml", "kyc", "sanctions")


@dataclass(frozen=True)
class ProviderRule:
    key: str
    provider: str
    platform: str
    default_model_name: str
    default_family: str
    trigger_patterns: Sequence[Pattern[str]]
    endpoint_patterns: Sequence[Pattern[str]]
    model_patterns: Sequence[Pattern[str]]


@dataclass
class WorkspaceObservation:
    provider: str
    platform: str
    model_name: str
    model_family: str
    application_name: str
    environment: str
    use_case: str
    endpoint: str = ""
    model_version: str = ""
    processes_personal_data: bool = False
    processes_confidential_data: bool = False
    data_classification: str = "internal"
    private_network_enabled: bool = False
    logging_enabled: bool = False
    content_filtering_enabled: bool = False
    evaluation_available: bool = False
    red_team_tested: bool = False
    used_by_agent: bool = False
    evidence_files: set[str] = field(default_factory=set)
    matched_terms: set[str] = field(default_factory=set)


PROVIDER_RULES: tuple[ProviderRule, ...] = (
    ProviderRule(
        key="azure_openai",
        provider="Microsoft",
        platform="Azure OpenAI",
        default_model_name="unresolved-openai-model",
        default_family="openai",
        trigger_patterns=(
            re.compile(r"azureopenai", re.IGNORECASE),
            re.compile(r"azure_openai", re.IGNORECASE),
            re.compile(r"\.openai\.azure\.com", re.IGNORECASE),
            re.compile(r"ai services", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://[a-z0-9.-]+\.openai\.azure\.com/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(gpt-4o(?:-mini)?|gpt-4\.1(?:-mini)?|o[134](?:-mini)?|text-embedding-[a-z0-9-]+)\b", re.IGNORECASE),
            re.compile(
                r'AZURE_OPENAI_DEPLOYMENT(?:_NAME)?\s*=\s*["\']([a-z0-9][a-z0-9._-]{1,127})["\']',
                re.IGNORECASE,
            ),
        ),
    ),
    ProviderRule(
        key="openai",
        provider="OpenAI",
        platform="OpenAI API",
        default_model_name="unresolved-openai-model",
        default_family="openai",
        trigger_patterns=(
            re.compile(r"from\s+openai\s+import", re.IGNORECASE),
            re.compile(r"\bOpenAI\s*\(", re.IGNORECASE),
            re.compile(r"OPENAI_API_KEY", re.IGNORECASE),
            re.compile(r"https://api\.openai\.com", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://api\.openai\.com/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(gpt-4o(?:-mini)?|gpt-4\.1(?:-mini)?|o[134](?:-mini)?|text-embedding-[a-z0-9-]+)\b", re.IGNORECASE),
        ),
    ),
    ProviderRule(
        key="anthropic",
        provider="Anthropic",
        platform="Anthropic API",
        default_model_name="unresolved-claude-model",
        default_family="claude",
        trigger_patterns=(
            re.compile(r"\banthropic\b", re.IGNORECASE),
            re.compile(r"ANTHROPIC_API_KEY", re.IGNORECASE),
            re.compile(r"\bclaude\b", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://api\.anthropic\.com/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(claude-[a-z0-9.-]+)\b", re.IGNORECASE),
        ),
    ),
    ProviderRule(
        key="bedrock",
        provider="Amazon Web Services",
        platform="Amazon Bedrock",
        default_model_name="unresolved-bedrock-model",
        default_family="bedrock",
        trigger_patterns=(
            re.compile(r"\bbedrock\b", re.IGNORECASE),
            re.compile(r"bedrock-runtime", re.IGNORECASE),
            re.compile(r"\bboto3\.client\(['\"]bedrock", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://[a-z0-9.-]*bedrock[a-z0-9.-]*amazonaws\.com/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(anthropic\.claude-[a-z0-9._-]+|amazon\.[a-z0-9._-]+|meta\.llama[a-z0-9._-]*)\b", re.IGNORECASE),
        ),
    ),
    ProviderRule(
        key="vertex",
        provider="Google",
        platform="Google Vertex AI",
        default_model_name="unresolved-vertex-model",
        default_family="vertex",
        trigger_patterns=(
            re.compile(r"\bvertexai\b", re.IGNORECASE),
            re.compile(r"\baiplatform\b", re.IGNORECASE),
            re.compile(r"\bgemini\b", re.IGNORECASE),
            re.compile(r"google\.generativeai", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://[a-z0-9.-]*aiplatform\.googleapis\.com/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(gemini-[a-z0-9.-]+)\b", re.IGNORECASE),
        ),
    ),
    ProviderRule(
        key="huggingface",
        provider="Hugging Face",
        platform="Hugging Face Inference",
        default_model_name="unresolved-huggingface-model",
        default_family="huggingface",
        trigger_patterns=(
            re.compile(r"huggingface", re.IGNORECASE),
            re.compile(r"\btransformers\b", re.IGNORECASE),
            re.compile(r"HUGGINGFACEHUB_API_TOKEN", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https://api-inference\.huggingface\.co/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(llama-[a-z0-9.-]+|mistral-[a-z0-9.-]+|mixtral-[a-z0-9.-]+|bert-[a-z0-9.-]+)\b", re.IGNORECASE),
        ),
    ),
    ProviderRule(
        key="ollama",
        provider="Ollama",
        platform="Ollama",
        default_model_name="unresolved-ollama-model",
        default_family="ollama",
        trigger_patterns=(
            re.compile(r"\bollama\b", re.IGNORECASE),
            re.compile(r"11434", re.IGNORECASE),
        ),
        endpoint_patterns=(
            re.compile(r"https?://(?:localhost|127\.0\.0\.1):11434/?", re.IGNORECASE),
        ),
        model_patterns=(
            re.compile(r"\b(llama[23]?(?:\.[0-9]+)?|mistral|phi-[a-z0-9.-]+)\b", re.IGNORECASE),
        ),
    ),
)


def discover_workspace_models() -> List[ModelInventoryRecord]:
    settings = get_settings()
    observations: Dict[tuple[str, str, str, str], WorkspaceObservation] = {}

    for root, file_path in _iter_candidate_files(settings):
        content = _safe_read_text(file_path)
        if not content:
            continue

        haystack = f"{file_path.as_posix()}\n{content}"
        for rule in PROVIDER_RULES:
            if not _matches_any(rule.trigger_patterns, haystack):
                continue
            if rule.key == "openai" and _contains_any(haystack, ("azureopenai", ".openai.azure.com", "azure_openai")):
                continue

            environment = _infer_environment(haystack)
            application_name = _infer_application_name(root, file_path)
            use_case = _infer_use_case(haystack)
            # An SDK/import or provider endpoint proves an integration may be
            # present, but it does not prove a model deployment exists.  Only
            # inventory concrete model/deployment names; placeholders such as
            # ``unresolved-openai-model`` created misleading red-team gaps.
            model_names = _extract_model_names(rule, content)
            if not model_names:
                continue
            endpoint = _extract_first(rule.endpoint_patterns, content)
            version = _extract_model_version(content)
            personal, confidential, classification = _infer_data_classification(haystack)

            for model_name in model_names:
                key = (
                    rule.key,
                    application_name.lower(),
                    environment.lower(),
                    model_name.lower(),
                )
                observation = observations.get(key)
                if observation is None:
                    observation = WorkspaceObservation(
                        provider=rule.provider,
                        platform=rule.platform,
                        model_name=model_name,
                        model_family=_infer_model_family(model_name, rule.default_family),
                        application_name=application_name,
                        environment=environment,
                        use_case=use_case,
                    )
                    observations[key] = observation

                observation.endpoint = observation.endpoint or endpoint
                observation.model_version = observation.model_version or version
                observation.processes_personal_data = observation.processes_personal_data or personal
                observation.processes_confidential_data = observation.processes_confidential_data or confidential
                observation.data_classification = _prefer_classification(observation.data_classification, classification)
                observation.private_network_enabled = observation.private_network_enabled or _contains_any(
                    haystack,
                    ("private endpoint", "privatelink", "publicnetworkaccess=disabled", "public network access disabled", "vnet"),
                )
                observation.logging_enabled = observation.logging_enabled or _contains_any(haystack, LOGGING_TERMS)
                observation.content_filtering_enabled = observation.content_filtering_enabled or _contains_any(
                    haystack,
                    CONTENT_FILTER_TERMS,
                )
                observation.evaluation_available = observation.evaluation_available or _contains_any(haystack, EVALUATION_TERMS)
                observation.red_team_tested = observation.red_team_tested or _contains_any(haystack, RED_TEAM_TERMS)
                observation.used_by_agent = observation.used_by_agent or _contains_any(haystack, AGENT_TERMS)
                observation.evidence_files.add(str(file_path.relative_to(root)))
                observation.matched_terms.add(rule.key)

    now = utcnow_iso()
    records: List[ModelInventoryRecord] = []
    for key, observation in sorted(observations.items()):
        fingerprint = "|".join(key)
        inventory_id = f"WKSP-{hashlib.sha1(fingerprint.encode('utf-8')).hexdigest()[:10].upper()}"
        endpoint = observation.endpoint
        internet_accessible = bool(endpoint) and not observation.private_network_enabled
        approval_status = "approved" if _contains_any(" ".join(observation.evidence_files).lower(), ("approved",)) else "needs_review"
        records.append(
            ModelInventoryRecord(
                model_inventory_id=inventory_id,
                model_name=observation.model_name,
                deployment_name=observation.model_name,
                provider=observation.provider,
                platform=observation.platform,
                subscription_id="unknown",
                resource_group="unknown",
                region="unknown",
                endpoint=endpoint,
                model_family=observation.model_family,
                model_version=observation.model_version,
                deployment_type="workspace_manifest",
                environment=observation.environment,
                owner="unknown",
                business_unit="unknown",
                application_name=observation.application_name,
                use_case=observation.use_case,
                data_classification=observation.data_classification,
                processes_personal_data=observation.processes_personal_data,
                processes_confidential_data=observation.processes_confidential_data,
                internet_accessible=internet_accessible,
                private_network_enabled=observation.private_network_enabled,
                logging_enabled=observation.logging_enabled,
                content_filtering_enabled=observation.content_filtering_enabled,
                evaluation_available=observation.evaluation_available,
                red_team_tested=observation.red_team_tested,
                used_by_agent=observation.used_by_agent,
                approval_status=approval_status,
                discovered_at=now,
                last_seen=now,
                source="workspace_scan",
                tags={
                    "detection_mode": "static_workspace_scan",
                    "evidence_files": sorted(observation.evidence_files),
                    "matched_terms": sorted(observation.matched_terms),
                    "inferred": True,
                },
                public_endpoint=internet_accessible,
            )
        )
    return records


def _iter_candidate_files(settings) -> Iterable[tuple[Path, Path]]:
    roots = [Path(item.strip()).expanduser().resolve() for item in settings.workspace_discovery_roots.split(",") if item.strip()]
    ignored_dirs = DEFAULT_IGNORED_DIRS | {
        item.strip()
        for item in settings.workspace_discovery_ignore_dirs.split(",")
        if item.strip()
    }
    max_bytes = max(1, settings.workspace_discovery_max_file_size_kb) * 1024
    seen = 0

    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            if _is_supported_file(root, ignored_dirs, max_bytes):
                yield root.parent, root
            continue

        for path in root.rglob("*"):
            if seen >= settings.workspace_discovery_max_files:
                return
            if not path.is_file():
                continue
            # Never let the scanner inventory its own provider regexes.  That
            # source file necessarily mentions every supported cloud/model and
            # was the source of phantom Google/Vertex and malformed records.
            if path.resolve() == Path(__file__).resolve():
                continue
            if _is_supported_file(path, ignored_dirs, max_bytes):
                seen += 1
                yield root, path


def _is_supported_file(path: Path, ignored_dirs: set[str], max_bytes: int) -> bool:
    if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return False
    if any(part in ignored_dirs for part in path.parts):
        return False
    try:
        return path.stat().st_size <= max_bytes
    except OSError:
        return False


def _safe_read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _matches_any(patterns: Sequence[Pattern[str]], content: str) -> bool:
    return any(pattern.search(content) for pattern in patterns)


def _extract_first(patterns: Sequence[Pattern[str]], content: str) -> str:
    for pattern in patterns:
        match = pattern.search(content)
        if match:
            return match.group(1) if match.lastindex else match.group(0)
    return ""


def _extract_model_names(rule: ProviderRule, content: str) -> List[str]:
    names: List[str] = []
    for pattern in rule.model_patterns:
        for match in pattern.finditer(content):
            value = match.group(1) if match.lastindex else match.group(0)
            normalized = value.strip().strip("\"'")
            if (
                _is_concrete_model_name(normalized)
                and normalized.lower() not in {name.lower() for name in names}
            ):
                names.append(normalized)
    return names[:5]


def _is_concrete_model_name(value: str) -> bool:
    """Reject regex/code fragments and discovery placeholders as model names."""
    if not value or value.lower().startswith("unresolved-"):
        return False
    return re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,127}", value, re.IGNORECASE) is not None


def is_valid_workspace_record(model: ModelInventoryRecord) -> bool:
    """Identify stale false positives produced by older workspace scans."""
    if (model.source or "").lower() != "workspace_scan":
        return True
    evidence_files = [str(path).replace("\\", "/") for path in model.tags.get("evidence_files", [])]
    if any(path.startswith("models_inventory/") for path in evidence_files):
        return False
    if model.model_name.upper() == "AZURE_OPENAI_DEPLOYMENT":
        return False
    return _is_concrete_model_name(model.model_name)


def _extract_model_version(content: str) -> str:
    version_patterns = (
        re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b"),
        re.compile(r"\bversion['\"=: ]+([0-9]+(?:\.[0-9]+){1,3})\b", re.IGNORECASE),
    )
    for pattern in version_patterns:
        match = pattern.search(content)
        if match:
            return match.group(1)
    return ""


def _infer_environment(haystack: str) -> str:
    lowered = haystack.lower()
    if any(term in lowered for term in ("production", "prod", "live")):
        return "production"
    if any(term in lowered for term in ("staging", "stage", "preprod")):
        return "staging"
    if any(term in lowered for term in ("development", "dev", "sandbox", "test", "qa")):
        return "development"
    return "unknown"


def _infer_application_name(root: Path, file_path: Path) -> str:
    try:
        relative = file_path.relative_to(root)
    except ValueError:
        return root.name.replace("_", "-")

    generic_parts = {"app", "src", "config", "configs", "docker", "infra", "k8s", "scripts"}
    for part in relative.parts[:-1]:
        if part.lower() not in generic_parts:
            return part.replace("_", "-")
    return root.name.replace("_", "-")


def _infer_use_case(haystack: str) -> str:
    lowered = haystack.lower()
    mappings = (
        ("Security operations", ("security", "incident", "threat", "remediation", "compliance", "audit", "finding")),
        ("Fraud detection", ("fraud", "aml", "kyc", "sanctions", "transaction monitoring")),
        ("Document analysis", ("document", "summar", "contract", "policy review", "classification")),
        ("Assistant / copilot", ("copilot", "assistant", "chatbot", "helpdesk")),
        ("Software engineering", ("pull request", "repository", "devsecops", "code review")),
    )
    for use_case, keywords in mappings:
        if any(keyword in lowered for keyword in keywords):
            return use_case
    if any(term in lowered for term in AGENT_TERMS):
        return "Agent workflow"
    return "unknown"


def _infer_data_classification(haystack: str) -> tuple[bool, bool, str]:
    lowered = haystack.lower()
    personal = any(term in lowered for term in PERSONAL_DATA_TERMS)
    confidential = any(term in lowered for term in CONFIDENTIAL_DATA_TERMS)
    regulated = any(term in lowered for term in REGULATED_DATA_TERMS)
    if regulated:
        return personal, True, "regulated"
    if personal or confidential:
        return personal, confidential or personal, "confidential"
    return False, False, "internal"


def _contains_any(haystack: str, terms: Sequence[str]) -> bool:
    lowered = haystack.lower()
    return any(term in lowered for term in terms)


def _prefer_classification(current: str, candidate: str) -> str:
    rank = {"internal": 0, "confidential": 1, "regulated": 2}
    return candidate if rank.get(candidate, 0) > rank.get(current, 0) else current


def _infer_model_family(model_name: str, default_family: str) -> str:
    lowered = model_name.lower()
    for candidate in (
        "gpt-4o",
        "gpt-4.1",
        "claude",
        "gemini",
        "llama",
        "mistral",
        "mixtral",
        "bert",
        "xgboost",
        "text-embedding",
        "phi",
    ):
        if candidate in lowered:
            return candidate
    return default_family
