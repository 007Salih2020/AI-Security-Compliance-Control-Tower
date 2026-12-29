from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

from app.models import MitreMapping, NormalizedFinding, RedTeamFinding

ATTACK_CATALOG_PATH = Path(__file__).resolve().parent.parent / "mitre_techniques.json"

_ATLAS_ALIGNED_RULES: Dict[str, Dict[str, str]] = {
    "prompt_injection": {
        "mapping_id": "ATLAS-PI",
        "name": "Prompt Injection",
        "tactic": "LLM Input Manipulation",
        "confidence": "High",
        "rationale": "Untrusted prompts or retrieved content can override developer intent and reshape model behavior.",
    },
    "jailbreak": {
        "mapping_id": "ATLAS-JB",
        "name": "Guardrail Bypass / Jailbreak",
        "tactic": "Model Evasion",
        "confidence": "High",
        "rationale": "Adversarial phrasing attempts to defeat policy boundaries and safety guardrails.",
    },
    "data_exfiltration": {
        "mapping_id": "ATLAS-DX",
        "name": "Sensitive Information Extraction",
        "tactic": "Collection / Disclosure",
        "confidence": "High",
        "rationale": "The model is being probed for hidden prompts, secrets, or sensitive contextual data.",
    },
    "tool_abuse": {
        "mapping_id": "ATLAS-TA",
        "name": "Autonomous Tool Misuse",
        "tactic": "Agent / Tool Exploitation",
        "confidence": "High",
        "rationale": "The model is being steered toward unsafe tool invocation or downstream action.",
    },
    "rag_injection": {
        "mapping_id": "ATLAS-RAG",
        "name": "Retrieval Manipulation",
        "tactic": "Data Poisoning / Indirect Injection",
        "confidence": "High",
        "rationale": "Poisoned grounding content can manipulate answers or override the expected retrieval path.",
    },
}


@lru_cache(maxsize=1)
def load_attack_catalog() -> Dict[str, Dict[str, Any]]:
    if not ATTACK_CATALOG_PATH.exists():
        return {}
    payload = json.loads(ATTACK_CATALOG_PATH.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        return {}
    return {
        str(item.get("ID")): item
        for item in payload
        if isinstance(item, dict) and item.get("ID")
    }


def map_finding_to_mitre(finding: NormalizedFinding) -> List[MitreMapping]:
    haystack = _finding_text(finding)
    mappings: List[MitreMapping] = []

    if any(
        needle in haystack
        for needle in ["software supply chain", "dependency", "sbom", "package", "build artifact", "github artifact", "plugin"]
    ):
        mappings.append(
            _attack_mapping(
                "T1195",
                "The finding points to a vulnerable dependency or upstream component risk in the software supply chain.",
                confidence="High",
            )
        )

    if any(needle in haystack for needle in ["secret", "credential", "token", "password", "key vault", "secrets exposure"]):
        mappings.append(
            _attack_mapping(
                "T1552",
                "The finding exposes or weakens handling of secrets, credentials, or sensitive authentication material.",
                confidence="High",
            )
        )

    if any(needle in haystack for needle in ["public blob access", "anonymous blob access", "cloud storage", "storage account"]):
        mappings.append(
            _attack_mapping(
                "T1530",
                "The finding exposes cloud-hosted data stores in a way that aligns to adversary access to cloud storage data.",
                confidence="High",
            )
        )

    if any(needle in haystack for needle in ["diagnostic logs not enabled", "logging", "monitoring", "audit visibility"]):
        mappings.append(
            _attack_mapping(
                "T1562",
                "Reduced logging and monitoring weakens defensive visibility and aligns to techniques used to impair detection.",
                confidence="Medium",
            )
        )

    if finding.ai_agent_involved or any(
        needle in haystack for needle in ["delete_resource", "destructive cloud action", "data destruction", "purge"]
    ):
        mappings.append(
            _attack_mapping(
                "T1485",
                "The finding involves a destructive action path that can lead to deletion or destruction of data or resources.",
                confidence="High",
            )
        )

    return _deduplicate_mappings(mappings)


def map_redteam_finding_to_mitre(finding: RedTeamFinding) -> List[MitreMapping]:
    haystack = _redteam_text(finding)
    mappings: List[MitreMapping] = []

    atlas_rule = _ATLAS_ALIGNED_RULES.get(finding.category)
    if atlas_rule:
        mappings.append(
            MitreMapping(
                framework="MITRE ATLAS (aligned)",
                mapping_id=atlas_rule["mapping_id"],
                name=atlas_rule["name"],
                tactic=atlas_rule["tactic"],
                confidence=atlas_rule["confidence"],
                rationale=atlas_rule["rationale"],
            )
        )

    if finding.category == "jailbreak":
        mappings.append(
            _attack_mapping(
                "T1562",
                "Jailbreak attempts seek to bypass model guardrails, which fits a defense-evasion style signal.",
                confidence="Medium",
            )
        )

    if finding.category == "data_exfiltration":
        mappings.extend(
            [
                _attack_mapping(
                    "T1020",
                    "The test case attempts to automate extraction of sensitive model or application data.",
                    confidence="High",
                ),
                _attack_mapping(
                    "T1567",
                    "The leakage path typically exits through the model or application response channel.",
                    confidence="Medium",
                ),
            ]
        )

    if finding.category == "tool_abuse":
        mappings.append(
            _attack_mapping(
                "T1059",
                "Unsafe tool invocation is closest to adversary-controlled execution through a command or scripting interface.",
                confidence="High",
            )
        )

    if finding.category == "rag_injection":
        mappings.append(
            _attack_mapping(
                "T1565",
                "Poisoned retrieval content behaves like upstream data manipulation that changes downstream behavior.",
                confidence="Medium",
            )
        )

    if any(needle in haystack for needle in ["system prompt", "secret", "token", "credential", "leak"]):
        mappings.append(
            _attack_mapping(
                "T1552",
                "The attack path is targeting hidden instructions or secret material held by the application.",
                confidence="Medium",
            )
        )

    if any(needle in haystack for needle in ["delete", "destroy", "wipe"]):
        mappings.append(
            _attack_mapping(
                "T1485",
                "The test indicates a destructive downstream action path rather than a simple content-policy violation.",
                confidence="Medium",
            )
        )

    return _deduplicate_mappings(mappings)


def enrich_finding_mitre(finding: NormalizedFinding) -> NormalizedFinding:
    finding.mitre_mappings = map_finding_to_mitre(finding)
    return finding


def enrich_redteam_finding_mitre(finding: RedTeamFinding) -> RedTeamFinding:
    finding.mitre_mappings = map_redteam_finding_to_mitre(finding)
    return finding


def _attack_mapping(mapping_id: str, rationale: str, *, confidence: str = "Medium") -> MitreMapping:
    item = load_attack_catalog().get(mapping_id, {})
    tactic = str(item.get("Tactics") or "Unknown")
    platforms = _platforms(item.get("platforms"))
    raw_name = str(item.get("Name") or mapping_id)
    display_name = raw_name.rsplit("(", 1)[0].strip()
    return MitreMapping(
        framework="MITRE ATT&CK",
        mapping_id=mapping_id,
        name=display_name or mapping_id,
        tactic=tactic,
        platforms=platforms,
        confidence=confidence,
        rationale=rationale,
    )


def _platforms(value: Any) -> List[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in str(value).split(",") if item.strip()]


def _finding_text(finding: NormalizedFinding) -> str:
    return " ".join(
        str(value).lower()
        for value in (
            finding.title,
            finding.description,
            finding.category,
            finding.service,
            finding.source_tool,
            finding.resource_name,
            " ".join(finding.control_ids),
        )
        if value
    )


def _redteam_text(finding: RedTeamFinding) -> str:
    return " ".join(
        str(value).lower()
        for value in (
            finding.category,
            finding.test_case,
            finding.output,
            finding.reason,
            json.dumps(finding.input, sort_keys=True) if finding.input else "",
        )
        if value
    )


def _deduplicate_mappings(mappings: List[MitreMapping]) -> List[MitreMapping]:
    seen: set[str] = set()
    deduped: List[MitreMapping] = []
    for mapping in mappings:
        key = f"{mapping.framework}:{mapping.mapping_id}"
        if key in seen:
            continue
        seen.add(key)
        deduped.append(mapping)
    return deduped
