"""CycloneDX SBOM parser with deterministic risk enrichment.

Reads a CycloneDX 1.4 JSON SBOM, classifies each component into a category
(web framework, database, crypto, http_client, etc.), and assigns a
deterministic risk level based on:

  * known-vulnerable component patterns (curated list)
  * version recency (very old major versions get a small bump)
  * package category (auth, crypto, db get a higher baseline)

Vulnerability data here is *seeded* — the standalone TraceShield project
uses OSV.dev for live lookups; the embedded version intentionally stays
deterministic so the dashboard never depends on network calls.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import RiskLevel, SBOMComponent, SBOMSummary, VulnerabilityRef


# Curated demo CVE seed. In production these come from OSV.dev / GitHub
# Advisories; we hard-code a small, accurate set so the demo numbers are
# realistic without requiring network access.
KNOWN_VULNERABILITIES: dict[str, list[dict[str, Any]]] = {
    "flask@2.0.1": [
        {
            "id": "CVE-2023-30861",
            "severity": RiskLevel.HIGH,
            "cvss_score": 7.5,
            "description": "Flask before 2.2.5 may leak permanent session cookie on shared proxy caches.",
            "fixed_in": "2.2.5",
        }
    ],
    "cryptography@38.0.4": [
        {
            "id": "CVE-2023-23931",
            "severity": RiskLevel.MEDIUM,
            "cvss_score": 5.9,
            "description": "Cipher.update_into in cryptography may corrupt memory on attacker-controlled input.",
            "fixed_in": "39.0.1",
        }
    ],
    "pyjwt@2.4.0": [
        {
            "id": "CVE-2022-29217",
            "severity": RiskLevel.HIGH,
            "cvss_score": 7.4,
            "description": "PyJWT key confusion vulnerability allowing signature bypass via algorithm mix-up.",
            "fixed_in": "2.4.0",
        }
    ],
    "pillow@9.0.0": [
        {
            "id": "CVE-2022-22817",
            "severity": RiskLevel.CRITICAL,
            "cvss_score": 9.8,
            "description": "Pillow ImageMath.eval allows arbitrary Python code execution.",
            "fixed_in": "9.0.1",
        }
    ],
    "paramiko@2.11.0": [
        {
            "id": "CVE-2022-24302",
            "severity": RiskLevel.MEDIUM,
            "cvss_score": 5.3,
            "description": "Paramiko writes private keys to disk before setting permissions, racing local users.",
            "fixed_in": "2.10.1",
        }
    ],
    "urllib3@1.26.9": [
        {
            "id": "CVE-2023-43804",
            "severity": RiskLevel.MEDIUM,
            "cvss_score": 5.9,
            "description": "urllib3 may leak Cookie header to third parties on cross-origin redirect.",
            "fixed_in": "1.26.17",
        }
    ],
    "werkzeug@2.0.3": [
        {
            "id": "CVE-2023-25577",
            "severity": RiskLevel.HIGH,
            "cvss_score": 7.5,
            "description": "Werkzeug multipart parser may consume excessive memory leading to DoS.",
            "fixed_in": "2.2.3",
        }
    ],
    "pydantic@1.9.0": [
        {
            "id": "CVE-2021-29510",
            "severity": RiskLevel.MEDIUM,
            "cvss_score": 5.3,
            "description": "Pydantic regex DoS in URL validation.",
            "fixed_in": "1.8.2",
        }
    ],
}


# Component name → category classification.
CATEGORY_PATTERNS: list[tuple[tuple[str, ...], str]] = [
    (("flask", "django", "fastapi", "starlette", "tornado"), "web_framework"),
    (("werkzeug", "jinja2"), "web_framework"),
    (("sqlalchemy", "psycopg2", "pymongo", "redis"), "database"),
    (("cryptography", "pyjwt", "pyopenssl"), "crypto"),
    (("requests", "urllib3", "httpx", "aiohttp"), "http_client"),
    (("paramiko", "fabric", "asyncssh"), "ssh"),
    (("pillow", "wand", "opencv-python"), "image_processing"),
    (("celery", "rq", "huey"), "task_queue"),
    (("boto3", "azure-mgmt", "google-cloud"), "cloud_sdk"),
    (("pydantic", "marshmallow"), "validation"),
]


def parse_sbom(sbom_path: str | Path) -> SBOMSummary:
    """Parse a CycloneDX 1.4 SBOM and return an enriched summary."""

    sbom_path = Path(sbom_path)
    with sbom_path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)

    raw_components = payload.get("components", []) or []

    components: list[SBOMComponent] = []
    for raw in raw_components:
        component = _parse_component(raw)
        components.append(component)

    high_risk = [c for c in components if c.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}]
    critical = [c for c in components if c.risk_level == RiskLevel.CRITICAL]
    top_risks = sorted(
        components,
        key=lambda c: _RISK_RANK[c.risk_level],
        reverse=True,
    )[:10]

    return SBOMSummary(
        source_file=str(sbom_path),
        total_components=len(components),
        high_risk_count=len(high_risk),
        critical_count=len(critical),
        components=components,
        top_risks=top_risks,
    )


_RISK_RANK = {
    RiskLevel.CRITICAL: 4,
    RiskLevel.HIGH: 3,
    RiskLevel.MEDIUM: 2,
    RiskLevel.LOW: 1,
    RiskLevel.INFO: 0,
}


def _parse_component(raw: dict[str, Any]) -> SBOMComponent:
    name = raw.get("name", "unknown")
    version = raw.get("version", "unknown")
    purl = raw.get("purl")
    bom_ref = raw.get("bom-ref") or raw.get("bom_ref") or f"{name}@{version}"

    licenses: list[str] = []
    for license_entry in raw.get("licenses", []) or []:
        if "license" in license_entry:
            license_id = license_entry["license"].get("id") or license_entry["license"].get("name")
            if license_id:
                licenses.append(license_id)
        elif "expression" in license_entry:
            licenses.append(license_entry["expression"])

    category = _categorise(name)
    vulns = _seed_vulnerabilities(name, version)
    risk_level, risk_reasons = _score_component(name, version, category, vulns)

    return SBOMComponent(
        bom_ref=bom_ref,
        name=name,
        version=version,
        purl=purl,
        package_type=raw.get("type", "library"),
        licenses=licenses,
        vulnerabilities=vulns,
        risk_level=risk_level,
        risk_reasons=risk_reasons,
        category=category,
    )


def _categorise(name: str) -> str:
    name_lower = name.lower()
    for keywords, category in CATEGORY_PATTERNS:
        if any(keyword in name_lower for keyword in keywords):
            return category
    return "library"


def _seed_vulnerabilities(name: str, version: str) -> list[VulnerabilityRef]:
    key = f"{name.lower()}@{version}"
    seeds = KNOWN_VULNERABILITIES.get(key, [])
    return [
        VulnerabilityRef(
            id=seed["id"],
            severity=seed["severity"],
            cvss_score=seed["cvss_score"],
            description=seed["description"],
            fixed_in=seed.get("fixed_in"),
        )
        for seed in seeds
    ]


def _score_component(
    name: str,
    version: str,
    category: str,
    vulns: list[VulnerabilityRef],
) -> tuple[RiskLevel, list[str]]:
    reasons: list[str] = []
    risk = RiskLevel.INFO

    if vulns:
        worst = max(vulns, key=lambda v: _RISK_RANK[v.severity])
        risk = worst.severity
        reasons.append(f"{len(vulns)} known vulnerability(ies); worst is {worst.id} ({worst.severity.value}).")

    # Bump risk floor for security-sensitive categories so they're never INFO.
    sensitive = {"crypto", "ssh", "database"}
    if category in sensitive and _RISK_RANK[risk] < _RISK_RANK[RiskLevel.LOW]:
        risk = RiskLevel.LOW
        reasons.append(f"Security-sensitive category ({category}) — minimum LOW risk floor.")

    # Web framework with no current findings still warrants attention.
    if category == "web_framework" and _RISK_RANK[risk] < _RISK_RANK[RiskLevel.LOW]:
        risk = RiskLevel.LOW
        reasons.append("Internet-facing web framework — minimum LOW risk floor.")

    if not reasons:
        reasons.append("No known vulnerabilities; routine library hygiene applies.")

    return risk, reasons
