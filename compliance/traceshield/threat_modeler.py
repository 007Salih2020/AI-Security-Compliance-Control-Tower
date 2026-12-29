"""Rule-based STRIDE threat modeller.

Compact reproduction of the standalone TraceShield threat heuristics. Each
component category contributes a fixed set of STRIDE threats with sensible
likelihood / impact defaults; architecture metadata bumps a couple of the
likelihoods (e.g. internet_facing → +1 on Spoofing/Tampering).
"""

from __future__ import annotations

from .models import (
    ArchitectureMetadata,
    Mitigation,
    RiskLevel,
    SBOMComponent,
    SBOMSummary,
    StrideCategory,
    Threat,
    ThreatModel,
)


# --------------------------------------------------------------------------- #
# Per-category STRIDE rule book                                                #
# --------------------------------------------------------------------------- #

CATEGORY_THREATS: dict[str, list[dict]] = {
    "web_framework": [
        {
            "stride_category": StrideCategory.SPOOFING,
            "title": "Session fixation or hijacking via web framework",
            "description": (
                "Web frameworks with insecure session management may allow attackers "
                "to fixate or hijack user sessions. Improper cookie configuration "
                "(missing Secure/HttpOnly flags) increases exposure."
            ),
            "likelihood": 3,
            "impact": 4,
            "mitigations": [
                "Enforce Secure and HttpOnly cookie flags",
                "Implement session rotation on privilege escalation",
                "Use framework-recommended session storage with server-side invalidation",
            ],
        },
        {
            "stride_category": StrideCategory.TAMPERING,
            "title": "CSRF attack via web framework endpoint",
            "description": (
                "Cross-Site Request Forgery attacks can exploit state-changing "
                "endpoints if CSRF protection is not properly configured."
            ),
            "likelihood": 3,
            "impact": 3,
            "mitigations": [
                "Enable CSRF protection middleware",
                "Validate Origin and Referer headers",
                "Use SameSite cookie attribute",
            ],
        },
        {
            "stride_category": StrideCategory.INFORMATION_DISCLOSURE,
            "title": "Debug mode or verbose error exposure",
            "description": (
                "Web frameworks running in debug mode may expose stack traces, "
                "configuration details, or internal paths to unauthenticated users."
            ),
            "likelihood": 2,
            "impact": 3,
            "mitigations": [
                "Disable debug mode in production",
                "Implement custom error handlers that do not expose internals",
            ],
        },
    ],
    "database": [
        {
            "stride_category": StrideCategory.TAMPERING,
            "title": "SQL injection via unsanitised input",
            "description": (
                "Database libraries used without parameterised queries are vulnerable "
                "to SQL injection, allowing attackers to read, modify, or delete data."
            ),
            "likelihood": 3,
            "impact": 5,
            "mitigations": [
                "Use parameterised queries or ORM exclusively",
                "Implement input validation at all entry points",
                "Apply principle of least privilege to database accounts",
            ],
        },
        {
            "stride_category": StrideCategory.INFORMATION_DISCLOSURE,
            "title": "Sensitive data exposure via database misconfiguration",
            "description": (
                "Misconfigured database access controls or unencrypted connections "
                "may expose sensitive data to unauthorised parties."
            ),
            "likelihood": 2,
            "impact": 5,
            "mitigations": [
                "Enforce TLS for all database connections",
                "Encrypt sensitive columns at rest",
                "Audit database access logs regularly",
            ],
        },
    ],
    "crypto": [
        {
            "stride_category": StrideCategory.TAMPERING,
            "title": "Weak cryptography or implementation flaw",
            "description": (
                "Cryptographic libraries with known vulnerabilities or used with "
                "weak parameters (small keys, deprecated algorithms) compromise data integrity."
            ),
            "likelihood": 2,
            "impact": 5,
            "mitigations": [
                "Upgrade to vendor-supported crypto library version",
                "Audit cryptographic algorithm choices against current standards",
                "Use authenticated encryption (AEAD) modes",
            ],
        },
        {
            "stride_category": StrideCategory.INFORMATION_DISCLOSURE,
            "title": "JWT key confusion or signature bypass",
            "description": (
                "JWT libraries with algorithm-confusion bugs let attackers forge "
                "tokens by switching from RS256 to HS256 or 'none'."
            ),
            "likelihood": 2,
            "impact": 5,
            "mitigations": [
                "Pin allowed JWT algorithms in code, never trust the header",
                "Rotate signing keys regularly",
                "Validate the `kid` header against an allowlist",
            ],
        },
    ],
    "http_client": [
        {
            "stride_category": StrideCategory.INFORMATION_DISCLOSURE,
            "title": "SSRF via unrestricted outbound request",
            "description": (
                "HTTP client libraries used without URL allowlisting may be coerced "
                "into making requests to internal addresses, enabling SSRF."
            ),
            "likelihood": 3,
            "impact": 4,
            "mitigations": [
                "Maintain an allowlist of valid outbound hostnames",
                "Block requests to internal CIDR ranges (RFC1918, link-local, metadata)",
                "Use a dedicated egress proxy with policy enforcement",
            ],
        },
    ],
    "ssh": [
        {
            "stride_category": StrideCategory.ELEVATION_OF_PRIVILEGE,
            "title": "Compromised SSH key or credential theft",
            "description": (
                "SSH libraries that handle private keys carelessly (race-conditions on "
                "permissions, in-memory leaks) enable lateral movement."
            ),
            "likelihood": 2,
            "impact": 5,
            "mitigations": [
                "Use a hardware-backed key store (HSM, Azure Key Vault, AWS KMS)",
                "Restrict SSH origin IPs at the network layer",
                "Rotate SSH keys on a defined cadence",
            ],
        },
    ],
    "image_processing": [
        {
            "stride_category": StrideCategory.ELEVATION_OF_PRIVILEGE,
            "title": "Memory-corruption RCE in image parser",
            "description": (
                "Image-processing libraries have a long history of buffer overflow "
                "RCE bugs triggered by attacker-controlled file uploads."
            ),
            "likelihood": 3,
            "impact": 5,
            "mitigations": [
                "Process untrusted images in a sandboxed worker (gVisor / nsjail)",
                "Reject uncommon file types at the upload edge",
                "Run AV / sandbox detonation on incoming files",
            ],
        },
    ],
    "task_queue": [
        {
            "stride_category": StrideCategory.DENIAL_OF_SERVICE,
            "title": "Queue flooding or unbounded retry storm",
            "description": (
                "Task-queue brokers without backpressure can be overwhelmed by retry "
                "storms or attacker-injected high-priority tasks."
            ),
            "likelihood": 2,
            "impact": 3,
            "mitigations": [
                "Configure max-length and TTL on every queue",
                "Use exponential backoff with jitter on retries",
                "Authenticate task producers — never accept jobs from public endpoints",
            ],
        },
    ],
    "validation": [
        {
            "stride_category": StrideCategory.DENIAL_OF_SERVICE,
            "title": "Regex-based ReDoS in input validators",
            "description": (
                "Pydantic / Marshmallow validators using catastrophic regex patterns "
                "can hang the worker thread under attacker-crafted input."
            ),
            "likelihood": 2,
            "impact": 3,
            "mitigations": [
                "Audit custom regex validators for catastrophic backtracking",
                "Use re2-style linear-time engines for untrusted regex evaluation",
                "Apply input size limits before validation",
            ],
        },
    ],
}


# --------------------------------------------------------------------------- #
# Public entry point                                                           #
# --------------------------------------------------------------------------- #


def build_threat_model(
    sbom: SBOMSummary, architecture: ArchitectureMetadata
) -> ThreatModel:
    """Generate a STRIDE threat model from the SBOM and architecture metadata."""

    threats: list[Threat] = []

    for component in sbom.components:
        rules = CATEGORY_THREATS.get(component.category, [])
        for rule in rules:
            likelihood, impact = _adjust_for_architecture(
                rule["likelihood"], rule["impact"], component, architecture
            )
            risk_score = round(likelihood * impact, 2)
            mitigations = [
                Mitigation(description=desc, priority=_priority_from_score(risk_score))
                for desc in rule["mitigations"]
            ]
            threat = Threat(
                stride_category=rule["stride_category"],
                title=f"{rule['title']} ({component.name})",
                description=rule["description"],
                affected_component=f"{component.name}@{component.version}",
                affected_component_ref=component.bom_ref,
                likelihood=likelihood,
                impact=impact,
                risk_score=risk_score,
                mitigations=mitigations,
            )
            threats.append(threat)

    # Always-on supply-chain threat — covers the SBOM itself, not any one component.
    if sbom.high_risk_count or sbom.critical_count:
        worst_count = sbom.critical_count or sbom.high_risk_count
        threats.append(
            Threat(
                stride_category=StrideCategory.TAMPERING,
                title="Vulnerable third-party dependency in production build",
                description=(
                    f"The SBOM contains {worst_count} component(s) with high or critical "
                    "vulnerability findings. Until patched, exploit chains can target "
                    "the application via the dependency."
                ),
                affected_component="Software supply chain",
                likelihood=4,
                impact=5,
                risk_score=20.0,
                mitigations=[
                    Mitigation(description="Schedule remediation of all critical and high CVEs within 14 days", priority=RiskLevel.CRITICAL),
                    Mitigation(description="Enable Dependabot / Renovate auto-PRs in CI", priority=RiskLevel.HIGH),
                    Mitigation(description="Block builds when critical CVEs are present (CI gate)", priority=RiskLevel.HIGH),
                ],
            )
        )

    threats.sort(key=lambda t: t.risk_score, reverse=True)

    return ThreatModel(
        system_description=architecture.description or architecture.project_name,
        threats=threats,
        total_threats=len(threats),
        high_risk_threats=sum(1 for t in threats if t.risk_score >= 12),
    )


def _adjust_for_architecture(
    likelihood: int,
    impact: int,
    component: SBOMComponent,
    architecture: ArchitectureMetadata,
) -> tuple[int, int]:
    if architecture.internet_facing:
        likelihood = min(5, likelihood + 1)
    if architecture.handles_pii and component.category in {"web_framework", "database", "http_client"}:
        impact = min(5, impact + 1)
    if architecture.handles_financial_data:
        impact = min(5, impact + 1)
    return likelihood, impact


def _priority_from_score(score: float) -> RiskLevel:
    if score >= 20:
        return RiskLevel.CRITICAL
    if score >= 12:
        return RiskLevel.HIGH
    if score >= 6:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
