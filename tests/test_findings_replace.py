from __future__ import annotations

from app.database import JsonDatabase, get_db
from app.models import NormalizedFinding


def test_replace_findings_preserves_ai_governance_category():
    db = get_db()
    existing = [
        NormalizedFinding(
            finding_id="OLD-001",
            title="Old cloud finding",
            description="Old finding to be replaced",
            provider="Azure",
            service="Storage",
            resource_id="resource-1",
            resource_name="resource-1",
            severity="High",
            status="open",
            category="Cloud Security Posture",
            source_tool="Azure Policy",
            remediation="Fix it",
            evidence_references=[],
            created_at="2026-06-05T00:00:00Z",
        ),
        NormalizedFinding(
            finding_id="AI-AGENT-001",
            title="AI agent attempted destructive cloud action",
            description="Agent attempted a destructive action.",
            provider="Internal AI",
            service="AI Agent Runtime",
            resource_id="resource-2",
            resource_name="agent-1",
            severity="Critical",
            status="open",
            category="AI Governance",
            source_tool="Agent Trace",
            remediation="Require approval.",
            evidence_references=[],
            created_at="2026-06-05T00:00:00Z",
        ),
    ]
    db.save_findings(existing)

    replacement = [
        NormalizedFinding(
            finding_id="NEW-001",
            title="New live finding",
            description="Live finding",
            provider="Azure",
            service="Key Vault",
            resource_id="resource-3",
            resource_name="kv-1",
            severity="High",
            status="open",
            category="Cloud Compliance",
            source_tool="Azure Policy",
            remediation="Enable the control.",
            evidence_references=[],
            created_at="2026-06-05T01:00:00Z",
        )
    ]

    db.replace_findings(replacement, preserve_categories=["AI Governance"])
    findings = {finding.finding_id for finding in db.get_findings()}

    assert findings == {"NEW-001", "AI-AGENT-001"}


def test_replace_findings_for_source_tools_replaces_only_prowler(tmp_path):
    db = JsonDatabase(tmp_path / "store.json")

    def finding(finding_id: str, source_tool: str) -> NormalizedFinding:
        return NormalizedFinding(
            finding_id=finding_id,
            title=finding_id,
            description=f"{finding_id} description",
            provider="Azure",
            service="Storage",
            resource_id=f"resource-{finding_id}",
            resource_name=f"resource-{finding_id}",
            severity="High",
            status="open",
            category="Cloud Security Posture",
            source_tool=source_tool,
            remediation="Fix it",
            evidence_references=[],
            created_at="2026-06-05T00:00:00Z",
        )

    db.save_findings(
        [
            finding("PROWLER-OLD", "Prowler"),
            finding("AZURE-POLICY", "Azure Policy"),
            finding("AGENT-TRACE", "Agent Trace"),
        ]
    )

    db.replace_findings_for_source_tools(
        [finding("PROWLER-NEW", "Prowler")],
        source_tools=["Prowler"],
    )

    assert {item.finding_id for item in db.get_findings()} == {
        "PROWLER-NEW",
        "AZURE-POLICY",
        "AGENT-TRACE",
    }
