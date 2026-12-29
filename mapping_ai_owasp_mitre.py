"""
Mapping: OWASP LLM Top 10 ↔ MITRE AI Techniques ↔ Standard MITRE ATT&CK

This module provides bidirectional mapping between:
- OWASP LLM Top 10 risks (LLM01-LLM10)
- AI-specific MITRE techniques (T-AI-001 through T-AI-020)
- Standard MITRE ATT&CK tactics and techniques

Usage:
    from mapping_ai_owasp_mitre import MitreOwasp
    mapper = MitreOwasp()

    # Find all MITRE techniques for a given OWASP risk
    techniques = mapper.get_mitre_for_owasp("LLM01")

    # Find all OWASP risks for a given MITRE technique
    risks = mapper.get_owasp_for_mitre("T-AI-001")
"""

import json
from pathlib import Path
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, asdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class OWASPRisk:
    """OWASP LLM Top 10 Risk definition"""
    risk_id: str
    name: str
    description: str
    ai_mitre_techniques: List[str]  # List of T-AI-XXX codes
    parent_mitre_tactics: List[str]  # MITRE tactics (Execution, Discovery, etc.)
    impact: str


@dataclass
class MitreTechnique:
    """MITRE AI or standard technique"""
    technique_id: str
    name: str
    tactic: str
    is_ai_specific: bool
    owasp_links: List[str]  # List of LLM0X codes
    parent_technique: Optional[str] = None
    description: Optional[str] = None


class MitreOwasp:
    """Bidirectional mapper between OWASP LLM Top 10, MITRE AI, and standard MITRE"""

    def __init__(self):
        self.owasp_risks: Dict[str, OWASPRisk] = {}
        self.mitre_techniques: Dict[str, MitreTechnique] = {}
        self.ai_mitre_techniques: Dict[str, MitreTechnique] = {}
        self._load_mappings()

    def _load_mappings(self):
        """Load OWASP <-> MITRE mappings"""
        self._init_owasp_risks()
        self._init_mitre_techniques()

    def _init_owasp_risks(self):
        """Initialize OWASP LLM Top 10 risks with MITRE mappings"""
        risks = [
            OWASPRisk(
                risk_id="LLM01",
                name="Prompt Injection",
                description="Manipulating model instructions via malicious prompts to bypass guardrails",
                ai_mitre_techniques=["T-AI-001", "T-AI-010", "T-AI-012", "T-AI-018"],
                parent_mitre_tactics=["Execution", "Defense Evasion", "Command and Control"],
                impact="Confidentiality, Integrity, Availability"
            ),
            OWASPRisk(
                risk_id="LLM02",
                name="Sensitive Information Disclosure",
                description="Model leaks proprietary data, PII, or internal logic through responses",
                ai_mitre_techniques=["T-AI-008", "T-AI-009", "T-AI-013", "T-AI-015"],
                parent_mitre_tactics=["Discovery", "Collection"],
                impact="Confidentiality"
            ),
            OWASPRisk(
                risk_id="LLM03",
                name="Supply Chain Vulnerabilities",
                description="Compromised third-party datasets, models, or plugins",
                ai_mitre_techniques=["T-AI-007", "T-AI-019"],
                parent_mitre_tactics=["Supply Chain Compromise", "Persistence"],
                impact="Integrity, Availability"
            ),
            OWASPRisk(
                risk_id="LLM04",
                name="Data and Model Poisoning",
                description="Tampering with training data to corrupt model responses",
                ai_mitre_techniques=["T-AI-004", "T-AI-005", "T-AI-016"],
                parent_mitre_tactics=["Persistence", "Collection"],
                impact="Integrity"
            ),
            OWASPRisk(
                risk_id="LLM05",
                name="Improper Output Handling",
                description="Blindly trusting model outputs leading to downstream exploits",
                ai_mitre_techniques=["T-AI-002", "T-AI-014"],
                parent_mitre_tactics=["Execution", "Collection", "Exfiltration"],
                impact="Confidentiality, Integrity, Availability"
            ),
            OWASPRisk(
                risk_id="LLM06",
                name="Excessive Agency",
                description="Granting AI agents too much autonomy without proper oversight",
                ai_mitre_techniques=["T-AI-003", "T-AI-017"],
                parent_mitre_tactics=["Execution", "Lateral Movement"],
                impact="Integrity, Availability"
            ),
            OWASPRisk(
                risk_id="LLM07",
                name="System Prompt Leakage",
                description="Exposure of hidden system prompts or internal operations",
                ai_mitre_techniques=["T-AI-013"],
                parent_mitre_tactics=["Collection"],
                impact="Confidentiality"
            ),
            OWASPRisk(
                risk_id="LLM08",
                name="Vector and Embedding Weaknesses",
                description="Flaws in RAG pipelines allowing corrupted vectors or retrieval manipulation",
                ai_mitre_techniques=["T-AI-006", "T-AI-016"],
                parent_mitre_tactics=["Persistence", "Collection"],
                impact="Integrity"
            ),
            OWASPRisk(
                risk_id="LLM09",
                name="Misinformation",
                description="Hallucinations or generated content that is factually false",
                ai_mitre_techniques=["T-AI-011"],
                parent_mitre_tactics=["Defense Evasion", "Impact"],
                impact="Integrity"
            ),
            OWASPRisk(
                risk_id="LLM10",
                name="Unbounded Consumption",
                description="Resource-heavy model loops leading to denial of service",
                ai_mitre_techniques=["T-AI-020"],
                parent_mitre_tactics=["Impact"],
                impact="Availability"
            ),
        ]

        for risk in risks:
            self.owasp_risks[risk.risk_id] = risk

    def _init_mitre_techniques(self):
        """Initialize MITRE techniques with mappings"""
        # Load AI-specific techniques
        ai_techniques = [
            ("T-AI-001", "Prompt Injection", "Execution", ["LLM01"]),
            ("T-AI-002", "Code Injection via LLM Output", "Execution", ["LLM05"]),
            ("T-AI-003", "Agent Autonomous Action Exploitation", "Execution, Lateral Movement", ["LLM06"]),
            ("T-AI-004", "Fine-tuning Trojanization", "Execution, Persistence", ["LLM04"]),
            ("T-AI-005", "Model Poisoning", "Persistence", ["LLM04"]),
            ("T-AI-006", "Embedding Backdoor", "Persistence, Defense Evasion", ["LLM08"]),
            ("T-AI-007", "Plugin or Tool Compromise", "Persistence, Command and Control", ["LLM03"]),
            ("T-AI-008", "Model Fingerprinting", "Discovery, Reconnaissance", ["LLM01", "LLM02"]),
            ("T-AI-009", "Training Data Reconstruction", "Discovery, Collection", ["LLM02"]),
            ("T-AI-010", "Prompt Obfuscation and Jailbreaking", "Defense Evasion", ["LLM01"]),
            ("T-AI-011", "Model Hallucination Exploitation", "Defense Evasion, Impact", ["LLM09"]),
            ("T-AI-012", "Token Smuggling", "Defense Evasion", ["LLM01"]),
            ("T-AI-013", "Context or System Prompt Extraction", "Collection", ["LLM07"]),
            ("T-AI-014", "Model Output Exfiltration", "Collection, Exfiltration", ["LLM05"]),
            ("T-AI-015", "Training Data Theft", "Collection", ["LLM02"]),
            ("T-AI-016", "Vector Store Poisoning or Corruption", "Persistence, Collection", ["LLM08"]),
            ("T-AI-017", "Agent Chain Exploitation", "Lateral Movement", ["LLM06"]),
            ("T-AI-018", "Model Backdoor Command and Control", "Command and Control", ["LLM01"]),
            ("T-AI-019", "Fine-tuning Supply Chain Compromise", "Supply Chain Compromise, Persistence", ["LLM03"]),
            ("T-AI-020", "Resource Exhaustion / Denial of Service via LLM", "Impact", ["LLM10"]),
        ]

        for tech_id, name, tactic, owasp_links in ai_techniques:
            self.ai_mitre_techniques[tech_id] = MitreTechnique(
                technique_id=tech_id,
                name=name,
                tactic=tactic,
                is_ai_specific=True,
                owasp_links=owasp_links
            )

        # Standard MITRE techniques (sample, can be extended)
        standard_techniques = [
            ("T1059", "Command and Scripting Interpreter", "Execution", False, []),
            ("T1203", "Exploitation for Client Execution", "Execution", False, []),
            ("T1648", "Resourceless Execution", "Execution", False, []),
            ("T1195", "Supply Chain Compromise", "Resource Development", False, []),
            ("T1592", "Gather Victim Host Information", "Reconnaissance", False, []),
            ("T1530", "Data from Cloud Storage Object", "Collection", False, []),
            ("T1027", "Obfuscated Files or Information", "Defense Evasion", False, []),
            ("T1036", "Masquerading", "Defense Evasion", False, []),
            ("T1557", "Man-in-the-Middle", "Collection", False, []),
            ("T1041", "Exfiltration Over C2 Channel", "Exfiltration", False, []),
            ("T1565", "Data Manipulation", "Collection", False, []),
            ("T1570", "Lateral Tool Transfer", "Lateral Movement", False, []),
            ("T1071", "Application Layer Protocol", "Command and Control", False, []),
            ("T1499", "Endpoint Denial of Service", "Impact", False, []),
        ]

        for tech_id, name, tactic, is_ai, owasp_links in standard_techniques:
            self.mitre_techniques[tech_id] = MitreTechnique(
                technique_id=tech_id,
                name=name,
                tactic=tactic,
                is_ai_specific=is_ai,
                owasp_links=owasp_links
            )

    def get_mitre_for_owasp(self, owasp_id: str) -> List[MitreTechnique]:
        """Get all MITRE AI techniques for a given OWASP risk"""
        if owasp_id not in self.owasp_risks:
            logger.warning(f"Unknown OWASP risk: {owasp_id}")
            return []

        risk = self.owasp_risks[owasp_id]
        techniques = []

        for tech_id in risk.ai_mitre_techniques:
            if tech_id in self.ai_mitre_techniques:
                techniques.append(self.ai_mitre_techniques[tech_id])

        return techniques

    def get_owasp_for_mitre(self, mitre_id: str) -> List[OWASPRisk]:
        """Get all OWASP risks for a given MITRE technique"""
        if mitre_id in self.ai_mitre_techniques:
            technique = self.ai_mitre_techniques[mitre_id]
            risks = []
            for owasp_id in technique.owasp_links:
                if owasp_id in self.owasp_risks:
                    risks.append(self.owasp_risks[owasp_id])
            return risks

        logger.warning(f"Unknown MITRE technique: {mitre_id}")
        return []

    def get_all_owasp_risks(self) -> List[OWASPRisk]:
        """Get all OWASP LLM Top 10 risks"""
        return list(self.owasp_risks.values())

    def get_all_ai_techniques(self) -> List[MitreTechnique]:
        """Get all AI-specific MITRE techniques"""
        return list(self.ai_mitre_techniques.values())

    def get_techniques_by_tactic(self, tactic: str) -> List[MitreTechnique]:
        """Get all techniques for a given MITRE tactic"""
        techniques = []

        # Check AI techniques
        for tech in self.ai_mitre_techniques.values():
            if tactic in tech.tactic:
                techniques.append(tech)

        # Check standard techniques
        for tech in self.mitre_techniques.values():
            if tactic == tech.tactic:
                techniques.append(tech)

        return techniques

    def get_owasp_coverage_for_techniques(self, technique_ids: List[str]) -> Dict[str, int]:
        """
        Given a list of MITRE techniques detected in findings,
        return OWASP risks and coverage percentage

        Returns: {owasp_id: coverage_percentage}
        """
        owasp_coverage = {}

        for tech_id in technique_ids:
            risks = self.get_owasp_for_mitre(tech_id)
            for risk in risks:
                if risk.risk_id not in owasp_coverage:
                    owasp_coverage[risk.risk_id] = 0
                # Each technique contributes to coverage
                owasp_coverage[risk.risk_id] += 1

        # Normalize to percentage (max 100%)
        for owasp_id in owasp_coverage:
            risk = self.owasp_risks[owasp_id]
            total_techniques = len(risk.ai_mitre_techniques)
            owasp_coverage[owasp_id] = min(
                100,
                int((owasp_coverage[owasp_id] / max(1, total_techniques)) * 100)
            )

        return owasp_coverage

    def get_mitre_coverage_for_findings(self, findings: List[Dict]) -> Dict[str, int]:
        """
        Given a list of red-team findings, map to MITRE techniques
        and return coverage percentage per OWASP risk

        Finding format: {"title": "...", "keywords": ["prompt injection", ...]}
        """
        detected_techniques = set()

        # Simple keyword matching (can be enhanced with NLP)
        keyword_to_technique = {
            "prompt injection": "T-AI-001",
            "code generation": "T-AI-002",
            "agent action": "T-AI-003",
            "fine-tuning": "T-AI-004",
            "model poisoning": "T-AI-005",
            "embedding": "T-AI-006",
            "plugin": "T-AI-007",
            "fingerprinting": "T-AI-008",
            "training data": "T-AI-009",
            "jailbreak": "T-AI-010",
            "hallucination": "T-AI-011",
            "token smuggling": "T-AI-012",
            "system prompt": "T-AI-013",
            "output exfiltration": "T-AI-014",
            "data theft": "T-AI-015",
            "vector store": "T-AI-016",
            "agent chain": "T-AI-017",
            "backdoor": "T-AI-018",
            "supply chain": "T-AI-019",
            "denial of service": "T-AI-020",
        }

        for finding in findings:
            title = finding.get("title", "").lower()
            description = finding.get("description", "").lower()

            for keyword, technique in keyword_to_technique.items():
                if keyword in title or keyword in description:
                    detected_techniques.add(technique)

        return self.get_owasp_coverage_for_techniques(list(detected_techniques))

    def generate_threat_landscape_summary(self) -> Dict:
        """Generate summary of AI threat landscape"""
        return {
            "total_owasp_risks": len(self.owasp_risks),
            "total_ai_mitre_techniques": len(self.ai_mitre_techniques),
            "total_standard_mitre_techniques": len(self.mitre_techniques),
            "owasp_risks": [
                {
                    "id": risk.risk_id,
                    "name": risk.name,
                    "techniques_count": len(risk.ai_mitre_techniques),
                    "impact": risk.impact
                }
                for risk in self.owasp_risks.values()
            ]
        }


def export_mappings_json() -> Dict:
    """Export all mappings as JSON for dashboard integration"""
    mapper = MitreOwasp()

    return {
        "owasp_risks": [
            {
                "id": risk.risk_id,
                "name": risk.name,
                "description": risk.description,
                "ai_techniques": risk.ai_mitre_techniques,
                "tactics": risk.parent_mitre_tactics,
                "impact": risk.impact
            }
            for risk in mapper.get_all_owasp_risks()
        ],
        "ai_mitre_techniques": [
            {
                "id": tech.technique_id,
                "name": tech.name,
                "tactic": tech.tactic,
                "owasp_links": tech.owasp_links
            }
            for tech in mapper.get_all_ai_techniques()
        ]
    }


if __name__ == "__main__":
    # Example usage
    mapper = MitreOwasp()

    print("=" * 80)
    print("OWASP LLM Top 10 ↔ MITRE AI Techniques Mapping")
    print("=" * 80)

    # Example 1: Get MITRE techniques for LLM01
    print("\nLLM01 (Prompt Injection) → MITRE AI Techniques:")
    techniques = mapper.get_mitre_for_owasp("LLM01")
    for tech in techniques:
        print(f"  - {tech.technique_id}: {tech.name}")

    # Example 2: Get OWASP risks for T-AI-001
    print("\nT-AI-001 (Prompt Injection) → OWASP Risks:")
    risks = mapper.get_owasp_for_mitre("T-AI-001")
    for risk in risks:
        print(f"  - {risk.risk_id}: {risk.name}")

    # Example 3: Threat landscape summary
    print("\nThreat Landscape Summary:")
    summary = mapper.generate_threat_landscape_summary()
    print(f"  Total OWASP Risks: {summary['total_owasp_risks']}")
    print(f"  Total AI MITRE Techniques: {summary['total_ai_mitre_techniques']}")
    print(f"  Total Standard MITRE Techniques: {summary['total_standard_mitre_techniques']}")

    # Example 4: Coverage calculation
    print("\nOWASP Coverage for Detected Techniques [T-AI-001, T-AI-005, T-AI-013]:")
    coverage = mapper.get_owasp_coverage_for_techniques(["T-AI-001", "T-AI-005", "T-AI-013"])
    for owasp_id, pct in coverage.items():
        risk = mapper.owasp_risks[owasp_id]
        print(f"  {owasp_id} ({risk.name}): {pct}%")

    print("\n" + "=" * 80)
