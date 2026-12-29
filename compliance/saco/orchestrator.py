"""Top-level orchestrator for the embedded SACO assessment.

Runs deterministically and synchronously so it can be called directly from
the Streamlit dashboard without an asyncio loop.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List

from .eu_ai_act_regulatory import regulatory_context
from .gap_analyzer import (
    detect_eu_ai_act_gaps,
    detect_iso42001_gaps,
    detect_nist_ai_rmf_gaps,
    detect_policy_gaps,
    detect_sentinel_gaps,
    load_policy,
    load_seed,
)
from .models import (
    AssessmentResult,
    Framework,
    GapFinding,
    MaturityBand,
)
from .scoring_engine import calculate_scores, load_control_definitions


# Resolve once at import; both paths are stable inside the Control Tower repo.
_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "saco"
_DEFAULT_CONTROL_DIR = _DATA_DIR / "control_mappings"
_DEFAULT_SEED_FILE = _DATA_DIR / "seed" / "mock_sentinel.json"
_DEFAULT_POLICY_FILE = _DATA_DIR / "policies" / "ai_policy.json"


class SacoAssessment:
    """Run the deterministic SACO assessment for one regulatory framework."""

    def __init__(
        self,
        control_dir: Path | None = None,
        seed_file: Path | None = None,
        policy_file: Path | None = None,
    ):
        self.control_dir = control_dir or _DEFAULT_CONTROL_DIR
        self.seed_file = seed_file or _DEFAULT_SEED_FILE
        self.policy_file = policy_file or _DEFAULT_POLICY_FILE

    def run(
        self,
        framework: Framework,
        models: List[Any] | None = None,
    ) -> AssessmentResult:
        """Run an assessment for one framework.

        ``models`` is the live Control Tower model inventory; it is only
        consumed for EU AI Act gap derivation but is accepted for any
        framework so the call site stays uniform.
        """

        controls = load_control_definitions(self.control_dir, framework=framework)

        gaps: List[GapFinding] = []
        if framework in {Framework.ISO27001, Framework.HITRUST, Framework.NIST}:
            seed = load_seed(self.seed_file)
            policy = load_policy(self.policy_file)
            gaps.extend(detect_sentinel_gaps(seed))
            gaps.extend(detect_policy_gaps(policy))
        elif framework == Framework.NIST_AI_RMF:
            policy = load_policy(self.policy_file)
            gaps.extend(detect_nist_ai_rmf_gaps(models or [], policy))
        elif framework == Framework.EU_AI_ACT:
            seed = load_seed(self.seed_file)
            gaps.extend(detect_sentinel_gaps(seed))  # Art.12 logging signals
            gaps.extend(detect_eu_ai_act_gaps(models or []))
        elif framework == Framework.ISO42001:
            seed = load_seed(self.seed_file)
            policy = load_policy(self.policy_file)
            gaps.extend(detect_sentinel_gaps(seed))  # A.6.2.6 monitoring signals
            gaps.extend(detect_policy_gaps(policy))
            gaps.extend(detect_iso42001_gaps(models or []))

        scores = calculate_scores(controls, gaps)

        if scores:
            overall = round(sum(s.score for s in scores) / len(scores), 2)
        else:
            overall = 0.0

        if overall < 40:
            maturity = MaturityBand.NOT_READY
        elif overall < 70:
            maturity = MaturityBand.PARTIAL
        elif overall < 90:
            maturity = MaturityBand.MOSTLY_READY
        else:
            maturity = MaturityBand.AUDIT_READY

        run_id = f"saco-{framework.value}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"

        metadata: dict[str, Any] = {
            "framework": framework.value,
            "control_count": len(controls),
            "model_inventory_count": len(models) if models else 0,
            "mode": "mock",
        }
        if framework == Framework.EU_AI_ACT:
            metadata["regulatory_context"] = regulatory_context()
            metadata["assessment_kind"] = "preliminary_control_review"
            metadata["legal_compliance_determined"] = False
            # Shared scoring bands are retained for compatibility; they do not
            # establish compliance. Preserve the evidence basis in serialized output.
            for gap in gaps:
                gap.evidence["legal_applicability"] = "not_determined"
                gap.evidence["basis"] = (
                    "inventory_heuristic" if "model_id" in gap.evidence else "mock_seed"
                )

        return AssessmentResult(
            run_id=run_id,
            framework=framework,
            overall_score=overall,
            maturity=maturity,
            scores=scores,
            gaps=gaps,
            metadata=metadata,
        )
