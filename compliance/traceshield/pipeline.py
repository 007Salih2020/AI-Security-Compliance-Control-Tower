"""End-to-end TraceShield AI assessment pipeline.

Reads SBOM + architecture, runs threat modelling, risk simulation, and
compliance mapping, and packages everything into a PipelineResult.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .compliance_mapper import map_compliance
from .models import ArchitectureMetadata, PipelineResult
from .risk_engine import run_risk_simulation
from .sbom_parser import parse_sbom
from .threat_modeler import build_threat_model


_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "traceshield"
_DEFAULT_SBOM = _DATA_DIR / "sample_sbom.json"
_DEFAULT_ARCH = _DATA_DIR / "architecture.yaml"


class TraceShieldAssessment:
    """Single-call entry point. The full SBOM → compliance pipeline."""

    def __init__(
        self,
        sbom_path: Path | None = None,
        architecture_path: Path | None = None,
    ):
        self.sbom_path = sbom_path or _DEFAULT_SBOM
        self.architecture_path = architecture_path or _DEFAULT_ARCH

    def run(self) -> PipelineResult:
        result = PipelineResult()

        try:
            architecture = _load_architecture(self.architecture_path)
            sbom = parse_sbom(self.sbom_path)
            threat_model = build_threat_model(sbom, architecture)
            risk_report = run_risk_simulation(threat_model)
            compliance_report = map_compliance(threat_model, risk_report)

            result.architecture = architecture
            result.sbom_summary = sbom
            result.threat_model = threat_model
            result.risk_report = risk_report
            result.compliance_report = compliance_report
        except Exception as exc:  # noqa: BLE001 — surface engine errors to UI
            result.errors.append(f"{type(exc).__name__}: {exc}")

        result.completed_at = datetime.utcnow()
        return result


def run_demo_assessment() -> PipelineResult:
    """Convenience wrapper for the dashboard's default render path."""
    return TraceShieldAssessment().run()


def _load_architecture(path: Path) -> ArchitectureMetadata:
    if not path.exists():
        return ArchitectureMetadata()
    with path.open("r", encoding="utf-8") as fh:
        payload: dict[str, Any] = yaml.safe_load(fh) or {}
    return ArchitectureMetadata.model_validate(payload)
