"""Deterministic financial-risk engine.

The standalone TraceShield project runs Monte Carlo with PERT distributions
via numpy. To keep the embedded version dependency-free, we use the *mode*
of the same PERT ranges as the expected value (close to the Monte Carlo
mean for symmetric ranges) and the *max* as the 90th-percentile upper bound.

Output: same shape as the standalone — RiskScenario per Threat, total ALE,
top scenarios. The dashboard renders it identically.
"""

from __future__ import annotations

from .models import RiskReport, RiskScenario, Threat, ThreatModel


# Likelihood (1-5) → annual frequency range (min, mode, max).
LIKELIHOOD_TO_FREQUENCY: dict[int, tuple[float, float, float]] = {
    1: (0.01, 0.05, 0.1),
    2: (0.1, 0.2, 0.5),
    3: (0.5, 1.0, 2.0),
    4: (1.0, 3.0, 6.0),
    5: (3.0, 8.0, 20.0),
}

# Impact (1-5) → loss magnitude range in USD (min, mode, max).
IMPACT_TO_LOSS_USD: dict[int, tuple[float, float, float]] = {
    1: (1_000, 5_000, 20_000),
    2: (10_000, 50_000, 200_000),
    3: (50_000, 200_000, 1_000_000),
    4: (200_000, 1_000_000, 5_000_000),
    5: (500_000, 5_000_000, 50_000_000),
}


def run_risk_simulation(threat_model: ThreatModel) -> RiskReport:
    """Compute deterministic ALE per threat scenario."""

    scenarios: list[RiskScenario] = []

    for threat in threat_model.threats:
        freq_min, freq_mode, freq_max = LIKELIHOOD_TO_FREQUENCY[threat.likelihood]
        loss_min, loss_mode, loss_max = IMPACT_TO_LOSS_USD[threat.impact]

        mean_ale = freq_mode * loss_mode
        # P90 upper-bound estimate: 75% along the way from mode to max.
        ale_p90 = (freq_mode + 0.75 * (freq_max - freq_mode)) * (
            loss_mode + 0.75 * (loss_max - loss_mode)
        )

        scenarios.append(
            RiskScenario(
                threat_id=threat.id,
                threat_title=threat.title,
                affected_component=threat.affected_component,
                stride_category=threat.stride_category,
                likelihood=threat.likelihood,
                impact=threat.impact,
                annual_frequency=round(freq_mode, 4),
                loss_per_event=round(loss_mode, 2),
                mean_ale=round(mean_ale, 2),
                ale_p90=round(ale_p90, 2),
            )
        )

    scenarios.sort(key=lambda s: s.mean_ale, reverse=True)
    top = scenarios[:10]
    total_mean = sum(s.mean_ale for s in scenarios)
    total_p90 = sum(s.ale_p90 for s in scenarios)

    return RiskReport(
        total_scenarios=len(scenarios),
        total_mean_ale=round(total_mean, 2),
        total_ale_p90=round(total_p90, 2),
        scenarios=scenarios,
        top_scenarios=top,
    )
