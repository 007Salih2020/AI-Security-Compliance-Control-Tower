"""Pinned regulatory reference; never assigns legal duties to an AI system.

Legislative status, application dates and technical inventory signals are
separate concepts. A June adoption must not be reported as July entry into force.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any


_PROFILE = (
    Path(__file__).resolve().parents[2]
    / "data/saco/regulatory/eu_ai_act_2026_omnibus.json"
)


def regulatory_context(as_of: date | None = None) -> dict[str, Any]:
    """Return the reference and its legislative status at a given date.

    Default to the source review date, not today's date: this is an offline
    reference, not a live legal update service. Historical status uses only
    milestones reached by that date. The timetable remains the pinned current
    reference and is not a reconstruction of historical law.
    """
    profile = json.loads(_PROFILE.read_text(encoding="utf-8"))
    snapshot = as_of or date.fromisoformat(profile["reviewed_on"])
    reached = [
        event for event in profile["legislative_events"]
        if date.fromisoformat(event["date"]) <= snapshot
    ]
    profile["status_as_of"] = snapshot.isoformat()
    profile["amendment_status"] = reached[-1]["status"] if reached else "not_proposed"
    profile["source_review_required"] = snapshot > date.fromisoformat(profile["reviewed_on"])
    profile["legal_applicability"] = "requires_review"
    profile["automated_legal_classification"] = False
    return profile
