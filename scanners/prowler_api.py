from __future__ import annotations

from typing import Any, Dict, List

import requests

from app.models import NormalizedFinding
from scanners.prowler_adapter import parse_prowler_api_payload


class ProwlerAPIError(RuntimeError):
    pass


def fetch_prowler_api_findings(
    *,
    api_url: str,
    api_key: str,
    page_size: int = 100,
    session: requests.Session | None = None,
    max_pages: int = 10,
) -> List[NormalizedFinding]:
    """Fetch failing findings from Prowler Cloud or self-managed Prowler App."""
    if not api_key.strip():
        return []

    client = session or requests.Session()
    url = f"{api_url.rstrip('/')}/findings"
    params: Dict[str, Any] | None = {
        "page[size]": max(1, min(page_size, 500)),
        "filter[status]": "FAIL",
        "include": "resources",
    }
    headers = {
        "Authorization": f"Api-Key {api_key.strip()}",
        "Accept": "application/vnd.api+json",
    }
    findings: List[NormalizedFinding] = []

    for _ in range(max_pages):
        try:
            response = client.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            raise ProwlerAPIError(f"Prowler API findings request failed: {exc}") from exc
        if not isinstance(payload, dict):
            raise ProwlerAPIError("Prowler API returned an unexpected response shape.")

        try:
            findings.extend(parse_prowler_api_payload(payload))
        except ValueError as exc:
            raise ProwlerAPIError(f"Prowler API findings response could not be normalized: {exc}") from exc
        links = payload.get("links")
        next_url = links.get("next") if isinstance(links, dict) else None
        if not next_url:
            break
        url = str(next_url)
        params = None

    return list({finding.finding_id: finding for finding in findings}.values())
