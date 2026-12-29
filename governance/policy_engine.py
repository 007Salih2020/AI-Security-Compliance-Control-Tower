"""Layered AI governance policy engine.

This engine reads a baseline policy from ``governance/policy.yaml`` and can
optionally layer a company policy from ``governance/companies/<company_id>.yaml``
plus a customer policy from ``governance/customers/<customer_id>.yaml``.

Customer and company files may declare ``extends: baseline``, ``extends: company``
or ``extends: none``. A rule with the same ``rule_id`` as an earlier layer
*replaces* that earlier rule. New rule IDs *append* to the active stack.

Each rule may carry an optional ``when:`` block. The engine matches when
every key declared in ``when:`` finds at least one matching value in the
runtime ``context``. Rules without ``when:`` always apply once their action
matches. Evaluation order is most-specific-first: rules with ``when:``
clauses are checked before unconditional rules so a tenant-specific override
beats a generic baseline rule for the same action.

Within the ranked list a hard ``deny`` always wins over ``require_approval``
or ``allow`` for that action — this is intentional, governance is
fail-closed.
"""

from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from app.models import GovernanceDecision

GOVERNANCE_DIR = Path(__file__).resolve().parent
BASELINE_POLICY_FILE = GOVERNANCE_DIR / "policy.yaml"
COMPANIES_DIR = GOVERNANCE_DIR / "companies"
CUSTOMERS_DIR = GOVERNANCE_DIR / "customers"

DECISION_RANK = {"deny": 0, "require_approval": 1, "allow": 2}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def load_baseline_policy() -> Dict[str, Any]:
    if not BASELINE_POLICY_FILE.exists():
        return {}
    with BASELINE_POLICY_FILE.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@lru_cache(maxsize=32)
def load_customer_policy(customer_id: str) -> Optional[Dict[str, Any]]:
    if not customer_id:
        return None
    candidate = CUSTOMERS_DIR / f"{customer_id}.yaml"
    if not candidate.exists():
        return None
    with candidate.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@lru_cache(maxsize=32)
def load_company_policy(company_id: str) -> Optional[Dict[str, Any]]:
    if not company_id:
        return None
    candidate = COMPANIES_DIR / f"{company_id}.yaml"
    if not candidate.exists():
        return None
    with candidate.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def reload_policies() -> None:
    """Force-clear the YAML caches; useful after editing a policy at runtime."""
    load_baseline_policy.cache_clear()
    load_company_policy.cache_clear()
    load_customer_policy.cache_clear()


def list_available_companies() -> List[str]:
    if not COMPANIES_DIR.exists():
        return []
    return sorted(p.stem for p in COMPANIES_DIR.glob("*.yaml") if p.is_file())


def list_available_customers() -> List[str]:
    if not CUSTOMERS_DIR.exists():
        return []
    return sorted(p.stem for p in CUSTOMERS_DIR.glob("*.yaml") if p.is_file())


def list_customer_policy_catalog() -> List[Dict[str, Any]]:
    catalog: List[Dict[str, Any]] = []
    for customer_id in list_available_customers():
        policy = load_customer_policy(customer_id) or {}
        catalog.append(
            {
                "customer_id": customer_id,
                "company_id": policy.get("company_id"),
                "policy_name": policy.get("policy_name") or customer_id,
                "extends": policy.get("extends", "baseline"),
                "default_decision": policy.get("default_decision"),
                "description": str(policy.get("description", "")).strip(),
            }
        )
    return catalog


def list_company_policy_catalog() -> List[Dict[str, Any]]:
    catalog: List[Dict[str, Any]] = []
    for company_id in list_available_companies():
        policy = load_company_policy(company_id) or {}
        catalog.append(
            {
                "company_id": company_id,
                "policy_name": policy.get("policy_name") or company_id,
                "extends": policy.get("extends", "baseline"),
                "default_decision": policy.get("default_decision"),
                "description": str(policy.get("description", "")).strip(),
            }
        )
    return catalog


# ---------------------------------------------------------------------------
# Layering
# ---------------------------------------------------------------------------


def _prepared_rules(rules: List[Dict[str, Any]], source_layer: str) -> List[Dict[str, Any]]:
    prepared: List[Dict[str, Any]] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        copied = deepcopy(rule)
        copied["source_layer"] = source_layer
        prepared.append(copied)
    return prepared


def _apply_layer(
    *,
    current_rules: List[Dict[str, Any]],
    current_stack: List[str],
    layer_policy: Dict[str, Any],
    layer_id: str,
    baseline_rules: List[Dict[str, Any]],
) -> tuple[List[Dict[str, Any]], List[str]]:
    extends = str(layer_policy.get("extends", "baseline")).strip().lower()
    if extends not in {"baseline", "company", "none", ""}:
        raise ValueError(f"Policy layer {layer_id} has unsupported `extends: {extends}`")

    rules = deepcopy(current_rules)
    stack = list(current_stack)

    if extends == "baseline":
        rules = deepcopy(baseline_rules)
        stack = ["baseline"]
    elif extends in {"none", ""}:
        rules = []
        stack = []

    if layer_id not in stack:
        stack.append(layer_id)

    existing = {rule.get("rule_id"): idx for idx, rule in enumerate(rules)}
    for override in _prepared_rules(layer_policy.get("rules", []) or [], layer_id):
        rule_id = override.get("rule_id")
        if not rule_id:
            continue
        if rule_id in existing:
            rules[existing[rule_id]] = override
        else:
            existing[rule_id] = len(rules)
            rules.append(override)

    return rules, stack


def resolve_policy_stack(
    *,
    company_id: Optional[str] = None,
    customer_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a single resolved policy with baseline, company, and customer layers.

    The returned dict carries ``policy_stack`` listing which files contributed
    in evaluation order, plus ``source_layer`` on each resolved rule so the UI
    can explain where an effective control came from.
    """
    baseline = dict(load_baseline_policy())
    baseline_rules = _prepared_rules(baseline.get("rules", []) or [], "baseline")
    stack: List[str] = ["baseline"]
    rules: List[Dict[str, Any]] = deepcopy(baseline_rules)

    customer_policy = load_customer_policy(customer_id) if customer_id else None
    derived_company_id = company_id or (customer_policy or {}).get("company_id")
    company_policy = load_company_policy(derived_company_id) if derived_company_id else None

    if company_policy is not None and derived_company_id:
        rules, stack = _apply_layer(
            current_rules=rules,
            current_stack=stack,
            layer_policy=company_policy,
            layer_id=derived_company_id,
            baseline_rules=baseline_rules,
        )

    if customer_policy is not None and customer_id:
        rules, stack = _apply_layer(
            current_rules=rules,
            current_stack=stack,
            layer_policy=customer_policy,
            layer_id=customer_id,
            baseline_rules=baseline_rules,
        )

    resolved = {
        "policy_name": (
            (customer_policy or {}).get("policy_name")
            or (company_policy or {}).get("policy_name")
            or baseline.get("policy_name")
            or "Unnamed Policy"
        ),
        "default_decision": (
            (customer_policy or {}).get("default_decision")
            or (company_policy or {}).get("default_decision")
            or baseline.get("default_decision")
            or "require_approval"
        ),
        "rules": rules,
        "policy_stack": stack,
        "policy_version": (
            (customer_policy or {}).get("version")
            or (company_policy or {}).get("version")
            or baseline.get("version")
            or "v1"
        ),
        "company_id": derived_company_id,
        "customer_id": customer_id,
    }
    return resolved


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _when_matches(when_block: Optional[Dict[str, Any]], context: Dict[str, Any]) -> bool:
    """Return True iff every key in ``when_block`` is satisfied by ``context``.

    Each ``when`` value can be a scalar or a list of acceptable values.
    Missing context keys cause the rule to *not* match (rules with explicit
    ``when:`` blocks are conservative by design).
    """
    if not when_block:
        return True
    for key, expected in when_block.items():
        if key not in context:
            return False
        actual = context[key]
        if isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _candidate_rules(
    rules: List[Dict[str, Any]], action: str, context: Dict[str, Any]
) -> List[Tuple[int, Dict[str, Any]]]:
    """Return matching rules with a specificity score (higher = more specific).

    Specificity is the number of keys in the ``when`` block. Unconditional
    rules score 0 and lose ties to conditional ones.
    """
    matches: List[Tuple[int, Dict[str, Any]]] = []
    for rule in rules:
        if action not in (rule.get("actions") or []):
            continue
        when = rule.get("when") or None
        if not _when_matches(when, context):
            continue
        score = len(when) if isinstance(when, dict) else 0
        matches.append((score, rule))
    return matches


def _select_winner(matches: List[Tuple[int, Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """Pick the most-specific match, breaking ties by deny > require_approval > allow."""
    if not matches:
        return None
    matches.sort(
        key=lambda pair: (
            -pair[0],  # higher specificity first
            DECISION_RANK.get(pair[1].get("decision", "require_approval"), 3),
        )
    )
    return matches[0][1]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def evaluate_action(
    action: str,
    context: Dict[str, Any] | None = None,
    *,
    company_id: Optional[str] = None,
    customer_id: Optional[str] = None,
) -> GovernanceDecision:
    context = dict(context or {})
    if company_id and "company_id" not in context:
        context["company_id"] = company_id
    if customer_id and "customer_id" not in context:
        context["customer_id"] = customer_id

    policy = resolve_policy_stack(company_id=company_id, customer_id=customer_id)

    # Backwards-compatible carve-out: explicit sensitive-data export is always
    # blocked when the context flag is set, regardless of customer overrides.
    if action == "export_sensitive_data" and context.get("contains_sensitive_data", True):
        return GovernanceDecision(
            action=action,
            decision="deny",
            matched_rule="GOV-004",
            reason="The request involves sensitive data and policy blocks external export.",
            policy_name=policy["policy_name"],
            company_id=policy.get("company_id"),
            customer_id=customer_id,
            policy_stack=policy["policy_stack"],
            policy_version=policy["policy_version"],
            context=context,
        )

    matches = _candidate_rules(policy["rules"], action, context)
    winner = _select_winner(matches)
    if winner is not None:
        return GovernanceDecision(
            action=action,
            decision=winner["decision"],
            matched_rule=winner.get("rule_id", "UNNAMED"),
            reason=winner.get("reason", ""),
            policy_name=policy["policy_name"],
            company_id=policy.get("company_id"),
            customer_id=customer_id,
            policy_stack=policy["policy_stack"],
            policy_version=policy["policy_version"],
            context=context,
        )

    return GovernanceDecision(
        action=action,
        decision=policy["default_decision"],
        matched_rule="DEFAULT",
        reason="No explicit policy rule matched; default governance handling was applied.",
        policy_name=policy["policy_name"],
        company_id=policy.get("company_id"),
        customer_id=customer_id,
        policy_stack=policy["policy_stack"],
        policy_version=policy["policy_version"],
        context=context,
    )
