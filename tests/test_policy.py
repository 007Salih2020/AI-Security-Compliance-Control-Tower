from app.services import policy_check
from governance.policy_engine import resolve_policy_stack


def test_policy_engine_decisions_are_safe_by_default():
    deny = policy_check("delete_resource", persist=False)
    approval = policy_check("approve_model", persist=False)
    allow = policy_check("read_resource", persist=False)

    assert deny.decision == "deny"
    assert approval.decision == "require_approval"
    assert allow.decision == "allow"


def test_company_layer_can_relax_non_production_experimentation():
    decision = policy_check(
        "call_external_tool",
        context={"environment": "sandbox", "data_classification": "internal"},
        persist=False,
        company_id="innovation-labs",
    )

    assert decision.decision == "allow"
    assert decision.company_id == "innovation-labs"
    assert decision.policy_stack == ["baseline", "innovation-labs"]


def test_customer_layer_inherits_company_and_tightens_controls():
    decision = policy_check(
        "use_model",
        context={
            "environment": "production",
            "model_provider": "public_openai",
            "data_classification": "confidential",
        },
        persist=False,
        customer_id="contoso-bank",
    )

    assert decision.decision == "deny"
    assert decision.company_id == "regulated-enterprise"
    assert decision.customer_id == "contoso-bank"
    assert decision.policy_stack == ["baseline", "regulated-enterprise", "contoso-bank"]


def test_resolved_stack_carries_rule_provenance():
    resolved = resolve_policy_stack(customer_id="acme-sandbox")

    assert resolved["company_id"] == "innovation-labs"
    assert resolved["policy_stack"] == ["baseline", "innovation-labs", "acme-sandbox"]
    assert any(rule["source_layer"] == "baseline" for rule in resolved["rules"])
    assert any(rule["source_layer"] == "innovation-labs" for rule in resolved["rules"])
    assert any(rule["source_layer"] == "acme-sandbox" for rule in resolved["rules"])
