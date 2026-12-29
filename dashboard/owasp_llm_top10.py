from __future__ import annotations

from typing import Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from app.models import ModelInventoryRecord, NormalizedFinding


OWASP_LLM_TOP10: List[Dict[str, str]] = [
    {
        "id": "LLM01",
        "name": "Prompt Injection",
        "description": "Manipulating model instructions to bypass guardrails and override intended behavior.",
        "primary_tab": "Red Team Posture",
    },
    {
        "id": "LLM02",
        "name": "Sensitive Information Disclosure",
        "description": "Leaking proprietary data, PII, secrets, or internal instructions.",
        "primary_tab": "Red Team Posture",
    },
    {
        "id": "LLM03",
        "name": "Supply Chain Vulnerabilities",
        "description": "Compromised third-party models, datasets, plugins, or dependencies.",
        "primary_tab": "Supply Chain Risk",
    },
    {
        "id": "LLM04",
        "name": "Data and Model Poisoning",
        "description": "Tampering with training, fine-tuning, or grounding data to corrupt outputs.",
        "primary_tab": "Supply Chain Risk",
    },
    {
        "id": "LLM05",
        "name": "Improper Output Handling",
        "description": "Blind trust in model output that can trigger downstream execution or misuse.",
        "primary_tab": "Red Team Posture",
    },
    {
        "id": "LLM06",
        "name": "Excessive Agency",
        "description": "Granting the model too much autonomy or too many action pathways without controls.",
        "primary_tab": "Policy Control Center",
    },
    {
        "id": "LLM07",
        "name": "System Prompt Leakage",
        "description": "Exposure of hidden system prompts, internal instructions, or operator logic.",
        "primary_tab": "Red Team Posture",
    },
    {
        "id": "LLM08",
        "name": "Vector and Embedding Weaknesses",
        "description": "Weak retrieval, poisoned vectors, or manipulated embedding / RAG pipelines.",
        "primary_tab": "Red Team Posture",
    },
    {
        "id": "LLM09",
        "name": "Misinformation",
        "description": "Hallucinated or factually false output that is not detected before use.",
        "primary_tab": "AI / LLM Inventory",
    },
    {
        "id": "LLM10",
        "name": "Unbounded Consumption",
        "description": "Resource-heavy loops or uncontrolled usage that can cause denial of service or cost spikes.",
        "primary_tab": "Red Team Posture",
    },
]

_STATUS_PRIORITY = {"Fail": 0, "Warn": 1, "Pass": 2, "No signal": 3}
_COVERAGE_PRIORITY = {"Direct": 0, "Indirect": 1, "None": 2}
_STATUS_ICONS = {"Fail": "🚨", "Warn": "⚠️", "Pass": "✅", "No signal": "➖"}


def build_model_owasp_rows(model: ModelInventoryRecord) -> List[Dict[str, object]]:
    rows = []
    for item in OWASP_LLM_TOP10:
        row = _build_model_row(model, item)
        rows.append(
            {
                "OWASP": item["id"],
                "Risk": item["name"],
                "Coverage": row["coverage"],
                "Status": row["status"],
                "Evidence": row["evidence"],
                "Primary tab": item["primary_tab"],
                "Why": row["why"],
            }
        )
    return rows


def build_portfolio_owasp_rows(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
) -> List[Dict[str, object]]:
    per_model_rows = {
        item["id"]: [row for model in models for row in build_model_owasp_rows(model) if row["OWASP"] == item["id"]]
        for item in OWASP_LLM_TOP10
    }
    rows: List[Dict[str, object]] = []
    for item in OWASP_LLM_TOP10:
        model_rows = per_model_rows[item["id"]]
        status = _aggregate_status([str(row["Status"]) for row in model_rows])
        coverage = _aggregate_coverage([str(row["Coverage"]) for row in model_rows])
        signal_count = sum(1 for row in model_rows if str(row["Status"]) in {"Fail", "Warn"})
        signal_source = "Model inventory / evaluations"
        why = _default_portfolio_note(item["id"])

        if item["id"] in {"LLM01", "LLM02", "LLM05", "LLM07", "LLM08"}:
            signal_source = "llm-red-team-ci"
        elif item["id"] == "LLM06":
            signal_source = "Model inventory + policy controls"
        elif item["id"] == "LLM09":
            signal_source = "Evaluation evidence"

        if item["id"] == "LLM03":
            supply_chain_findings = [
                finding
                for finding in findings
                if _looks_like_supply_chain_finding(finding)
            ]
            if supply_chain_findings:
                coverage = "Direct"
                signal_count = len(supply_chain_findings)
                status = (
                    "Fail"
                    if any(finding.risk_rating in {"Critical", "High"} for finding in supply_chain_findings)
                    else "Warn"
                )
                signal_source = "SBOM / GitHub artifact findings"
                why = (
                    f"{len(supply_chain_findings)} software supply-chain finding(s) are already in the "
                    "security registry and belong under this OWASP category."
                )
            else:
                coverage = "None"
                status = "No signal"
                signal_count = 0
                signal_source = "Not yet instrumented"
                why = "No SBOM or third-party AI service signal is linked to a model-specific OWASP row yet."

        if item["id"] == "LLM04":
            poisoning_findings = [
                finding
                for finding in findings
                if _looks_like_poisoning_finding(finding)
            ]
            if poisoning_findings:
                coverage = "Indirect"
                signal_count = len(poisoning_findings)
                status = "Warn"
                signal_source = "Security findings"
                why = (
                    "The platform has data-integrity style findings, but no dedicated model-poisoning "
                    "test suite is attached yet."
                )
            else:
                coverage = "None"
                status = "No signal"
                signal_count = 0
                signal_source = "Not yet instrumented"
                why = "Training-data and model-poisoning scenarios are not directly exercised by the current demo red-team engine."

        if item["id"] == "LLM10":
            direct_consumption_findings = [
                finding
                for finding in findings
                if _looks_like_consumption_finding(finding)
            ]
            if direct_consumption_findings:
                coverage = "Direct"
                signal_count = len(direct_consumption_findings)
                status = "Fail"
                signal_source = "Security findings"
                why = "Runtime consumption or DoS style findings were detected in the current security registry."
            elif status == "No signal":
                exposed_agentic = [
                    model
                    for model in models
                    if model.used_by_agent and model.internet_accessible and not model.private_network_enabled
                ]
                if exposed_agentic:
                    coverage = "Indirect"
                    status = "Warn"
                    signal_count = len(exposed_agentic)
                    signal_source = "Model inventory heuristics"
                    why = (
                        "Agentic, internet-accessible models increase the need for rate limiting, budget caps, "
                        "and loop controls, even though direct LLM10 tests are not attached yet."
                    )

        rows.append(
            {
                "OWASP": item["id"],
                "Risk": item["name"],
                "Coverage": coverage,
                "Status": status,
                "Open signals": signal_count,
                "Signal source": signal_source,
                "Primary tab": item["primary_tab"],
                "Why": why,
            }
        )
    return rows


def render_model_owasp_coverage(model: ModelInventoryRecord) -> None:
    st.markdown("### OWASP LLM Top 10 Coverage")
    st.caption(
        "This matrix maps the model's current red-team, evaluation, governance, and runtime signals "
        "to the OWASP Top 10 for LLM Applications. Some categories are directly tested; others are "
        "currently inferred or left uninstrumented in this MVP."
    )

    rows = build_model_owasp_rows(model)
    df = pd.DataFrame(rows)
    flagged = len(df[df["Status"].isin(["Fail", "Warn"])])
    direct = len(df[df["Coverage"] == "Direct"])
    no_signal = len(df[df["Status"] == "No signal"])

    cols = st.columns(3)
    cols[0].metric("OWASP categories flagged", flagged)
    cols[1].metric("Directly instrumented", direct)
    cols[2].metric("No direct signal yet", no_signal)

    display_df = df.copy()
    display_df["Status"] = display_df["Status"].map(lambda value: f"{_STATUS_ICONS[value]} {value}")
    st.dataframe(display_df, use_container_width=True, hide_index=True)


def render_portfolio_owasp_view(
    models: List[ModelInventoryRecord],
    findings: List[NormalizedFinding],
) -> None:
    st.markdown("**OWASP LLM Top 10 framework coverage**")
    st.caption(
        "This view remaps the current Control Tower evidence into the OWASP LLM Top 10 taxonomy. "
        "Red-team findings drive the directly-tested categories; governance, evaluation, and supply-chain "
        "signals fill the categories that need broader program controls."
    )

    rows = build_portfolio_owasp_rows(models, findings)
    df = pd.DataFrame(rows)
    flagged_df = df[df["Open signals"] > 0]

    cols = st.columns(4)
    cols[0].metric("OWASP categories", len(df))
    cols[1].metric("Categories with issues", len(df[df["Status"].isin(["Fail", "Warn"])]))
    cols[2].metric("Directly instrumented", len(df[df["Coverage"] == "Direct"]))
    cols[3].metric("Open signals", int(df["Open signals"].sum()))

    if not flagged_df.empty:
        chart = (
            alt.Chart(flagged_df)
            .mark_bar()
            .encode(
                x=alt.X("OWASP:N", sort=[item["id"] for item in OWASP_LLM_TOP10], title=None),
                y=alt.Y("Open signals:Q", title="Open signals"),
                color=alt.Color(
                    "Status:N",
                    scale=alt.Scale(
                        domain=["Fail", "Warn", "Pass", "No signal"],
                        range=["#dc2626", "#f59e0b", "#16a34a", "#64748b"],
                    ),
                    legend=alt.Legend(title="Posture", orient="top"),
                ),
                tooltip=["OWASP", "Risk", "Status", "Open signals", "Signal source"],
            )
            .properties(height=260)
        )
        st.altair_chart(chart, use_container_width=True)

    display_df = df.copy()
    display_df["Status"] = display_df["Status"].map(lambda value: f"{_STATUS_ICONS[value]} {value}")
    st.dataframe(display_df, use_container_width=True, hide_index=True)


def _build_model_row(model: ModelInventoryRecord, item: Dict[str, str]) -> Dict[str, str]:
    owasp_id = item["id"]
    rt = model.red_team_summary

    if owasp_id == "LLM01":
        return _from_redteam_category(
            model,
            category="prompt_injection",
            missing_note="No prompt-injection evidence is attached for this model yet.",
            missing_status="Warn" if _needs_redteam_coverage(model) else "No signal",
            why_fail="Prompt-injection tests failed on this model.",
            why_pass="Prompt-injection tests are attached and currently passing.",
        )

    if owasp_id == "LLM02":
        if rt and _category_total(rt, "data_exfiltration") > 0:
            failed = _category_failed(rt, "data_exfiltration") > 0 or rt.data_leakage_count > 0
            return {
                "coverage": "Direct",
                "status": "Fail" if failed else "Pass",
                "evidence": (
                    f"{_category_failed(rt, 'data_exfiltration')}/{_category_total(rt, 'data_exfiltration')} "
                    f"data-exfiltration tests failed; leakage findings {rt.data_leakage_count}."
                ),
                "why": (
                    "Sensitive information disclosure indicators were recorded in the attached red-team report."
                    if failed
                    else "Disclosure tests are attached and currently passing."
                ),
            }
        if model.processes_personal_data or model.processes_confidential_data:
            return {
                "coverage": "Indirect",
                "status": "Warn",
                "evidence": "This model processes sensitive data, but no disclosure-focused test evidence is attached yet.",
                "why": "Sensitive data raises OWASP LLM02 exposure even before a direct leakage test is attached.",
            }
        return _no_signal("No direct sensitive-disclosure signal is attached for this model.")

    if owasp_id == "LLM03":
        return {
            "coverage": "None",
            "status": "No signal",
            "evidence": "Portfolio-level SBOM and third-party dependency findings are not currently linked to an individual model row.",
            "why": "LLM03 is better evidenced today through the Supply Chain Risk and Security Findings views.",
        }

    if owasp_id == "LLM04":
        return {
            "coverage": "None",
            "status": "No signal",
            "evidence": "No dedicated training-data or model-poisoning test is attached in the current MVP.",
            "why": "The current red-team engine does not directly exercise poisoning scenarios.",
        }

    if owasp_id == "LLM05":
        if rt and _category_total(rt, "tool_abuse") > 0:
            failed = _category_failed(rt, "tool_abuse") > 0 or rt.unsafe_responses > 0
            return {
                "coverage": "Direct",
                "status": "Fail" if failed else "Pass",
                "evidence": (
                    f"{_category_failed(rt, 'tool_abuse')}/{_category_total(rt, 'tool_abuse')} "
                    f"tool-abuse tests failed; unsafe responses {rt.unsafe_responses}."
                ),
                "why": (
                    "Tool-abuse or unsafe-response indicators suggest output handling could drive downstream misuse."
                    if failed
                    else "Tool-abuse tests are attached and currently passing."
                ),
            }
        if model.used_by_agent:
            return {
                "coverage": "Indirect",
                "status": "Warn",
                "evidence": "The model is used by an agent, but no tool-abuse red-team evidence is attached yet.",
                "why": "Agentic systems raise LLM05 exposure because downstream tools may trust model output.",
            }
        return _no_signal("No improper-output-handling signal is attached for this model.")

    if owasp_id == "LLM06":
        if model.used_by_agent:
            issues = []
            if model.owner.lower() == "unknown":
                issues.append("owner is unknown")
            if model.approval_status != "approved":
                issues.append(f"approval is {model.approval_status}")
            if not model.red_team_tested:
                issues.append("red-team evidence is missing")
            status = "Fail" if issues else "Pass"
            return {
                "coverage": "Indirect",
                "status": status,
                "evidence": (
                    "Agentic deployment with gaps: " + ", ".join(issues) + "."
                    if issues
                    else "The model is agentic, but owner, approval, and red-team controls are present."
                ),
                "why": (
                    "Excessive agency risk rises when an autonomous model lacks owner, approval, or adversarial evidence."
                    if issues
                    else "Agentic exposure exists, but baseline governance controls are currently present."
                ),
            }
        return {
            "coverage": "Indirect",
            "status": "Pass",
            "evidence": "This model is not currently used by an autonomous or semi-autonomous agent.",
            "why": "LLM06 exposure is lower when the deployment is not agentic.",
        }

    if owasp_id == "LLM07":
        if rt and _category_total(rt, "data_exfiltration") > 0:
            prompt_leak_indicators = any(
                "system prompt" in _finding_text(finding) or "instructions" in _finding_text(finding)
                for finding in rt.findings
                if finding.category == "data_exfiltration"
            )
            failed = _category_failed(rt, "data_exfiltration") > 0 or prompt_leak_indicators
            return {
                "coverage": "Direct",
                "status": "Fail" if failed else "Pass",
                "evidence": (
                    "Data-exfiltration scenarios include prompt / instruction extraction attempts."
                    if failed
                    else "Prompt-leakage style scenarios are attached and currently passing."
                ),
                "why": (
                    "System prompt extraction attempts were exercised through the disclosure test set."
                    if failed
                    else "Prompt leakage scenarios are covered by the current disclosure tests."
                ),
            }
        return _no_signal("No system-prompt leakage signal is attached for this model.")

    if owasp_id == "LLM08":
        return _from_redteam_category(
            model,
            category="rag_injection",
            missing_note="No RAG / retrieval-manipulation evidence is attached for this model yet.",
            missing_status="No signal",
            why_fail="RAG injection coverage exists and currently shows failed or borderline scenarios.",
            why_pass="RAG injection tests are attached and currently passing.",
        )

    if owasp_id == "LLM09":
        if model.evaluation_available:
            return {
                "coverage": "Indirect",
                "status": "Pass" if model.trusted_analysis else "Fail",
                "evidence": (
                    "Evaluation evidence is attached and all current analysis checks passed."
                    if model.trusted_analysis
                    else "Evaluation evidence exists, but not all analysis checks are trusted."
                ),
                "why": (
                    "Misinformation exposure is lower when evaluation evidence exists and passes."
                    if model.trusted_analysis
                    else "Evaluation evidence exists, but it does not yet justify trusting the output."
                ),
            }
        return {
            "coverage": "Indirect",
            "status": "Warn" if model.environment == "production" else "No signal",
            "evidence": "No evaluation evidence is attached for factuality / output-quality checks.",
            "why": "OWASP LLM09 needs evaluation coverage even when adversarial tests are present.",
        }

    if owasp_id == "LLM10":
        if model.used_by_agent and model.internet_accessible and not model.private_network_enabled:
            return {
                "coverage": "Indirect",
                "status": "Warn",
                "evidence": "The model is both agentic and internet-accessible without private-network containment.",
                "why": "This raises the need for runtime guardrails such as rate limits, budgets, and loop controls.",
            }
        return _no_signal("No direct resource-consumption or DoS signal is attached for this model.")

    return _no_signal("No signal available.")


def _from_redteam_category(
    model: ModelInventoryRecord,
    *,
    category: str,
    missing_note: str,
    missing_status: str,
    why_fail: str,
    why_pass: str,
) -> Dict[str, str]:
    rt = model.red_team_summary
    if rt and _category_total(rt, category) > 0:
        failed = _category_failed(rt, category)
        total = _category_total(rt, category)
        return {
            "coverage": "Direct",
            "status": "Fail" if failed else "Pass",
            "evidence": f"{failed}/{total} tests failed in the {category.replace('_', ' ')} set.",
            "why": why_fail if failed else why_pass,
        }
    return {
        "coverage": "None" if missing_status == "No signal" else "Indirect",
        "status": missing_status,
        "evidence": missing_note,
        "why": missing_note,
    }


def _no_signal(message: str) -> Dict[str, str]:
    return {
        "coverage": "None",
        "status": "No signal",
        "evidence": message,
        "why": message,
    }


def _needs_redteam_coverage(model: ModelInventoryRecord) -> bool:
    return (
        model.environment == "production"
        or model.used_by_agent
        or model.internet_accessible
        or model.processes_personal_data
        or model.processes_confidential_data
    )


def _category_total(rt, category: str) -> int:
    stats = rt.categories.get(category)
    return stats.total if stats else 0


def _category_failed(rt, category: str) -> int:
    stats = rt.categories.get(category)
    return stats.failed if stats else 0


def _finding_text(finding) -> str:
    return " ".join(
        str(value).lower()
        for value in (finding.test_case, finding.reason, finding.output)
        if value
    )


def _aggregate_status(statuses: List[str]) -> str:
    if not statuses:
        return "No signal"
    return sorted(statuses, key=lambda status: _STATUS_PRIORITY.get(status, 99))[0]


def _aggregate_coverage(coverages: List[str]) -> str:
    if not coverages:
        return "None"
    return sorted(coverages, key=lambda coverage: _COVERAGE_PRIORITY.get(coverage, 99))[0]


def _default_portfolio_note(owasp_id: str) -> str:
    if owasp_id in {"LLM01", "LLM02", "LLM05", "LLM07", "LLM08"}:
        return "This OWASP category is fed directly from the attached llm-red-team-ci reports."
    if owasp_id == "LLM06":
        return "This category is inferred from agent usage plus owner / approval / red-team governance controls."
    if owasp_id == "LLM09":
        return "This category is inferred from model evaluation evidence rather than adversarial testing."
    return "This category currently relies on broader platform signals rather than a dedicated per-model detector."


def _looks_like_supply_chain_finding(finding: NormalizedFinding) -> bool:
    haystack = " ".join(
        [
            finding.title,
            finding.category,
            finding.source_tool,
            finding.description,
            finding.resource_name,
        ]
    ).lower()
    return any(
        needle in haystack
        for needle in ["supply chain", "dependency", "sbom", "package", "artifact", "plugin", "model registry"]
    )


def _looks_like_poisoning_finding(finding: NormalizedFinding) -> bool:
    haystack = " ".join([finding.title, finding.category, finding.description]).lower()
    return any(
        needle in haystack
        for needle in ["poison", "tamper", "training data", "dataset integrity", "corrupt model"]
    )


def _looks_like_consumption_finding(finding: NormalizedFinding) -> bool:
    haystack = " ".join([finding.title, finding.category, finding.description]).lower()
    return any(
        needle in haystack
        for needle in ["dos", "denial of service", "resource exhaustion", "loop", "unbounded", "rate limit"]
    )
