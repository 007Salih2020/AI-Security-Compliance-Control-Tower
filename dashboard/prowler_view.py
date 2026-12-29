from __future__ import annotations

import shutil
from pathlib import Path
from typing import List

import pandas as pd
import streamlit as st

from app.config import Settings
from app.models import NormalizedFinding
from app.services import refresh_prowler_findings
from dashboard.mitre_attack import attack_ids_for_finding
from dashboard.view_support import finding_cloud_label


PROWLER_CLOUDS = ("Azure", "AWS", "Google Cloud")


def prowler_findings(findings: List[NormalizedFinding]) -> List[NormalizedFinding]:
    return [item for item in findings if item.source_tool.strip().lower() == "prowler"]


def prowler_findings_by_cloud(findings: List[NormalizedFinding]) -> dict[str, List[NormalizedFinding]]:
    scoped = prowler_findings(findings)
    return {
        cloud: [finding for finding in scoped if finding_cloud_label(finding) == cloud]
        for cloud in PROWLER_CLOUDS
    }


def prowler_connection_mode(settings: Settings) -> str:
    if settings.prowler_api_key:
        if settings.prowler_include_local_output:
            return "Prowler API + output fallback"
        return "Prowler Cloud API"
    if settings.enable_local_prowler_execution:
        return "Prowler CLI"
    return "Output ingestion"


def render_prowler(findings: List[NormalizedFinding], settings: Settings) -> None:
    st.subheader("Prowler Cloud Security")
    st.caption(
        "Prowler-specific cloud posture drill-down. Findings enter the same risk, compliance, MITRE ATT&CK, "
        "remediation, and evidence pipeline as the rest of the Control Tower."
    )

    scoped = prowler_findings(findings)
    by_cloud = prowler_findings_by_cloud(scoped)
    critical_high = sum(item.severity in {"Critical", "High"} for item in scoped)
    services = {item.service for item in scoped if item.service}
    providers = {item.provider for item in scoped if item.provider}
    controls = {control for item in scoped for control in item.control_ids}
    cols = st.columns(5)
    cols[0].metric("Open Prowler findings", len(scoped))
    cols[1].metric("High / Critical", critical_high)
    cols[2].metric("Services affected", len(services))
    cols[3].metric("Cloud providers", len(providers))
    cols[4].metric("Control references", len(controls))
    if scoped:
        latest_update = max((item.last_updated for item in scoped if item.last_updated), default="")
        if latest_update:
            st.caption(f"Latest imported Prowler snapshot: {latest_update}")

    overview, findings_tab, threat_tab, connection_tab = st.tabs(
        ["Overview", "Findings", "Threat mapping", "Connection"]
    )

    with overview:
        if not scoped:
            st.info(
                "No Prowler findings are currently in this filtered scope. Configure the free Prowler CLI, "
                "drop a native JSON/CSV report into the output directory, or configure a Prowler App API key."
            )
        else:
            provider_col, severity_col, service_col = st.columns(3)
            provider = pd.Series([item.provider for item in scoped]).value_counts().rename_axis("Provider")
            severity = pd.Series([item.severity for item in scoped]).value_counts().rename_axis("Severity")
            service = pd.Series([item.service for item in scoped]).value_counts().head(10).rename_axis("Service")
            provider_col.markdown("**Findings by cloud provider**")
            provider_col.bar_chart(provider)
            severity_col.markdown("**Severity distribution**")
            severity_col.bar_chart(severity)
            service_col.markdown("**Most affected services**")
            service_col.bar_chart(service)

    with findings_tab:
        cloud_tabs = st.tabs(
            ["All clouds"] + [f"{cloud} ({len(by_cloud[cloud])})" for cloud in PROWLER_CLOUDS]
        )
        with cloud_tabs[0]:
            _render_findings_table(scoped, "No Prowler findings to display.")
        for tab, cloud in zip(cloud_tabs[1:], PROWLER_CLOUDS):
            with tab:
                _render_findings_table(
                    by_cloud[cloud],
                    f"No {cloud} Prowler findings have been imported yet.",
                )

    with threat_tab:
        st.markdown("### MITRE ATT&CK for Prowler findings")
        st.caption(
            "Cloud posture findings map to enterprise MITRE ATT&CK. MITRE ATLAS is kept under "
            "Red Team Posture because ATLAS describes attacks against AI-enabled systems, not every cloud misconfiguration."
        )
        rows = [
            {
                "Finding": item.finding_id,
                "Resource": item.resource_name,
                "Severity": item.severity,
                "ATT&CK": attack_ids_for_finding(item),
                "Evidence": item.title,
            }
            for item in scoped
            if attack_ids_for_finding(item) != "—"
        ]
        if rows:
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        else:
            st.info("No ATT&CK mappings are available for the current Prowler findings.")

    with connection_tab:
        mode = prowler_connection_mode(settings)
        api_ready = bool(settings.prowler_api_key and settings.prowler_api_url)
        cli_ready = shutil.which(settings.prowler_binary) is not None
        output_ready = settings.prowler_include_local_output and _has_output(settings.prowler_output_dir)
        status_cols = st.columns(4)
        status_cols[0].metric("Selected path", mode)
        status_cols[1].metric("App API", "Configured" if api_ready else "Not configured")
        status_cols[2].metric("CLI binary", "Available" if cli_ready else "Not found")
        local_output_status = "Disabled" if not settings.prowler_include_local_output else (
            "Available" if output_ready else "Not found"
        )
        status_cols[3].metric("Local output", local_output_status)

        if mode == "Output ingestion" and output_ready:
            st.info(
                "The active connection is the free CLI output path. Prowler writes local JSON-OCSF/CSV reports, "
                "and the Control Tower imports those files. The App API can remain unconfigured for this mode."
            )

        if api_ready:
            st.success(
                "Prowler Cloud API is the active integration. Once this customer's cloud providers are connected "
                "and scanned in Prowler Cloud, Control Tower can import the latest failing findings without running "
                "Prowler scanner containers in the customer deployment."
            )

        st.markdown("### Provider connections")
        provider_cols = st.columns(3)
        for column, cloud in zip(provider_cols, PROWLER_CLOUDS):
            imported = len(by_cloud[cloud])
            report_ready = _has_provider_output(settings.prowler_output_dir, cloud)
            with column:
                st.markdown(f"**{cloud}**")
                st.metric("Imported findings", imported)
                if report_ready:
                    st.success("Scanner output detected")
                elif imported:
                    st.info("Imported findings available; raw output is not currently mounted")
                else:
                    st.warning("No scanner output imported yet")

        st.markdown("### Integration path")
        st.info(
            "For repeatable customer deployments, prefer Prowler Cloud API when the customer is permitted to "
            "onboard its cloud accounts to Prowler Cloud. Keep the open-source CLI output path as the private, "
            "self-managed alternative for customers that cannot use a hosted scanner."
        )
        st.markdown(
            "**Prowler Cloud / self-managed App:** configure `PROWLER_API_KEY` and optionally `PROWLER_API_URL`. "
            "The Control Tower reads failing findings from the App API; the key is never displayed. The key grants "
            "API access—it does not replace the cloud-provider connection inside Prowler.\n\n"
            "**Free/open-source CLI:** no Prowler API key is required. Azure, AWS, and GCP scans write JSON/CSV "
            "output into the shared ingestion directory."
        )
        with st.expander("Setup commands"):
            st.code(
                "# Prowler Cloud / App API (preferred for portable customer deployments)\n"
                "PROWLER_API_KEY=<store-in-env-or-secret-manager>\n"
                "PROWLER_API_URL=https://api.prowler.com/api/v1\n\n"
                "PROWLER_INCLUDE_LOCAL_OUTPUT=false\n\n"
                "# Local CLI alternative (already installed if the CLI status above says Available)\n"
                "prowler --version\n"
                "prowler azure --sp-env-auth --subscription-ids <subscription-id> \\\n"
                "  --output-formats json-ocsf csv \\\n"
                "  --output-directory data/prowler-output \\\n"
                "  --output-filename controllens-azure-security\n\n"
                "# AWS uses the standard AWS credential environment variables\n"
                "docker compose --profile live-security up prowler-aws-runner\n\n"
                "# Then ingest the generated output\n"
                "python cli.py sync-security --no-include-github-artifacts",
                language="bash",
            )
        if st.button("Refresh Prowler findings", key="refresh-prowler-findings"):
            with st.spinner("Collecting Prowler findings..."):
                summary = refresh_prowler_findings(generate_evidence=False)
            if summary.warnings:
                st.warning("\n".join(summary.warnings[:4]))
            st.success(f"Prowler refresh completed. Ingested {summary.source_counts.get('Prowler', 0)} finding(s).")
            st.rerun()


def _has_output(directory: Path) -> bool:
    if not directory.exists():
        return False
    return any(directory.rglob("*.json")) or any(directory.rglob("*.csv"))


def _has_provider_output(directory: Path, cloud: str) -> bool:
    if not directory.exists():
        return False
    tokens = {
        "Azure": ("azure",),
        "AWS": ("aws",),
        "Google Cloud": ("gcp", "google"),
    }[cloud]
    for path in directory.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".json", ".csv"}:
            continue
        if "compliance" in {part.lower() for part in path.parts}:
            continue
        name = path.name.lower()
        if any(token in name for token in tokens):
            return True
    return False


def _render_findings_table(items: List[NormalizedFinding], empty_message: str) -> None:
    if not items:
        st.info(empty_message)
        return
    rows = [
        {
            "Finding": item.finding_id,
            "Title": item.title,
            "Cloud": finding_cloud_label(item),
            "Service": item.service,
            "Resource": item.resource_name,
            "Severity": item.severity,
            "Risk score": item.risk_score,
            "Status": item.status,
            "Controls": ", ".join(item.control_ids) or "—",
        }
        for item in items
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
