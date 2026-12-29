from __future__ import annotations

import json
import os
from types import SimpleNamespace

from scanners.prowler_adapter import parse_prowler_api_payload, parse_prowler_file
from scanners.azure_security_sync import AzureSecuritySyncAdapter


def test_parse_native_prowler_ocsf_output(tmp_path):
    prowler_output = [
        {
            "status": "FAIL",
            "time": "2026-06-05T12:00:00Z",
            "severity": {"label": "high"},
            "finding_info": {
                "uid": "prowler-azure-storage-public",
                "title": "Storage account allows public blob access",
                "description": "The storage account permits anonymous blob access over the internet.",
            },
            "resources": [
                {
                    "uid": "/subscriptions/sub-1/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/publicdata001",
                    "name": "publicdata001",
                    "type": "Microsoft.Storage/storageAccounts",
                }
            ],
            "cloud": {
                "provider": "azure",
                "account": {"uid": "sub-1"},
            },
            "remediation": {
                "desc": "Disable public blob access and restrict public network access.",
                "references": ["https://learn.microsoft.com/example"],
            },
            "compliance": {"ISO 27001": ["A.8.20"], "CIS": ["3.3"]},
        }
    ]
    output_path = tmp_path / "prowler-output.json"
    output_path.write_text(json.dumps(prowler_output), encoding="utf-8")

    findings = parse_prowler_file(output_path)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_tool == "Prowler"
    assert finding.severity == "High"
    assert finding.provider == "Azure"
    assert finding.resource_name == "publicdata001"
    assert finding.internet_exposure is True
    assert "ISO 27001" in finding.compliance_frameworks


def test_parse_concatenated_native_prowler_ocsf_runs(tmp_path):
    first_run = [
        {
            "status": "FAIL",
            "severity": "high",
            "finding_info": {"uid": "run-1", "title": "First failing check"},
            "resources": [{"uid": "/subscriptions/sub-1/resource-1", "name": "resource-1"}],
            "cloud": {"provider": "azure", "account": {"uid": "sub-1"}},
        }
    ]
    second_run = [
        {
            "status": "FAIL",
            "severity": "medium",
            "finding_info": {"uid": "run-2", "title": "Second failing check"},
            "resources": [{"uid": "/subscriptions/sub-1/resource-2", "name": "resource-2"}],
            "cloud": {"provider": "azure", "account": {"uid": "sub-1"}},
        }
    ]
    output_path = tmp_path / "prowler-output.ocsf.json"
    output_path.write_text(json.dumps(first_run) + json.dumps(second_run), encoding="utf-8")

    findings = parse_prowler_file(output_path)

    assert [finding.title for finding in findings] == ["First failing check", "Second failing check"]

    # Prowler can also append the next array without its opening bracket,
    # resulting in ``][{...}]`` rather than two independently valid arrays.
    output_path.write_text(json.dumps(first_run) + json.dumps(second_run)[1:], encoding="utf-8")
    findings = parse_prowler_file(output_path)
    assert [finding.title for finding in findings] == ["First failing check", "Second failing check"]


def test_parse_semicolon_delimited_native_prowler_csv(tmp_path):
    output_path = tmp_path / "prowler-output.csv"
    output_path.write_text(
        "STATUS;CHECK_ID;CHECK_TITLE;SEVERITY;RESOURCE_UID;RESOURCE_NAME;SERVICE_NAME;PROVIDER\n"
        "FAIL;storage_public;Storage is public;high;/subscriptions/sub-1/storage/demo;demo;storage;azure\n"
        "PASS;storage_tls;Storage uses TLS;low;/subscriptions/sub-1/storage/demo;demo;storage;azure\n",
        encoding="utf-8",
    )

    findings = parse_prowler_file(output_path)

    assert len(findings) == 1
    assert findings[0].title == "Storage is public"
    assert findings[0].severity == "High"


def test_collects_latest_report_for_each_cloud_provider(tmp_path):
    def record(uid, provider, title):
        return {
            "status_code": "FAIL",
            "status": "New",
            "severity": "high",
            "finding_info": {"uid": uid, "title": title},
            "resources": [{"uid": f"resource/{uid}", "name": uid}],
            "cloud": {"provider": provider, "account": {"uid": "account-1"}},
        }

    old_azure = tmp_path / "controllens-azure-security-old.ocsf.json"
    new_azure = tmp_path / "controllens-azure-security-new.ocsf.json"
    aws = tmp_path / "controllens-aws-security-new.ocsf.json"
    old_azure.write_text(json.dumps([record("azure-old", "azure", "Old Azure finding")]), encoding="utf-8")
    new_azure.write_text(json.dumps([record("azure-new", "azure", "New Azure finding")]), encoding="utf-8")
    aws.write_text(json.dumps([record("aws-new", "aws", "New AWS finding")]), encoding="utf-8")
    os.utime(old_azure, (1, 1))
    os.utime(new_azure, (3, 3))
    os.utime(aws, (2, 2))

    adapter = AzureSecuritySyncAdapter()
    adapter.settings = SimpleNamespace(
        prowler_api_key="",
        enable_local_prowler_execution=False,
        prowler_output_dir=tmp_path,
        prowler_output_filename_prefix="controllens-azure-security",
    )

    result = adapter._collect_prowler_findings()

    assert {finding.provider for finding in result.findings} == {"Azure", "AWS"}
    assert {finding.title for finding in result.findings} == {"New Azure finding", "New AWS finding"}


def test_parse_prowler_app_json_api_payload():
    payload = {
        "data": [
            {
                "type": "findings",
                "id": "finding-1",
                "attributes": {
                    "uid": "azure-storage-public",
                    "status": "FAIL",
                    "status_extended": "Public access is enabled.",
                    "severity": "high",
                    "check_id": "storage_blob_public_access",
                    "check_metadata": {
                        "check_title": "Storage account allows public blob access",
                        "remediation": {"text": "Disable anonymous blob access."},
                        "compliance": {"ISO 27001": ["A.8.20"]},
                    },
                    "updated_at": "2026-08-18T10:00:00Z",
                },
                "relationships": {
                    "resources": {"data": [{"type": "resources", "id": "resource-1"}]}
                },
            }
        ],
        "included": [
            {
                "type": "resources",
                "id": "resource-1",
                "attributes": {
                    "uid": "/subscriptions/sub-1/storage/publicdata",
                    "name": "publicdata",
                    "type": "Microsoft.Storage/storageAccounts",
                    "provider": "Azure",
                },
            }
        ],
    }

    findings = parse_prowler_api_payload(payload)

    assert len(findings) == 1
    assert findings[0].source_tool == "Prowler"
    assert findings[0].resource_name == "publicdata"
    assert findings[0].severity == "High"
    assert findings[0].remediation == "Disable anonymous blob access."
    assert findings[0].control_ids == ["A.8.20"]
