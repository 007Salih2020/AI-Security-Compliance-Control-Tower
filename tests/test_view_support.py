from __future__ import annotations

import io
import zipfile

from app.database import get_db
from app.services import run_demo
from dashboard.view_support import (
    available_cloud_options,
    available_subscription_options,
    build_reports_archive,
    filter_models,
    filter_reports,
    model_cloud_label,
    model_subscription_label,
)


def test_model_filters_support_cloud_and_subscription_scope() -> None:
    run_demo()
    demo_model = get_db().get_models()[0]
    aws_model = demo_model.model_copy(
        update={
            "model_inventory_id": "MODEL-AWS-001",
            "platform": "AWS Bedrock",
            "provider": "AWS Bedrock",
            "subscription_id": "aws-account-123456789012",
            "source": "bedrock_live",
        }
    )
    models = [demo_model, aws_model]

    filtered = filter_models(models, clouds=["AWS"])

    assert [model.model_inventory_id for model in filtered] == ["MODEL-AWS-001"]
    assert model_cloud_label(filtered[0]) == "AWS"

    subscription_filtered = filter_models(
        models,
        subscriptions=[model_subscription_label(demo_model)],
    )
    assert all(model_subscription_label(model) == model_subscription_label(demo_model) for model in subscription_filtered)


def test_subscription_options_follow_cloud_and_include_configured_azure(monkeypatch) -> None:
    run_demo()
    demo_model = get_db().get_models()[0]
    aws_model = demo_model.model_copy(
        update={
            "model_inventory_id": "MODEL-AWS-OPTIONS",
            "platform": "AWS Bedrock",
            "provider": "AWS Bedrock",
            "subscription_id": "aws-account-options",
            "source": "bedrock_live",
        }
    )
    models = [demo_model, aws_model]

    azure_options = available_subscription_options(
        models,
        clouds=["Azure"],
        configured_azure_subscription_ids=["configured-azure-sub"],
    )
    aws_options = available_subscription_options(
        models,
        clouds=["AWS"],
        configured_azure_subscription_ids=["configured-azure-sub"],
    )

    assert model_subscription_label(demo_model) in azure_options
    assert "configured-azure-sub" in azure_options
    assert "aws-account-options" not in azure_options
    assert aws_options == ["aws-account-options"]
    assert "Azure" in available_cloud_options(
        [], configured_azure_subscription_ids=["configured-azure-sub"]
    )


def test_scope_options_include_clouds_found_only_by_prowler() -> None:
    run_demo()
    aws_finding = get_db().get_findings()[0].model_copy(
        update={
            "provider": "AWS",
            "source_tool": "Prowler",
            "resource_id": "arn:aws:s3:eu-west-1:123456789012:bucket/example",
        }
    )

    assert "AWS" in available_cloud_options([], findings=[aws_finding])
    assert available_subscription_options([], findings=[aws_finding], clouds=["AWS"]) == ["123456789012"]


def test_report_archive_contains_manifest_and_report_files() -> None:
    run_demo()
    reports = get_db().get_reports()

    archive_bytes = build_reports_archive(reports)

    with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
        names = set(archive.namelist())

    assert "manifest.json" in names
    assert any(name.endswith(".md") for name in names)
    assert any(name.endswith(".json") for name in names)


def test_report_filter_keeps_only_selected_targets() -> None:
    run_demo()
    db = get_db()
    reports = db.get_reports()
    models = db.get_models()
    findings = db.get_findings()

    filtered = filter_reports(
        reports,
        model_ids=[models[0].model_inventory_id],
        finding_ids=[findings[0].finding_id],
    )

    assert all(
        report.target_type == "executive_summary"
        or (report.target_type == "model" and report.target_id == models[0].model_inventory_id)
        or (report.target_type == "finding" and report.target_id == findings[0].finding_id)
        for report in filtered
    )
