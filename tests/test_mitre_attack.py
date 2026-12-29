from app.database import get_db
from app.services import run_demo
from dashboard.mitre_attack import attack_names_for_finding, build_control_mitre_crosswalk_rows, build_model_mitre_rows


def test_security_findings_receive_expected_mitre_attack_mappings() -> None:
    run_demo()
    findings = {finding.finding_id: finding for finding in get_db().get_findings()}

    assert {mapping.mapping_id for mapping in findings["SBOM-001"].mitre_mappings} == {"T1195"}
    assert {mapping.mapping_id for mapping in findings["GITHUB-001"].mitre_mappings} == {"T1552"}
    assert "T1530" in {mapping.mapping_id for mapping in findings["AZURE-001"].mitre_mappings}
    assert "T1562" in {mapping.mapping_id for mapping in findings["AZURE-003"].mitre_mappings}
    assert "T1485" in {mapping.mapping_id for mapping in findings["AI-AGENT-001"].mitre_mappings}


def test_redteam_findings_receive_attack_and_atlas_aligned_mappings() -> None:
    run_demo()
    rows = [
        row
        for model in get_db().get_models()
        for row in build_model_mitre_rows(model)
    ]

    assert any(row["Framework"] == "MITRE ATLAS (aligned)" and row["Mapping ID"] == "ATLAS-PI" for row in rows)
    assert any(row["Framework"] == "MITRE ATLAS (aligned)" and row["Mapping ID"] == "ATLAS-JB" for row in rows)
    assert any(row["Framework"] == "MITRE ATT&CK" and row["Mapping ID"] == "T1020" for row in rows)
    assert any(row["Framework"] == "MITRE ATT&CK" and row["Mapping ID"] == "T1059" for row in rows)


def test_control_crosswalk_links_controls_to_attack_techniques() -> None:
    run_demo()
    rows = build_control_mitre_crosswalk_rows(get_db().get_findings())

    assert any(row["Control"] == "SI-2" and row["MITRE ATT&CK"] == "T1195" for row in rows)
    assert any(row["Control"] == "AU-2" and row["MITRE ATT&CK"] == "T1562" for row in rows)


def test_attack_names_for_finding_prefers_human_readable_technique_names() -> None:
    run_demo()
    finding = next(finding for finding in get_db().get_findings() if finding.finding_id == "AZURE-003")

    names = attack_names_for_finding(finding)

    assert "Impair Defenses" in names
    assert "T1562" not in names
