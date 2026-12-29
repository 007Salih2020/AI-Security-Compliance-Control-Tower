from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import shutil
import socket

import pytest
import yaml

from risk.atlas_catalog import (
    CATALOG_ROOT,
    PINNED_RELEASE,
    AtlasCatalogError,
    load_atlas_catalog,
    validate_atlas_payload,
)
from scripts.import_atlas_catalog import import_release

BUNDLE = CATALOG_ROOT / PINNED_RELEASE


@pytest.fixture
def payload():
    return json.loads((BUNDLE / "atlas.json").read_text())


def test_full_catalog_preserves_upstream_objects_and_counts(payload):
    source = yaml.safe_load((BUNDLE / "source.yaml").read_text())
    assert payload == source
    catalog = load_atlas_catalog()
    assert catalog.release == "2026.09"
    assert catalog.counts == {
        "tactics": 16, "techniques": 208, "parent_techniques": 120,
        "subtechniques": 88, "mitigations": 40, "case_studies": 73,
        "relationships": 1355,
    }


def test_all_techniques_are_reachable_through_official_tactic_relationships(payload):
    catalog = load_atlas_catalog()
    tactics = catalog.tactics()
    assert tactics[0]["id"] == "AML.TA0002"
    reached = {item["id"] for tactic in tactics for item in catalog.techniques_for_tactic(tactic["id"])}
    assert reached == set(payload["techniques"])
    rows = catalog.technique_rows()
    assert len(rows) == len(reached)
    assert all(row["tactic_ids"] and row["catalog_release"] == PINNED_RELEASE for row in rows)
    assert all("coverage" not in row and "control_status" not in row for row in rows)


def test_indirect_injection_retains_parent_tactic_and_mitigation_relationships(payload):
    catalog = load_atlas_catalog()
    identifier = "AML.T0051.001"
    assert catalog.technique(identifier)["name"] == "Indirect"
    assert catalog.parent_for_technique(identifier)["id"] == "AML.T0051"
    assert catalog.parent_for_technique("AML.T0051") is None
    assert [item["id"] for item in catalog.tactics_for_technique(identifier)] == ["AML.TA0005"]
    expected = {source for source, groups in payload["relationships"].items()
                for edge in groups.get("mitigates", []) if edge["target"] == identifier}
    assert expected
    assert {item["id"] for item in catalog.mitigations_for_technique(identifier)} == expected
    item = catalog.technique(identifier)
    item["name"] = "Modified caller copy"
    assert catalog.technique(identifier)["name"] == "Indirect"


@pytest.mark.parametrize("identifier", ["ATLAS-PI", "T-AI-001", "T1059", "AML.T9999"])
def test_local_attack_and_unknown_ids_are_not_official_atlas_techniques(identifier):
    with pytest.raises(AtlasCatalogError, match="Unknown ATLAS technique"):
        load_atlas_catalog().technique(identifier)


@pytest.mark.parametrize("filename", ["atlas.json", "source.yaml"])
def test_changed_bundle_file_is_rejected(tmp_path, filename):
    bundle = tmp_path / "bundle"
    shutil.copytree(BUNDLE, bundle)
    with (bundle / filename).open("ab") as handle:
        handle.write(b"\n")
    with pytest.raises(AtlasCatalogError, match="digest mismatch"):
        load_atlas_catalog(bundle)


def test_content_release_and_object_identity_are_validated(payload):
    with pytest.raises(AtlasCatalogError, match="requested release"):
        validate_atlas_payload(payload, expected_release="2026.08")
    payload["techniques"]["AML.T0051"]["id"] = "T1059"
    with pytest.raises(AtlasCatalogError, match="identity mismatch"):
        validate_atlas_payload(payload)


def test_dangling_edges_missing_tactics_and_wrong_parents_are_rejected(payload):
    dangling = deepcopy(payload)
    dangling["relationships"]["AML.T0051"]["achieves"][0]["target"] = "AML.TA9999"
    with pytest.raises(AtlasCatalogError, match="Unknown relationship target"):
        validate_atlas_payload(dangling)
    missing = deepcopy(payload)
    missing["relationships"]["AML.T0051"].pop("achieves")
    with pytest.raises(AtlasCatalogError, match="Every technique must have a tactic"):
        validate_atlas_payload(missing)
    payload["relationships"]["AML.T0051.001"]["specializes"][0]["target"] = "AML.T0000"
    with pytest.raises(AtlasCatalogError, match="Invalid sub-technique parent"):
        validate_atlas_payload(payload)


def test_import_is_offline_reproducible_and_does_not_overwrite_releases(tmp_path, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("Catalog import/loading must be offline")
    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    source = tmp_path / "source"
    source.mkdir()
    for existing, name in (("source.yaml", f"ATLAS-{PINNED_RELEASE}.yaml"),
                           ("upstream-manifest.yaml", "manifest.yaml"), ("LICENSE", "LICENSE")):
        shutil.copyfile(BUNDLE / existing, source / name)
    destination = import_release(source, tmp_path / "catalogs", PINNED_RELEASE)
    assert (destination / "atlas.json").read_bytes() == (BUNDLE / "atlas.json").read_bytes()
    assert load_atlas_catalog(destination).release == PINNED_RELEASE
    with pytest.raises(FileExistsError, match="Refusing to replace"):
        import_release(source, tmp_path / "catalogs", PINNED_RELEASE)


def test_failed_import_does_not_publish_partial_bundle(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    for existing, name in (("source.yaml", f"ATLAS-{PINNED_RELEASE}.yaml"),
                           ("upstream-manifest.yaml", "manifest.yaml"), ("LICENSE", "LICENSE")):
        shutil.copyfile(BUNDLE / existing, source / name)
    manifest = yaml.safe_load((source / "manifest.yaml").read_text())
    manifest[0]["versions"][0]["format-version"] = "6.1.0"
    (source / "manifest.yaml").write_text(yaml.safe_dump(manifest))
    destination = tmp_path / "catalogs"
    with pytest.raises(ValueError, match="format versions disagree"):
        import_release(source, destination, PINNED_RELEASE)
    assert not destination.exists()
