"""Offline access to a pinned official ATLAS catalog, separate from local mappings.

Catalog presence establishes reference data, not assessment or protection of an
inventory asset. No cloud, model or inventory operations occur in this module.
"""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any

PINNED_RELEASE = "2026.09"
CATALOG_ROOT = Path(__file__).resolve().parent.parent / "catalogs" / "atlas"
PROVENANCE_SCHEMA = "control-tower-atlas-bundle/v1"


class AtlasCatalogError(ValueError):
    """The catalog is incomplete, inconsistent or differs from its recorded digest."""


def validate_atlas_payload(payload: Any, *, expected_release: str | None = None) -> None:
    """Check the v6 objects and graph used here; not a replacement for MITRE's schema."""
    def require(condition: bool, message: str) -> None:
        if not condition:
            raise AtlasCatalogError(message)

    require(isinstance(payload, dict), "ATLAS catalog must be an object")
    require(str(payload.get("format-version", "")).startswith("6."), "Only ATLAS format v6 is supported")
    objects: dict[str, str] = {}
    for section, object_type, identifier in (
        ("collection", "collection", "ATLAS-collection"),
        ("matrix", "matrix", "ATLAS-matrix"),
    ):
        item = payload.get(section)
        require(isinstance(item, dict), f"Missing {section}")
        require(item.get("id") == identifier and item.get("object-type") == object_type,
                f"Invalid {section} identity")
        objects[identifier] = object_type
    release = payload["collection"].get("version")
    require(isinstance(release, str) and bool(re.fullmatch(r"20\d{2}\.\d{2}(?:\.\d+)?", release)),
            "Invalid content release")
    require(expected_release is None or release == expected_release, "Content release does not match requested release")

    for section, object_type, pattern in (
        ("tactics", "tactic", r"AML\.TA\d{4}"),
        ("techniques", "technique", r"AML\.T\d{4}(?:\.\d{3})?"),
        ("mitigations", "mitigation", r"AML\.M\d{4}"),
        ("case-studies", "case-study", r"AML\.CS\d{4}"),
    ):
        items = payload.get(section)
        require(isinstance(items, dict) and bool(items), f"Missing or empty {section}")
        for identifier, item in items.items():
            require(isinstance(identifier, str) and bool(re.fullmatch(pattern, identifier)),
                    f"Invalid {object_type} ID: {identifier}")
            require(isinstance(item, dict), f"Invalid object: {identifier}")
            require(item.get("id") == identifier and item.get("object-type") == object_type,
                    f"Object identity mismatch: {identifier}")
            require(isinstance(item.get("name"), str) and bool(item["name"].strip()),
                    f"Missing name: {identifier}")
            require(identifier not in objects, f"Duplicate ID: {identifier}")
            objects[identifier] = object_type

    allowed = {
        "sequences": ("matrix", "tactic"),
        "achieves": ("technique", "tactic"),
        "specializes": ("technique", "technique"),
        "mitigates": ("mitigation", "technique"),
        "employs": ("case-study", "technique"),
    }
    relationships = payload.get("relationships")
    require(isinstance(relationships, dict), "Missing relationships")
    parents: dict[str, str] = {}
    positioned: dict[str, int] = {}
    achieved: set[str] = set()
    for source, groups in relationships.items():
        require(source in objects and isinstance(groups, dict), f"Unknown relationship source: {source}")
        for kind, edges in groups.items():
            require(kind in allowed, f"Unsupported relationship type: {kind}")
            require(isinstance(edges, list), f"Invalid relationship list: {source}/{kind}")
            for edge in edges:
                require(isinstance(edge, dict), f"Invalid relationship: {source}/{kind}")
                target = edge.get("target")
                require(edge.get("source") == source and edge.get("relationship-type") == kind,
                        f"Relationship identity mismatch: {source}/{kind}")
                require(isinstance(target, str) and target in objects, f"Unknown relationship target: {target}")
                require((objects[source], objects[target]) == allowed[kind],
                        f"Invalid relationship endpoints: {source}/{kind}/{target}")
                if "tactic" in edge:
                    require(edge["tactic"] in payload["tactics"], f"Unknown tactic: {edge['tactic']}")
                if kind == "achieves":
                    achieved.add(source)
                elif kind == "specializes":
                    require(source.rsplit(".", 1)[0] == target and source not in parents,
                            f"Invalid sub-technique parent: {source}")
                    parents[source] = target
                elif kind == "sequences":
                    position = edge.get("position")
                    require(type(position) is int and position > 0 and target not in positioned,
                            f"Invalid tactic position: {target}")
                    positioned[target] = position
    require(achieved == set(payload["techniques"]), "Every technique must have a tactic relationship")
    subtechniques = {key for key in payload["techniques"] if key.count(".") == 2}
    require(set(parents) == subtechniques, "Every sub-technique must have exactly one parent")
    require(set(positioned) == set(payload["tactics"]), "Matrix must sequence every tactic")
    require(set(positioned.values()) == set(range(1, len(positioned) + 1)), "Tactic positions must be unique and contiguous")


class AtlasCatalog:
    """Read-only queries returning copies of official objects and relationships."""

    def __init__(self, payload: dict[str, Any]) -> None:
        validate_atlas_payload(payload)
        self._data = deepcopy(payload)
        self.release = payload["collection"]["version"]
        self.format_version = payload["format-version"]
        self._edges = [edge for groups in self._data["relationships"].values()
                       for edges in groups.values() for edge in edges]

    @property
    def counts(self) -> dict[str, int]:
        techniques = self._data["techniques"]
        subtechniques = sum(identifier.count(".") == 2 for identifier in techniques)
        return {
            "tactics": len(self._data["tactics"]),
            "techniques": len(techniques),
            "parent_techniques": len(techniques) - subtechniques,
            "subtechniques": subtechniques,
            "mitigations": len(self._data["mitigations"]),
            "case_studies": len(self._data["case-studies"]),
            "relationships": len(self._edges),
        }

    def tactics(self) -> list[dict[str, Any]]:
        sequence = sorted(self._data["relationships"]["ATLAS-matrix"]["sequences"],
                          key=lambda edge: edge["position"])
        return [deepcopy(self._data["tactics"][edge["target"]]) for edge in sequence]

    def technique(self, technique_id: str) -> dict[str, Any]:
        """Reject unknown/local IDs instead of silently treating them as official."""
        try:
            return deepcopy(self._data["techniques"][technique_id])
        except KeyError as exc:
            raise AtlasCatalogError(f"Unknown ATLAS technique in {self.release}: {technique_id}") from exc

    def tactics_for_technique(self, technique_id: str) -> list[dict[str, Any]]:
        self.technique(technique_id)
        targets = {edge["target"] for edge in self._data["relationships"][technique_id]["achieves"]}
        return [tactic for tactic in self.tactics() if tactic["id"] in targets]

    def techniques_for_tactic(self, tactic_id: str) -> list[dict[str, Any]]:
        if tactic_id not in self._data["tactics"]:
            raise AtlasCatalogError(f"Unknown ATLAS tactic: {tactic_id}")
        identifiers = {edge["source"] for edge in self._edges
                       if edge["relationship-type"] == "achieves" and edge["target"] == tactic_id}
        return [self.technique(identifier) for identifier in sorted(identifiers)]

    def parent_for_technique(self, technique_id: str) -> dict[str, Any] | None:
        self.technique(technique_id)
        edges = self._data["relationships"][technique_id].get("specializes", [])
        return self.technique(edges[0]["target"]) if edges else None

    def mitigations_for_technique(self, technique_id: str) -> list[dict[str, Any]]:
        """Official exact-technique relationships, not deployed Tower controls."""
        self.technique(technique_id)
        identifiers = {edge["source"] for edge in self._edges
                       if edge["relationship-type"] == "mitigates" and edge["target"] == technique_id}
        return [deepcopy(self._data["mitigations"][identifier]) for identifier in sorted(identifiers)]

    def technique_rows(self) -> list[dict[str, Any]]:
        """All techniques for a catalog browser; deliberately contains no coverage status."""
        rows = []
        for identifier in sorted(self._data["techniques"]):
            item = self.technique(identifier)
            tactics = self.tactics_for_technique(identifier)
            parent = self.parent_for_technique(identifier)
            rows.append({
                "technique_id": identifier,
                "name": item["name"],
                "parent_id": parent["id"] if parent else None,
                "tactic_ids": [tactic["id"] for tactic in tactics],
                "tactics": [tactic["name"] for tactic in tactics],
                "platforms": item.get("platforms", []),
                "maturity": item.get("maturity"),
                "catalog_release": self.release,
                "source_url": f"https://atlas.mitre.org/techniques/{identifier}",
            })
        return rows


def load_atlas_catalog(bundle_dir: str | Path | None = None) -> AtlasCatalog:
    """Load local pinned data, checking both source and JSON against the bundle manifest.

    Digests detect changes against this local reference; they are not signatures.
    This function never downloads updates or changes mappings in stored findings.
    """
    folder = Path(bundle_dir) if bundle_dir is not None else CATALOG_ROOT / PINNED_RELEASE
    try:
        metadata = json.loads((folder / "provenance.json").read_text(encoding="utf-8"))
        if metadata.get("schema") != PROVENANCE_SCHEMA:
            raise AtlasCatalogError("Unsupported ATLAS bundle schema")
        for name, field in (("source.yaml", "source_sha256"), ("atlas.json", "json_sha256")):
            if hashlib.sha256((folder / name).read_bytes()).hexdigest() != metadata.get(field):
                raise AtlasCatalogError(f"ATLAS digest mismatch: {name}")
        payload = json.loads((folder / "atlas.json").read_text(encoding="utf-8"))
        expected = PINNED_RELEASE if bundle_dir is None else metadata.get("release")
        if not isinstance(expected, str) or metadata.get("release") != expected:
            raise AtlasCatalogError("ATLAS bundle release mismatch")
        validate_atlas_payload(payload, expected_release=expected)
        if payload["format-version"] != metadata.get("format_version"):
            raise AtlasCatalogError("ATLAS bundle format version mismatch")
        return AtlasCatalog(payload)
    except (OSError, json.JSONDecodeError) as exc:
        raise AtlasCatalogError(f"Cannot read ATLAS bundle at {folder}: {exc}") from exc


if __name__ == "__main__":
    catalog = load_atlas_catalog()
    print(json.dumps({"release": catalog.release, "format_version": catalog.format_version,
                      **catalog.counts}, indent=2))
