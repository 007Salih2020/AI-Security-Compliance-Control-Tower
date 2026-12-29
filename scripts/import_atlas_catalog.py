"""Convert a downloaded official ATLAS release to a versioned offline JSON bundle.

Requires ATLAS-<release>.yaml, manifest.yaml and LICENSE in --source-dir.
No network requests, automatic activation or existing-bundle overwrites occur.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from risk.atlas_catalog import CATALOG_ROOT, PROVENANCE_SCHEMA, AtlasCatalog, validate_atlas_payload


def import_release(source_dir: Path, output_root: Path, release: str) -> Path:
    if not re.fullmatch(r"20\d{2}\.\d{2}(?:\.\d+)?", release):
        raise ValueError("Release must use MITRE's YYYY.MM[.N] format")
    destination = output_root / release
    if destination.exists():
        raise FileExistsError(f"Refusing to replace existing release: {destination}")
    manifest_bytes = (source_dir / "manifest.yaml").read_bytes()
    manifest = yaml.safe_load(manifest_bytes)
    if not isinstance(manifest, list):
        raise ValueError("Expected MITRE's release manifest list")
    releases = [entry for entry in manifest if str(entry.get("release")) == release]
    if len(releases) != 1:
        raise ValueError(f"Release {release} is not uniquely identified in the manifest")
    selected = releases[0]
    relative_path = f"v6/ATLAS-{release}.yaml"
    versions = [version for version in selected["versions"] if version["path"] == relative_path]
    if len(versions) != 1:
        raise ValueError(f"No unique v6 distribution for release {release}")
    source_bytes = (source_dir / f"ATLAS-{release}.yaml").read_bytes()
    payload = yaml.safe_load(source_bytes)
    validate_atlas_payload(payload, expected_release=release)
    if payload["format-version"] != versions[0]["format-version"]:
        raise ValueError("Manifest and content format versions disagree")
    license_bytes = (source_dir / "LICENSE").read_bytes()
    if not license_bytes.strip():
        raise ValueError("Upstream license must be retained")
    json_bytes = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    provenance = {
        "schema": PROVENANCE_SCHEMA,
        "release": release,
        "release_date": str(selected["release-date"]),
        "format_version": payload["format-version"],
        "source_url": f"https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/{relative_path}",
        "manifest_url": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml",
        "license_url": "https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE",
        "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "json_sha256": hashlib.sha256(json_bytes).hexdigest(),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "license_sha256": hashlib.sha256(license_bytes).hexdigest(),
        "counts": AtlasCatalog(payload).counts,
        "conversion": "yaml.safe_load followed by JSON serialization; all upstream fields retained",
    }
    output_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".atlas-import-", dir=output_root) as staging:
        bundle = Path(staging) / release
        bundle.mkdir()
        for name, content in (("source.yaml", source_bytes), ("atlas.json", json_bytes),
                              ("upstream-manifest.yaml", manifest_bytes), ("LICENSE", license_bytes)):
            (bundle / name).write_bytes(content)
        (bundle / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
        bundle.rename(destination)
    return destination


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, default=CATALOG_ROOT)
    args = parser.parse_args()
    destination = import_release(args.source_dir, args.output_root, args.release)
    print(f"Imported ATLAS {args.release}: {destination}")
    print("Activation is explicit: review the bundle and update PINNED_RELEASE when appropriate.")


if __name__ == "__main__":
    main()
