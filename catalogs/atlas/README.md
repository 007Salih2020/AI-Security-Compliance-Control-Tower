# Official ATLAS catalog bundles

This directory contains a local snapshot of MITRE's ATLAS reference data, kept
separate from `mitre_techniques.json` (ATT&CK) and the project's custom
`ai_mitre_techniques.json` / `ATLAS-*` patterns.

The currently pinned release is **2026.09**, format **6.0.0**. It contains 16
tactics, 120 parent techniques and 88 sub-techniques (208 technique objects),
40 mitigations, 73 case studies and 1,355 relationships.

Each release directory contains:

- `atlas.json`: the complete upstream v6 object graph serialized to JSON.
- `source.yaml`: the original downloaded YAML bytes.
- `provenance.json`: release, source URLs, file digests and computed counts.
- `upstream-manifest.yaml`: the downloaded MITRE release manifest.
- `LICENSE`: the upstream MITRE copyright and Apache 2.0 license notice.

The conversion retains all upstream fields, descriptions, references, objects
and relationships. It changes serialization only. Derived browser rows are
produced at runtime by `risk.atlas_catalog.AtlasCatalog.technique_rows()`.

Source: [MITRE ATLAS data](https://github.com/mitre-atlas/atlas-data),
[release manifest](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml).

The bundle is reference data, not a record of tests or deployed controls. Local
hashes detect differences against the retained reference; they do not provide a
MITRE signature or independently authenticate a replacement bundle.

Run from the repository root:

```bash
.venv/bin/python -m risk.atlas_catalog
```

See [integration and update instructions](../../docs/ATLAS_CATALOG_INTEGRATION.md).
