# Bringing the complete official ATLAS catalog into Control Tower

25 October 2026.

**You do not need to author an ATLAS JSON file.** MITRE publishes structured ATLAS data and already defines the relationships between tactics, techniques, sub-techniques and mitigations. We can convert that distribution to JSON without inventing those relationships. [Official MITRE distribution](https://github.com/mitre-atlas/atlas-data).

## 1. What is now available in this project

The reference-data foundation has been added. Existing findings, local mapping rules, ATT&CK data, dashboards and application state have not been changed by this addition.

| File | Purpose |
|---|---|
| [atlas.json](../catalogs/atlas/2026.09/atlas.json) | Complete official ATLAS release serialized to JSON. This is the missing catalog file. |
| [source.yaml](../catalogs/atlas/2026.09/source.yaml) | Original MITRE distribution, preserved byte for byte. |
| [provenance.json](../catalogs/atlas/2026.09/provenance.json) | Release, format version, source URLs, SHA-256 digests and counts. |
| [upstream manifest](../catalogs/atlas/2026.09/upstream-manifest.yaml) | The manifest used to select the release and format. |
| [LICENSE](../catalogs/atlas/2026.09/LICENSE) | MITRE's copyright and Apache 2.0 notice. |
| [risk/atlas_catalog.py](../risk/atlas_catalog.py) | Offline loader, graph checks, ID lookup, tactic grouping, parent lookup and mitigation lookup. |
| [scripts/import_atlas_catalog.py](../scripts/import_atlas_catalog.py) | Repeatable conversion from downloaded official source files to a new versioned bundle. |
| [tests/test_atlas_catalog.py](../tests/test_atlas_catalog.py) | Tests for completeness, relationships, namespaces, file changes, release validation and reproducible offline import. |

The release selected from MITRE's current manifest is **2026.09**, dated **15 September 2026**, using format **6.0.0**. Its local snapshot contains:

- **16 tactics**;
- **120 parent techniques + 88 sub-techniques = 208 technique objects**;
- **40 mitigations**;
- **73 case studies**;
- **1,355 relationships**.

These are counts of this pinned release, not permanent framework totals. [MITRE release manifest](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml).

## 2. Tactic-to-technique mapping is already supplied by MITRE

The JSON retains the upstream structure:

```text
collection             → identity and content release
matrix                 → the ATLAS matrix
tactics                → AML.TA… objects
techniques             → AML.T… technique and sub-technique objects
mitigations            → AML.M… objects
case-studies           → case-study objects
relationships
  sequences            → matrix → tactics in official display order
  achieves             → technique → tactic
  specializes          → sub-technique → parent technique
  mitigates            → mitigation → technique
  employs              → case study → technique
```

The loader follows these relationships; it does not infer tactics from keywords. It checks that IDs resolve, sub-techniques have the correct parent, every technique has a tactic relationship, and matrix ordering covers all tactics. It also checks the stored source and JSON bytes against their recorded digests. These are application checks, not the complete upstream MITRE schema validator.

All tactics in the bundled release are available:

| Official tactic ID | Tactic | Linked technique/sub-technique objects |
|---|---|---:|
| `AML.TA0002` | Reconnaissance | 18 |
| `AML.TA0003` | Resource Development | 29 |
| `AML.TA0001` | AI Attack Adaptation | 25 |
| `AML.TA0004` | Initial Access | 18 |
| `AML.TA0000` | AI Model Access | 4 |
| `AML.TA0005` | Execution | 13 |
| `AML.TA0006` | Persistence | 20 |
| `AML.TA0012` | Privilege Escalation | 4 |
| `AML.TA0007` | Defense Evasion | 19 |
| `AML.TA0013` | Credential Access | 7 |
| `AML.TA0008` | Discovery | 17 |
| `AML.TA0015` | Lateral Movement | 9 |
| `AML.TA0009` | Collection | 8 |
| `AML.TA0014` | Command and Control | 5 |
| `AML.TA0010` | Exfiltration | 9 |
| `AML.TA0011` | Impact | 20 |

Some techniques achieve more than one tactic, so these row counts should not be summed to obtain the unique technique count. Count stable technique IDs instead.

## 3. Load it in Control Tower

The default loader reads only the local pinned bundle; it makes no network requests and does not load the ATT&CK JSON.

```python
from risk.atlas_catalog import load_atlas_catalog

catalog = load_atlas_catalog()
print(catalog.release)                      # 2026.09
print(catalog.counts["techniques"])          # 208, including sub-techniques

all_tactics = catalog.tactics()             # official matrix order
all_rows = catalog.technique_rows()         # every technique; no assessment status
execution = catalog.techniques_for_tactic("AML.TA0005")

technique = catalog.technique("AML.T0051.001")
parent = catalog.parent_for_technique("AML.T0051.001")
tactics = catalog.tactics_for_technique("AML.T0051.001")
mitigations = catalog.mitigations_for_technique("AML.T0051.001")
```

The example resolves indirect prompt injection, its parent `AML.T0051`, its Execution tactic, and the exact mitigation relationships published in this release. Mitigation lookup provides reference guidance; it does not claim those mitigations are implemented in the Tower or a connected application.

For a quick offline check:

```bash
.venv/bin/python -m risk.atlas_catalog
```

`ATLAS-PI`, `T-AI-001` and ATT&CK IDs such as `T1059` are deliberately rejected by the official ATLAS technique lookup. Their existing local/ATT&CK paths remain available separately.

## 4. What still needs mapping: your evidence and your controls

There are three different relationships:

| Relationship | Where it comes from | Current status |
|---|---|---|
| Official tactic ↔ technique ↔ sub-technique | MITRE's catalog | Available locally through the new loader. |
| Your scenario/finding ↔ official technique | Evidence-supported classification, with a retained rule or reviewer decision | Needs the next application integration; importing the catalog does not classify existing findings. |
| Your applicable control ↔ scenario ↔ execution/test evidence | Your security design, deployed enforcement point and verification | Needs explicit control assessments and operational integration. MITRE mitigation guidance can inform the design. |

For a RAG example, a known test that places hostile instructions in retrieved content can justify reviewing `AML.T0051.001`. A generic `prompt_injection` category does not establish whether the input was direct or indirect. Preserve the broad local category until enough evidence supports a precise mapping.

Once the scenario is classified, associate the actual control: for example, authorization on a sensitive export tool. Record the tested deployment/configuration, owner, control implementation, test result and execution reference. Logging may support investigation without preventing the export; a control's purpose must be explicit.

**All catalog techniques should be browsable. They should not all be automatically marked applicable, tested or controlled.** Applicability depends on the system: predictive models, RAG services, coding agents and training pipelines have different threat profiles.

## 5. Concrete application integration steps

These changes are proposed next steps. The new catalog loader is functional, but the existing dashboard and report ingestion have not yet been wired to official technique assessments.

1. **Add a reference catalog view.** Use `technique_rows()` and `tactics()` under **AI Threats — ATLAS**. Display release, official ID, parent, platforms, maturity and references. Keep catalog counts separate from deployment coverage. Add search and platform/tactic filters without deleting records from the underlying complete catalog.
2. **Extend the mapping schema.** The current `MitreMapping.framework` accepts only ATT&CK and ATLAS-aligned labels. Add a distinct official ATLAS identity and require catalog release, technique ID, evidence reference and classification provenance for official mappings. Preserve old records and their local IDs.
3. **Extend report ingestion.** Accept explicitly identified, validated ATLAS mappings from reviewed test cases or analysts. Validate IDs against the named release and establish the target deployment. Treat classification as a separate judgment from the reported test outcome. Keep automatic broad-category mappings as local candidates.
4. **Add applicability and assessment records.** Track whether a technique/scenario is applicable to the selected AI deployment and whether it has adequate current evidence. Use separate mapping, testing and control-verification states. Missing evidence must not turn into a pass.
5. **Connect controls and operations.** Store owner, enforcement location, test/run, configuration, evidence expiry and case/exception references. Review closure against fresh evidence.
6. **Apply the agreed separation.** ATLAS remains the primary AI threat view. ATT&CK context gets a separate view and namespace, limited to confirmed AI infrastructure relationships. Do not join them into one coverage percentage.

See the [README's framework boundaries](../README.md#framework-data-and-limitations) for the distinction between the reference loader and current dashboard mappings.

## 6. Keep the catalog current without silently changing evidence

The loader pins `PINNED_RELEASE` in `risk/atlas_catalog.py`. Runtime startup does not download “latest” or replace the current bundle.

For an update, first inspect the [official manifest](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml), choose a supported release and download these public files into a new staging directory:

- the manifest itself as `manifest.yaml`;
- the selected v6 distribution as `ATLAS-<release>.yaml`;
- MITRE's upstream `LICENSE` notice.

For example, the currently selected distribution is [ATLAS-2026.09.yaml](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.09.yaml). Use a source directory containing the original downloaded files, then run:

```bash
.venv/bin/python scripts/import_atlas_catalog.py \
  --release 2026.09 \
  --source-dir /path/to/downloaded-atlas-files
```

The 2026.09 bundle already exists here, so that example will correctly refuse to overwrite it. Use the actual new release number when updating, or `--output-root /tmp/atlas-review` for a separate reproducibility check.

The importer checks the manifest/release/format and graph, retains the original YAML and license, writes JSON and provenance to a staging folder, and publishes a new version directory only after successful validation. Review object/relationship changes and test affected application mappings before changing the default pin. Retain older bundles for evidence that references older releases.

The recorded hashes detect changes against the retained local reference. They are not cryptographic signatures from MITRE; source URLs and release records must also remain reviewable.

## 7. Validation completed

**13 tests passed** for this addition. They cover complete source-to-JSON preservation, all technique-to-tactic links, parent and mitigation relationships, local/ATT&CK ID rejection, modified-file detection, release and identity mismatches, missing/dangling graph links, reproducible offline import and refusal to overwrite an existing release.

The complete JSON and loader solve the missing-reference-data problem. They do not yet change the application's displayed mappings or establish that a technique has been prevented.
