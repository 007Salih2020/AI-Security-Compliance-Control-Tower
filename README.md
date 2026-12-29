# AI Security & Compliance Control Tower

[![Security Compliance CI](https://github.com/007Salih2020/AI-Security-Compliance-Control-Tower/actions/workflows/security-compliance.yml/badge.svg)](https://github.com/007Salih2020/AI-Security-Compliance-Control-Tower/actions/workflows/security-compliance.yml)

A Python application that brings cloud security findings, AI model inventory, governance decisions, and evidence reports into one workspace for security and compliance teams.

**Run the demo without cloud credentials.** Connect Azure, AWS Bedrock, Prowler, or GitHub artifacts when you are ready to use your own data.

## What it does

| Capability | Current implementation |
| --- | --- |
| Security findings | Normalize Prowler JSON/CSV, SARIF, SBOM findings, and agent traces; synchronize Azure Policy and Activity Log signals. |
| AI / LLM inventory | Discover Azure AI/ML and AWS Bedrock resources; infer integrations from workspace manifests; track owners, approvals, logging, and model risk. |
| Compliance coverage | Map findings to YAML controls and show deterministic readiness assessments for ISO 27001, ISO 42001, HITRUST, NIST 800-53, NIST AI RMF, and EU AI Act review. |
| Threat mapping | Show MITRE ATT&CK mappings for security findings and local ATLAS-aligned mappings alongside imported AI red-team results and OWASP LLM Top 10 coverage. |
| Agent governance | Evaluate corporate, company, and customer policy layers with `allow`, `deny`, and `require_approval` decisions. |
| Evidence | Produce JSON and Markdown reports with timestamps, SHA-256 hashes, evaluation results, and executive summaries; download report bundles. |
| Supply chain risk | Parse CycloneDX SBOMs and architecture input into TraceShield threat, risk, and compliance views. |
| SOC 2 evidence | Explore curated demo evidence or upload a compatible evidence collector report. |

This is a working prototype with live adapters and reproducible sample workflows. Readiness scores and control mappings are decision support, not certification or proof of regulatory compliance. Red-team views consume results; the application does not run an attack-testing engine.

## Quick start

Use Python **3.11** for the tested runtime.

```bash
git clone https://github.com/007Salih2020/AI-Security-Compliance-Control-Tower.git
cd AI-Security-Compliance-Control-Tower
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python cli.py demo
python -m streamlit run ui.py --server.address 127.0.0.1 --server.port 8503
```

Open **http://localhost:8503**. On Windows, activate the environment with `.venv/Scripts/Activate.ps1` in PowerShell and copy the template with `Copy-Item .env.example .env`.

The demo creates `data/store.json` and reports under `reports/`. These runtime files are excluded from Git. **`demo`, `init-demo`, and the dashboard's “Rebuild Demo Evidence” action reset the configured store and reports.** Use a separate `DATA_STORE_PATH` and `REPORTS_DIR` when switching between a demo and collected data.

The existing `./start.sh` helper installs dependencies, clears caches, frees the selected port, and starts the dashboard (`./start.sh 8601` selects another port). The direct Streamlit command above lets you control those steps yourself.

## Dashboard

The sidebar exposes ten views:

| View | Purpose |
| --- | --- |
| Executive Overview | Findings, model risk, ownership gaps, and evidence summary. |
| Security Findings | Unified findings, detail panels, ATT&CK mappings, and a **Prowler Cloud Security** subtab. |
| Compliance Coverage | Control coverage, framework readiness, NIST AI RMF functions, and EU AI Act review. |
| AI / LLM Inventory | Browse models by cloud/account or platform; inspect ownership, governance, and red-team evidence. |
| Model Risk Registry | Compare model risk scores and recommended actions. |
| Red Team Posture | Imported test outcomes, OWASP LLM Top 10 signals, local ATLAS-aligned mappings, and coverage gaps. |
| Supply Chain Risk | SBOM components, STRIDE threats, risk estimates, and compliance mappings. |
| SOC 2 Evidence | Demo or uploaded engineering-control evidence and readiness. |
| Policy Control Center | Inspect policy layers and compare what-if decisions. |
| Evidence Reports | Browse and download finding/model evidence and report archives. |

Cloud and account filters scope inventory, findings, red-team posture, and evidence views. Supply-chain and SOC 2 pages use their own demo or uploaded inputs.

## Architecture

```mermaid
flowchart TD
    Sources[Samples, cloud APIs, Prowler, CI artifacts] --> Ingest[Ingestion and normalization]
    Inventory[Azure, Bedrock, workspace discovery] --> Registry[Model inventory and ownership]
    Ingest --> Services[Shared Python services]
    Registry --> Services
    Policies[Layered YAML policies] --> Services
    Services --> Risk[Risk scoring and control mapping]
    Risk --> Analysis[Local analysis or optional Azure OpenAI]
    Analysis --> Evaluation[Local evaluation checks]
    Evaluation --> Evidence[JSON and Markdown evidence]
    Services <--> Store[(Local JSON store)]
    Services --> API[FastAPI]
    Services --> CLI[Typer CLI]
    Services --> UI[Streamlit dashboard]
```

The dashboard and CLI call the shared services directly. FastAPI exposes the same service layer; a separate API process is optional for local dashboard use.

## CLI and API

```bash
# Seed and inspect sample data
python cli.py demo
python cli.py models list
python cli.py models risk

# Process a finding and generate evidence
python cli.py ingest --file samples/prowler_azure_findings.json
python cli.py analyze --finding-id AZURE-001
python cli.py evaluate --finding-id AZURE-001
python cli.py evidence --finding-id AZURE-001

# Workspace discovery infers configuration, not deployed resources
python cli.py discover-models --source local
python cli.py discover-models --source workspace

# Evaluate a policy and build an executive summary
python cli.py policy-check --action delete_resource --context '{"environment":"production"}'
python cli.py executive-summary

# Start the API in a separate terminal
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://localhost:8000/docs** for interactive API documentation, or check **http://localhost:8000/health**.

| Area | Endpoints |
| --- | --- |
| Findings | `GET /findings`, `GET /findings/{finding_id}`, `POST /ingest` |
| Analysis and evidence | `POST /analyze/{finding_id}`, `POST /evaluate/{finding_id}`, `POST /evidence/{finding_id}`, `GET /reports` |
| Inventory | `GET /models`, `POST /models/discover?source=local`, `GET /models/high-risk`, `GET /models/unknown-owners` |
| Model governance | `POST /models/{model_id}/owner`, `/risk`, `/evaluate`, `/evidence` |
| Red-team reports | `POST /redteam/ingest`, `POST /models/{model_id}/redteam`, `GET /models/{model_id}/redteam` |
| Policy and sync | `POST /policy/check`, `POST /sync/security/azure` |

Use `python cli.py --help` and each command's `--help` for options. Discovery sources include `local`, `workspace`, `azure`, `bedrock`, and `auto`. Automatic discovery can include sample fallback data; check the reported source and mode.

## Docker

After creating `.env` from the template:

```bash
docker compose up --build
```

The dashboard is available at **http://localhost:8503**, and the API at **http://localhost:8000/docs**. Compose mounts `data/` and `reports/` so state survives container replacement.

The optional Prowler runners use the `live-security` profile. See [configuration and integrations](docs/configuration.md) before running cloud scans. For an existing Azure App Service and Container Registry, see [deployment](docs/deployment.md).

## Configuration and integrations

Start with [.env.example](.env.example). Its credential fields are empty and live discovery is disabled. See [the configuration guide](docs/configuration.md) for Azure authentication, Bedrock discovery, Prowler output/API ingestion, GitHub artifacts, and account labels.

| Integration | Status |
| --- | --- |
| Azure AI inventory and security sync | Implemented; requires access to the configured subscriptions. |
| AWS Bedrock inventory | Implemented; requires AWS credentials and discovery configuration. |
| Prowler | Local output ingestion, optional CLI/container runners, and optional App API ingestion. |
| Azure OpenAI | Optional analysis provider; local fallback is available without credentials. |
| GitHub SARIF/SBOM artifacts | Local directory and authenticated artifact download support. |
| SOC 2 / Azure DevOps | Demo evidence and report upload; configuration fields do not enable a live Azure DevOps scanner. |
| Palantir | Export and connection-readiness prototype in `dashboard/palantir_view.py`; no live connector or sidebar page. |
| Braintrust / OpenEvals | Local heuristic wrappers; no hosted evaluation integration. |

## Framework data and limitations

- Finding-control catalogs live in `compliance/`; readiness rules and seed data live in `data/saco/`. These are selected project mappings, not complete licensed standards.
- The bundled official MITRE ATLAS **2026.09** reference contains 208 technique objects, including sub-techniques, with provenance and its upstream license. Verify it offline with `python -m risk.atlas_catalog`. See [ATLAS integration notes](docs/ATLAS_CATALOG_INTEGRATION.md).
- The official ATLAS loader is separate from the dashboard's local ATLAS-aligned mappings. Importing the reference catalog does not establish test coverage or deployed control effectiveness.
- Supply-chain vulnerability signals and risk estimates use deterministic project rules and seeded examples, rather than a live vulnerability feed. SOC 2 and some framework assessments also use demo inputs by default.
- EU AI Act outputs are preliminary review prompts based on the project's versioned rules. Confirm current requirements and applicability independently.
- Policy decisions need an enforcement integration to govern external agents. Evidence hashes detect changes against retained references; they are not signatures or immutable storage.

The application currently uses local JSON persistence and has no built-in authentication or tenant isolation. Production deployment requires access control, durable storage, concurrency handling, and operational review. The dashboard can seed sample data on startup when findings or reports are absent; `DEMO_MODE=false` does not disable every sample workflow.

## Development and validation

```bash
python -m pytest -q
python -m risk.atlas_catalog
```

Tests cover discovery, ingestion, risk scoring, governance, control mappings, framework views, evidence, and ATLAS reference integrity. GitHub Actions runs the suite and generates sample reports on pushes and pull requests. Live Azure synchronization is available only through the manually requested workflow option.

```text
app/                  FastAPI routes, settings, schemas, store, shared services
ai/                   Analysis, remediation, and executive summaries
scanners/             Prowler, Azure, SARIF, SBOM, and red-team ingestion
models_inventory/     Azure, Bedrock, and workspace discovery; ownership and risk
governance/           Baseline policies and example company/customer overlays
compliance/           Control catalogs and readiness/evidence/supply-chain modules
risk/                 Risk scoring, threat mapping, official ATLAS loader
catalogs/atlas/       Versioned ATLAS reference data, provenance, upstream license
dashboard/            Streamlit application and individual views
evidence/             Report generation and hashing
evals/                Local evaluation checks
samples/              Example findings, models, and red-team reports
data/                 Checked-in demo/reference inputs; ignored runtime outputs
config/               Example account directory
docker/               Dashboard startup and optional Prowler runners
scripts/              ATLAS catalog import tooling
docs/                 Configuration, deployment, and demonstration guides
tests/                Pytest suite
```

For a presentation walkthrough, use the [CISO demo script](docs/ciso_demo_script.md). Keep credentials, account-specific configuration, scan outputs, and generated evidence outside version control.
