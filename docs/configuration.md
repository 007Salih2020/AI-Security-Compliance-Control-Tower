# Configuration and integrations

Copy [`.env.example`](../.env.example) to `.env` and edit only the integrations you need. Restart the dashboard after changing the file. Environment variables already set in the process take precedence in the Python application's dotenv loader.

## Local state

| Setting | Default | Purpose |
| --- | --- | --- |
| `APP_NAME` / `APP_ENV` | `AI Control Tower` / `local` | Application labels. |
| `DEMO_MODE` | `true` | Demo setting; not a global switch preventing sample initialization. |
| `DATA_STORE_PATH` | `data/store.json` | Findings, models, governance decisions, and report metadata. |
| `REPORTS_DIR` | `reports` | Generated evidence and executive summaries. |
| `SAMPLES_DIR` | `samples` | Demo inputs. |
| `UI_PORT` / `API_PORT` | `8503` / `8000` | CLI/Compose port settings. Direct Streamlit/Uvicorn commands use their own flags. |

`python cli.py demo` and `init-demo` reset the configured store and reports. The dashboard also runs the demo when findings or report metadata are absent. Keep demo state separate from collected evidence, for example:

```bash
DATA_STORE_PATH=data/demo/store.json REPORTS_DIR=reports/demo python cli.py demo
DATA_STORE_PATH=data/demo/store.json REPORTS_DIR=reports/demo python -m streamlit run ui.py --server.port 8503
```

If you choose additional runtime paths, exclude them from Git too. The checked-in `data/saco/`, `data/traceshield/`, and `data/evidence_collector/` directories are application reference/demo inputs; retain them.

## Azure inventory and findings

For an existing Azure CLI session, set `AZURE_AUTH_MODE=cli` and `AZURE_SUBSCRIPTION_ID` in `.env`, then run:

```bash
az login
python cli.py discover-models --source azure
python cli.py sync-security --no-include-prowler --no-include-github-artifacts
```

Alternatively set `AZURE_AUTH_MODE=env` with `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and `AZURE_SUBSCRIPTION_ID`. Comma-separated subscription IDs are supported for discovery. The identity needs permission to read the requested inventory, Azure Policy states, and Activity Logs.

Supported credential modes are `auto`, `env`, `cli`, `managed_identity`, and `default`. `auto` can fall back from the configured service principal to a CLI identity. Set `ENABLE_AZURE_DISCOVERY=true` to include live Azure inventory in automatic refreshes; explicit `--source azure` requests a live attempt directly.

Security sync options include `--lookback-hours`, `--no-include-policy-states`, `--no-include-activity-log`, and `--no-generate-evidence`. Inspect the returned mode, source counts, and warnings before interpreting the results.

For optional AI-generated analysis, configure `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY`, and `AZURE_OPENAI_DEPLOYMENT`. `AZURE_OPENAI_API_VERSION` defaults to the version shown in the template; select one supported by your deployment. Without these values the application uses local analysis. Configured analysis can send finding context to the Azure OpenAI deployment.

## AWS Bedrock inventory

Set `ENABLE_BEDROCK_DISCOVERY=true`, `AWS_REGION` (comma-separated regions are supported), and optionally `AWS_ACCOUNT_ID`. Supply AWS credentials through the normal SDK credential chain or the `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional `AWS_SESSION_TOKEN` variables.

```bash
python cli.py discover-models --source bedrock
```

The adapter reads Bedrock inventory APIs and reports permission/API failures as discovery warnings. `AWS_BEARER_TOKEN_BEDROCK` is separate from AWS inventory credentials. The optional `register-bedrock-model` command registers the configured model when `ENABLE_BEDROCK`, `BEDROCK_MODEL_ID`, and its bearer token are set; registration is not evidence that the deployment has been scanned or invoked.

## Workspace inference and account labels

`python cli.py discover-models --source workspace` scans code/manifests for AI integration hints. Use `WORKSPACE_DISCOVERY_ROOTS` to scope directories, `WORKSPACE_DISCOVERY_IGNORE_DIRS` to skip directory names, and the maximum file size/count settings to bound the scan. These records are inferred configuration, not confirmation of a running deployment.

Copy `config/account_directory.example.yaml` to `config/account_directory.yaml` to label cloud accounts. The local file is ignored; `ACCOUNT_DIRECTORY_PATH` can select an alternative path. Missing labels fall back to account IDs.

## Prowler

Place existing native JSON/CSV output in `PROWLER_OUTPUT_DIR` (default `data/prowler-output`). To ingest only these security signals:

```bash
python cli.py sync-security --no-include-policy-states --no-include-activity-log --no-include-github-artifacts
```

Optional containers generate fresh output using the cloud credentials in `.env`:

```bash
docker compose --profile live-security run --rm prowler-runner
docker compose --profile live-security run --rm prowler-aws-runner
```

The multi-cloud runner executes `PROWLER_PROVIDERS` sequentially (default `azure,aws`):

```bash
docker compose --profile live-security build prowler-multicloud-runner
docker compose --profile live-security run --rm prowler-multicloud-runner
```

For GCP, add `gcp` to that list, configure `GCP_PROJECT_IDS`, place the service-account JSON under `.secrets/gcp/`, and set `GOOGLE_APPLICATION_CREDENTIALS` to its `/credentials/...` container path. For AWS role assumption, use `PROWLER_AWS_ROLE_ARN` and, if required, `PROWLER_AWS_EXTERNAL_ID`.

The CLI/output route does not need a Prowler product API key. For an existing Prowler App/Cloud deployment, set `PROWLER_API_KEY` and `PROWLER_API_URL`. Local output inclusion defaults to false when a key is set; `PROWLER_INCLUDE_LOCAL_OUTPUT` overrides this. `ENABLE_LOCAL_PROWLER_EXECUTION=true` separately allows the application to invoke the installed `PROWLER_BINARY`.

## GitHub and uploaded reports

- Local SARIF/SBOM artifacts are read from `GITHUB_ARTIFACTS_DIR`. Remote download additionally uses `GITHUB_REPOSITORY` (`owner/name`) and `GITHUB_TOKEN` with artifact read access. `GITHUB_ARTIFACT_NAMES` and `GITHUB_ARTIFACT_LIMIT` bound selection.
- Red-team uploads use the schema parsed by `scanners/redteam_ingest.py`; start with `samples/redteam_summary.json`. Reports can be attached through the dashboard or API. No attack-testing engine is invoked by upload.
- Supply Chain Risk accepts SBOM/architecture input. SOC 2 Evidence accepts compatible collector JSON reports. Both also have demo input paths.
- Azure DevOps and Palantir settings are placeholders for integration readiness. Setting them does not create live connectors. The Palantir export helper is not a current sidebar page.

## Continuous integration

Pushes and pull requests run tests, validate the bundled ATLAS catalog, and generate sample reports. The **Run workflow** option can additionally request `live_azure_sync`; it needs the four `AZURE_*` repository secrets shown in the workflow. That separate job does not upload live findings as artifacts.

The workflow keeps secret checks out of expression-level `if` conditions, following [GitHub's secrets guidance](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets#using-secrets-in-a-workflow).
