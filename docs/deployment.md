# Deployment

## Local Docker Compose

Create `.env` from `.env.example`, then run `docker compose up --build` from the repository root. Compose starts the API on port 8000 and the dashboard on port 8503 by default. It mounts `data/` and `reports/` for persistence.

The Docker build includes runtime source and public reference inputs through an allowlist in `.dockerignore`. Local `.env` files, account labels, scan output, generated evidence, and preparation documents are outside that context. Supply runtime credentials through your deployment environment.

## Standalone image

```bash
docker build -t control-tower:local .
docker run --rm -p 8503:8501 control-tower:local
```

The image starts Streamlit. Its port precedence is `PORT`, then `WEBSITES_PORT`, then `UI_PORT`, then `8501`. The example above uses the final default. Add persistent mounts for `/app/data` and `/app/reports` when retaining state; an empty mount over all of `/app/data` must first receive the bundled reference/demo subdirectories.

To run only the API, override the command:

```bash
docker run --rm -p 8000:8000 control-tower:local python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Existing Azure App Service

[`deploy.sh`](../deploy.sh) builds a Linux image, pushes it to an existing Azure Container Registry, updates an existing Web App's container reference, and restarts the app. It requires the Azure CLI, Docker with buildx, and permission to update those resources. It does not provision infrastructure.

Set these values in the environment or local `.env`:

```dotenv
SUBSCRIPTION=your-single-deployment-subscription-id
TENANT_ID=your-tenant-id
REGISTRY_NAME=your-registry-name
RESOURCE_GROUP=your-resource-group
WEBAPP_NAME=your-web-app-name
IMAGE_REPOSITORY=control-tower
IMAGE_TAG=v1
PLATFORM=linux/amd64
```

`TENANT_ID` is optional when using an existing CLI session. `SUBSCRIPTION` may fall back to `SUBSCRIPTION_ID` or `AZURE_SUBSCRIPTION_ID`, but deployment requires one subscription. Azure CLI state uses the normal `$HOME/.azure` location unless `AZURE_CONFIG_DIR` is set.

Before running `./deploy.sh`, configure the Web App's container port to match the startup port, configure application settings for the integrations you intend to use, and arrange persistent storage for the store and reports. The script **does not forward local `.env` values into Web App application settings**. It only uses local values to select the deployment target and build options.

Prowler runners are separate one-shot scanner containers. Schedule them separately and share their output storage with the application if needed.

## Operational boundary

The application has no built-in authentication or tenant isolation, uses a local JSON store, and can seed demo data when findings or report metadata are absent. Deploy behind access control and review persistence, backups, concurrent writes, credential handling, and sample initialization before admitting operational data. Setting `DEMO_MODE=false` alone does not remove all demo behavior.
