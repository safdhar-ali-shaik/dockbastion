# DockBastion

DockBastion is a container image security dashboard for local Docker images and
Amazon ECR. It uses Trivy to scan images, stores scan history and findings in
SQLite, and shows image health, vulnerabilities, and changes in a web UI. ECR
images are scanned by immutable digest without importing them into Docker.
Multiple scans can run in parallel; the default limit is five.

## Quick start

You need Docker with the Compose v2 plugin. On Windows or macOS, install Docker
Desktop; on Linux, install Docker Engine and the Compose plugin. Start the app
from the project directory:

```sh
docker compose up -d --build
```

Open [http://localhost:3000](http://localhost:3000). Check the containers with
`docker compose ps`. To see application logs, run
`docker compose logs -f backend`.

### Try a sample scan

Pull a couple of sample images into your Docker Engine. These commands are run
on your machine, not by DockBastion:

```sh
docker pull alpine:3.22
docker pull nginx:1.29-alpine
```

In the UI, open **Images**, select **Scan** beside an image or choose **Scan
all**, then review the results in **Vulnerabilities** or **Scan history**.
Findings depend on the image versions and the current Trivy vulnerability
database; the app does not include fabricated sample results.

To scan Amazon ECR instead, follow [Configuring ECR access](#configuring-ecr-access).

## Docker socket security boundary

Only the `docker-proxy` service mounts `/var/run/docker.sock`. The combined
app (API and static UI) can reach it only over the private Compose network,
through an Nginx allowlist that
permits `GET` requests for Docker ping/version, image listing, image inspection,
and image archive export. Every other path is denied, and non-GET methods on
allowed paths are rejected. The backend itself has no Docker socket mount.

The proxy's Nginx worker runs as root inside its container to access the
root-owned Docker socket. All Linux capabilities are dropped except `CHOWN`,
which Nginx needs to prepare its cache directory.

A read-only bind mount of `docker.sock` does **not** make Docker API requests
read-only: the daemon can still perform privileged actions on behalf of a
client. The proxy allowlist is therefore the security boundary, but access to
the Docker socket remains highly privileged and should be treated as equivalent
to host-level control. Do not publish the proxy port, expose the Docker daemon
over unauthenticated TCP, or attach untrusted services to the internal network.

## Current API

- `GET /health/live` — process liveness.
- `GET /api/v1/health` — backend and Docker Engine connectivity.
- `GET /api/v1/images` — local image inventory; supports `search`, `offset`,
  and `limit` query parameters.
- `GET /api/v1/images/{image_id}` — inspect a local image by its full SHA-256 ID.
- `POST /api/v1/images/{image_id}/scan` — queue a local image scan.
- `POST /api/v1/scans` — queue scans for discovered local images.
- `GET /api/v1/scans` and `/api/v1/scans/{scan_id}` — scan status and history.
- `GET /api/v1/vulnerabilities` — findings from the latest completed scans of
  current local images and retained ECR image scans.
- `GET /api/v1/monitoring/events` — persist the current image inventory snapshot
  and return recorded image/tag and post-rescan finding changes.
- `GET /api/v1/reports/csv`, `/json`, or `/pdf` — download current vulnerability
  findings from the latest successful scan for each eligible image.
- `GET /api/v1/ecr/profiles`, `/repositories`, and `/images` — browse ECR using
  an AWS profile, region, and repository.
- `POST /api/v1/ecr/scans` — queue a scan of an ECR image by digest.

Local scans export a temporary archive from Docker and run Trivy against it.
ECR scans use Trivy's remote image source and a short-lived ECR credential
helper; images are not imported into Docker. Scan workspaces are temporary and
removed after each scan. The persistent Trivy cache contains its vulnerability database, not Docker
image archives. Per-scan analysis caching uses memory so concurrent Trivy
processes do not compete for Trivy's single-process filesystem scan cache. The
app and Docker API proxy share a dedicated internal network; only the app has
outbound access.

The deployment uses two containers: one combined app image (React UI, FastAPI,
Trivy, and the ECR credential helper) and the restricted Docker API proxy. The
app runs as a non-root user. SQLite data is stored in `app_data`, and Trivy's
database/cache in `trivy_cache`; neither is part of the repository. Local
development state under `data/` is ignored by Git.

## Configuration

All settings have defaults; creating `.env` is optional. To customize them,
copy the example and edit it.

```powershell
Copy-Item .env.example .env
```

```sh
cp .env.example .env
```

`.env` is ignored by Git. Do not put credentials or secrets in this file.

| Variable | Default | Purpose |
| --- | --- | --- |
| `FRONTEND_PORT` | `3000` | Loopback-only host port for the dashboard |
| `DOCKER_API_VERSION` | `1.41` | Docker Engine API version used by the backend |
| `DOCKER_TIMEOUT_SECONDS` | `5` | Docker API request timeout |
| `DOCKER_ARCHIVE_TIMEOUT_SECONDS` | `300` | Timeout when exporting a local image for scanning |
| `SCAN_TIMEOUT_SECONDS` | `3600` | Maximum duration for a Trivy scan |
| `SCAN_RETENTION_DAYS` | `30` | Age after which scan history and findings are removed |
| `SCAN_WORKERS` | `5` | Maximum parallel scans (1–16) |
| `LOG_LEVEL` | `INFO` | Backend log verbosity |
| `VITE_SCAN_POLL_INTERVAL_MS` | `2500` | Dashboard status refresh while a scan is active |
| `VITE_MONITORING_POLL_INTERVAL_MS` | `30000` | Inventory and recent-change refresh while Overview is open |
| `NODE_BASE_IMAGE` | `node:22-alpine` | Frontend build-stage base image |
| `GO_BASE_IMAGE` | `golang:1.24-alpine` | Build-stage base image for the ECR credential helper |
| `DOCKER_PROXY_NGINX_BASE_IMAGE` | `nginx:1.29-alpine` | Docker API proxy base image |
| `PYTHON_BASE_IMAGE` | `python:3.12-alpine3.22` | Backend runtime base image |
| `TRIVY_BASE_IMAGE` | `aquasec/trivy:0.77.0` | Source of the Trivy CLI binary |
| `AWS_CONFIG_DIR` | unset | Host `.aws` directory mounted read-only when ECR mode is enabled |

Polling intervals and image references are build-time settings. Rebuild after
changing them with `docker compose up -d --build`. The Alpine-based app and
proxy images upgrade installed OS packages during builds.

Monitoring snapshots and up to 1,000 recent events are persisted in SQLite with
scan history. Local inventory is compared when the Overview page refreshes; it
does not run as a background polling service. Vulnerability change events are
recorded after a successful rescan changes the finding set. Reports are
generated on demand from persisted latest successful results.

## Configuring ECR access

Configure AWS profiles on the host in `~/.aws/config` and, when needed,
`~/.aws/credentials`. For IAM Identity Center (SSO), sign in on the host first:

```sh
aws sso login --profile team-readonly
```

The selected profile needs permission to list repositories and images and to
download image layers for scanning. Typical read actions include
`ecr:DescribeRepositories`, `ecr:DescribeImages`,
`ecr:GetAuthorizationToken`, `ecr:BatchCheckLayerAvailability`,
`ecr:BatchGetImage`, and `ecr:GetDownloadUrlForLayer`.

Set `AWS_CONFIG_DIR` to the host `.aws` directory and start Compose with the
ECR overlay. On PowerShell:

```powershell
$env:AWS_CONFIG_DIR = "$HOME\.aws"
docker compose -f compose.yaml -f compose.ecr.yaml up -d --build
```

On Linux or macOS:

```sh
AWS_CONFIG_DIR="$HOME/.aws" docker compose -f compose.yaml -f compose.ecr.yaml up -d --build
```

The AWS directory is mounted read-only into the app container. DockBastion
does not copy or persist AWS keys, and the ECR credential helper's token cache
is disabled. Profiles that depend on `credential_process` require the specified
credential program to be available inside the app container; ordinary host
executables are not automatically mounted. If an SSO session expires, refresh
it on the host with `aws sso login --profile team-readonly`.

In the dashboard, choose **Amazon ECR**, select the AWS profile and region,
load a repository, and scan an image. The scan is pinned to its SHA-256 digest,
so changing tags do not change the image being scanned. ECR scan results remain
in history until the configured retention period expires.

## Frontend development

The React dashboard can be run separately while the backend is available on
`127.0.0.1:8000`:

```sh
cd frontend
npm ci
npm run dev
```

Vite serves the UI on port `5173` and proxies `/api` requests to the backend.
Set `API_PROXY_TARGET` if the backend is listening elsewhere. Validate a
production bundle with `npm run build`. This standalone workflow requires a
backend running at the proxy target; Compose intentionally does not publish the
backend port.

## Install, update, and remove

The Quick start command builds and starts the combined app and Docker API
proxy. No separate `docker build`, npm, or Python setup is needed. The first
build requires registry access for container images and frontend packages. The
app also needs outbound access to download Trivy's vulnerability database and
retrieve ECR image layers during a remote scan.

The app is the only host-published service and is bound to loopback. It and the
Docker API proxy do not share the host network, and only the proxy mounts the
Docker socket. Confirm Docker Engine health in the dashboard's **Settings**
page.

Scan data and Trivy's vulnerability database are stored outside the repository
in Docker-managed named volumes:

| Volume | Container location | Contents |
| --- | --- | --- |
| `dock-bastion_app_data` | App `/data/state.sqlite3` | Scan history, findings, and monitoring state |
| `dock-bastion_trivy_cache` | App `/var/cache/trivy` | Trivy vulnerability database |

On the first startup, DockBastion imports an existing `/data/state.json` into
SQLite if that legacy file exists and the new database is empty. The JSON file
is left intact as a backup.

See the actual host mount paths with:

```sh
docker volume inspect dock-bastion_app_data dock-bastion_trivy_cache
```

Docker's default Linux volume directory is usually `/var/lib/docker/volumes/`,
but the Engine's data-root can be configured differently. The `docker volume
inspect` output is authoritative. Volume names use the Compose project name;
the names above assume the default `dock-bastion` project.

### Using the dashboard

1. Choose **Local Docker** to inspect images already in this Engine, or
   **Amazon ECR** to browse repositories using a configured AWS profile. If the
   local inventory is empty, pull or build an image separately. DockBastion
   itself never pulls or pushes images.
2. Select **Scan** beside an image, or **Scan all** for the local inventory.
   Up to five scans run at once by default (`SCAN_WORKERS` can be set from 1 to
   16). The UI refreshes their status. The first scan may take longer while
   Trivy downloads its vulnerability database.
3. Use **Vulnerabilities** to search and filter actual findings and inspect
   package versions, fixes, CVSS scores, descriptions, and references. A
   completed scan with no findings is shown as zero; an image that has not
   completed a scan has an unknown finding count.
   The vulnerability-based health score starts at 100 and applies severity
   penalties (Critical 40, High 20, Medium 8, Low 2, Unknown 1 per finding).
   It is a prioritization aid, not a compliance assessment; Overview labels
   compliance **Not assessed** until a benchmark is configured.
4. **Scan history** retains scan outcomes and errors for the configured
   retention period. The **Overview** records local image additions/removals,
   tag changes, and changed findings after rescans. Inventory polling occurs
   every 30 seconds only while Overview is open. Its first check establishes
   a baseline; changes before that baseline or while the page is closed are
   not observed.
5. In **Reports**, download CSV, JSON, or PDF findings from the latest
   successful scan of each image.
6. **Settings** shows backend and Docker Engine health, scan behavior, and the
   Docker socket security boundary.

Follow app logs during a scan in another terminal if needed:

```sh
docker compose logs -f backend
```

Stop the services without deleting scan data or the Trivy cache:

```sh
docker compose down
```

`docker compose down` preserves the named `app_data` and `trivy_cache` volumes.
Restart later with `docker compose up -d`; scan history and findings remain
available. Do not add `--volumes` / `-v` to `down` if you want to retain them.

To completely remove the application containers, networks, local state, cache,
and locally built service images:

```sh
docker compose down --volumes --rmi local
```

This permanently deletes scan history, findings, monitoring events, and the
Trivy cache. It does not remove images you scanned from the Docker Engine or
Docker's shared base-image layers.

When ECR mode is enabled, include `-f compose.ecr.yaml` again for commands that
need to recreate the app service. The Docker socket must be accessible to the
Linux user running Compose. If
`docker info` reports a permission error, ask the system administrator to
configure the user's Docker group membership and then start a new login
session. Membership in the `docker` group grants root-equivalent host
privileges. Never make the socket world-writable or expose an unauthenticated
Docker TCP endpoint.

## Tests and dependency checks

Run the backend tests in an isolated Python environment:

```sh
cd backend
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[test]" pip-audit
python -m pytest
pip-audit
```

Run frontend type checking and the production bundle build:

```sh
cd frontend
npm ci
npm run build
```

Check known dependency advisories with `pip-audit` in the activated backend
environment and `npm audit` in `frontend/`. The Docker proxy Nginx configuration
is syntax-checked with `nginx -t` during its image build.

## Troubleshooting

- **Docker socket permission denied:** Confirm `/var/run/docker.sock` exists
  and that the WSL user running Compose has Docker group access. Do not loosen
  socket permissions or expose an unauthenticated Docker TCP endpoint.
- **No local images listed:** DockBastion only scans images already present in
  the connected local engine. Pull or build the desired image separately,
  then refresh the Local Docker source.
- **ECR profiles or repositories unavailable:** See
  [Configuring ECR access](#configuring-ecr-access), check the selected
  profile/region, and inspect `docker compose logs backend`. The profile must
  have ECR read permissions and be usable from inside the app container.
- **Trivy database update or scan timeout:** The backend requires outbound
  network access to obtain Trivy's vulnerability database and read the selected
  ECR image. Check
  `docker compose logs backend` and increase `SCAN_TIMEOUT_SECONDS` in `.env`
  only when scans need more time.
- **API unavailable or services unhealthy:** Check `docker compose ps` and
  `docker compose logs backend docker-proxy`. The app waits for the Docker
  proxy health check, which depends on socket access.
- **Data retention:** `docker compose down` preserves the `app_data` and
  `trivy_cache` volumes. Removing them requires an explicit volume deletion;
  back up scan state before doing so.
- **Dashboard root returns JSON `{"detail":"Not Found"}` or HTTP 404:** Check
  the service state and logs, then confirm the frontend bundle exists in the
  app image:

  ```sh
  docker compose ps
  docker compose logs --tail=100 backend docker-proxy
  docker compose exec backend sh -lc 'test -s /app/app/static/index.html && echo "UI bundle found"'
  ```

  Rebuild and recreate the app service if the bundle is missing or stale:

  ```sh
  docker compose up -d --build --force-recreate backend
  ```

  Verify both endpoints. In PowerShell, use `curl.exe` (rather than its
  `curl` alias):

  ```powershell
  curl.exe -i http://localhost:3000/health/live
  curl.exe -i http://localhost:3000/
  ```

  On Linux or macOS, use `curl`:

  ```sh
  curl -i http://localhost:3000/health/live
  curl -i http://localhost:3000/
  ```

  `/health/live` confirms the backend process is running; `/` should return
  the dashboard HTML. If you started with the ECR Compose overlay, include
  `-f compose.yaml -f compose.ecr.yaml` in the Compose commands.

## Screenshots

### Overview

![DockBastion security overview](./docs/screenshots/overview.png)

### Local Docker image inventory

![Local Docker image inventory and image metadata](./docs/screenshots/images.png)

### Vulnerability details

![CVE details with package versions and description](./docs/screenshots/vulnerability-detail.png)
