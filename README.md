# DockBastion

DockBastion is a local Docker image security dashboard. The backend discovers
local images, queues Trivy scans in a single background worker, and stores scan
history and current findings in a local JSON state file. The React dashboard
shows live image inventory, scan history, Trivy findings, service health, and
persisted inventory and vulnerability changes. Vulnerability findings can be
exported as CSV, JSON, or PDF reports.

## Quick start

You need Docker Engine with the Compose plugin and permission to access its
socket. Docker Desktop is not required. Install Docker Engine using the
[official instructions](https://docs.docker.com/engine/install/) for your
platform, then, from the project directory, run:

```sh
docker compose up -d --build
```

Open [http://localhost:3000](http://localhost:3000). DockBastion discovers
images already present in the selected Docker Engine; it does not pull or push
images for you. See [Using the dashboard](#using-the-dashboard) for the scan
workflow.

## Docker socket security boundary

Only the `docker-proxy` service mounts `/var/run/docker.sock`. The backend can
reach it only over the private Compose network, through an Nginx allowlist that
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
  images still present in the local Docker Engine.
- `GET /api/v1/monitoring/events` — persist the current image inventory snapshot
  and return recorded image/tag and post-rescan finding changes.
- `GET /api/v1/reports/csv`, `/json`, or `/pdf` — download current vulnerability
  findings from the latest successful scan for each image still present locally.

Scans export archives from the local Docker Engine and run Trivy against those
archives; DockBastion never pulls or pushes images. Trivy downloads its
vulnerability database over the backend's outbound network. The Docker API
proxy and backend share a dedicated internal network. The backend and frontend
share a separate internal API network, so the frontend cannot connect directly
to the Docker API proxy. Only the backend has outbound network access for
Trivy database updates.

The backend image uses an Alpine Python runtime and copies only the Trivy CLI
from its build stage. It runs as a non-root user; Python optional server extras
are omitted, and the API process and scan cache use separate persistent
volumes. Scan data is stored in `app_data`, the Trivy cache in `trivy_cache`;
neither is part of the repository. Local development state under `data/` is
ignored by Git.

## Configuration

All settings have defaults. To customize them, copy the example and edit `.env`:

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
| `LOG_LEVEL` | `INFO` | Backend log verbosity |
| `VITE_SCAN_POLL_INTERVAL_MS` | `2500` | Dashboard status refresh while a scan is active |
| `VITE_MONITORING_POLL_INTERVAL_MS` | `30000` | Inventory refresh while Monitoring is open |
| `NODE_BASE_IMAGE` | `node:22-alpine` | Frontend build-stage base image |
| `FRONTEND_NGINX_BASE_IMAGE` | `nginxinc/nginx-unprivileged:1.29-alpine` | Frontend runtime base image |
| `DOCKER_PROXY_NGINX_BASE_IMAGE` | `nginx:1.29-alpine` | Docker API proxy base image |
| `PYTHON_BASE_IMAGE` | `python:3.12-alpine3.22` | Backend runtime base image |
| `TRIVY_BASE_IMAGE` | `aquasec/trivy:0.77.0` | Source of the Trivy CLI binary |

Polling intervals and image references are build-time settings. Rebuild after
changing them with `docker compose up -d --build`. Compose pulls newer base
images during builds, and the Alpine-based runtime images upgrade installed OS
packages so new builds can include published security fixes.

Monitoring snapshots and up to 1,000 recent events are persisted in the same
local JSON state file as scan history. Inventory is compared when the
Monitoring page polls the Docker Engine; it does not run as a background
polling service. Vulnerability-change events are recorded after a successful
rescan changes the finding set. Reports are generated on demand from the
persisted latest successful results.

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

The Quick start command builds and starts the frontend, backend, and Docker API
proxy. No separate `docker build`, npm, or Python setup is needed. The first
build requires registry access for container images and frontend packages. The
backend also needs outbound access to download Trivy's vulnerability database
on its first scan.

The frontend is the only host-published service and is bound to loopback. It
proxies API calls over a private internal network; a frontend-only bridge
network enables host port publishing without outbound masquerading. The
backend and Docker API proxy do not publish host ports, and only the Docker API
proxy mounts the Docker socket. Confirm service health in the dashboard's
**Settings** page.

Scan data and Trivy's vulnerability database are stored outside the repository
in Docker-managed named volumes:

| Volume | Container location | Contents |
| --- | --- | --- |
| `dock-bastion_app_data` | Backend `/data/state.json` | Scan history, latest findings, and monitoring state |
| `dock-bastion_trivy_cache` | Backend `/var/cache/trivy` | Trivy vulnerability database and scan cache |

See the actual host mount paths with:

```sh
docker volume inspect dock-bastion_app_data dock-bastion_trivy_cache
```

Docker's default Linux volume directory is usually `/var/lib/docker/volumes/`,
but the Engine's data-root can be configured differently. The `docker volume
inspect` output is authoritative. Volume names use the Compose project name;
the names above assume the default `dock-bastion` project.

### Using the dashboard

1. Check that the **Docker images** page lists the images in this same local
   Engine. If the inventory is empty, pull or build an image separately, for
   example `docker pull nginx:stable-alpine`, then refresh the page. DockBastion
   itself never pulls or pushes images.
2. Select **Scan** beside one image, or **Scan all** to queue the local
   inventory. Scan jobs run one at a time; the UI refreshes their status.
   The first Trivy scan may take longer while its vulnerability database is
   downloaded.
3. Use **Vulnerabilities** to search and filter actual findings and inspect
   package versions, fixes, CVSS scores, descriptions, and references. A
   completed scan with no findings is shown as zero; an image that has not
   completed a scan has an unknown finding count.
4. **Scan history** retains scan outcomes and errors, including scans for
   images that have since been removed. The Vulnerabilities page and reports
   show findings only for images currently in the Docker Engine. **Monitoring**
   records image additions/removals, tag changes, and changed findings after
   rescans. Inventory polling occurs every 30 seconds only while that page is
   open. Its first check establishes a baseline; changes before that baseline
   or while the page is closed are not observed.
5. In **Reports**, download CSV, JSON, or PDF findings from the latest
   successful scan of each image.
6. **Settings** shows backend and Docker Engine health, scan behavior, and the
   Docker socket security boundary.

Follow backend logs during a scan in another terminal if needed:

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

The Docker socket must be accessible to the Linux user running Compose. If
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
environment and `npm audit` in `frontend/`. The Nginx configurations are also
syntax-checked with `nginx -t` during their respective image builds.

## Troubleshooting

- **Docker socket permission denied:** Confirm `/var/run/docker.sock` exists
  and that the WSL user running Compose has Docker group access. Do not loosen
  socket permissions or expose an unauthenticated Docker TCP endpoint.
- **No images listed:** DockBastion only scans images already present in the
  connected local engine. Pull or build the desired image separately, then
  refresh the Docker Images page.
- **Trivy database update or scan timeout:** The backend requires outbound
  network access to obtain Trivy's vulnerability database. Check
  `docker compose logs backend` and increase `SCAN_TIMEOUT_SECONDS` in `.env`
  only when scans of large local images need more time.
- **API unavailable or services unhealthy:** Check `docker compose ps` and
  `docker compose logs frontend backend docker-proxy`. The Docker proxy health
  check depends on socket access; the backend waits for that proxy and the
  frontend waits for the backend health check.
- **Data retention:** `docker compose down` preserves the `app_data` and
  `trivy_cache` volumes. Removing them requires an explicit volume deletion;
  back up scan state before doing so.
