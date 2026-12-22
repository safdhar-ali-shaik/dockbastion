ARG NODE_BASE_IMAGE=node:22-alpine
ARG GO_BASE_IMAGE=golang:1.24-alpine
ARG PYTHON_BASE_IMAGE=python:3.12-alpine3.22
ARG TRIVY_BASE_IMAGE=aquasec/trivy:0.77.0
ARG ECR_HELPER_VERSION=v0.13.0

FROM ${NODE_BASE_IMAGE} AS frontend-build
ARG VITE_SCAN_POLL_INTERVAL_MS=2500
ARG VITE_MONITORING_POLL_INTERVAL_MS=30000
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build && test -s dist/index.html

FROM ${GO_BASE_IMAGE} AS ecr-helper-build
ARG ECR_HELPER_VERSION
RUN CGO_ENABLED=0 go install github.com/awslabs/amazon-ecr-credential-helper/ecr-login/cli/docker-credential-ecr-login@${ECR_HELPER_VERSION}

FROM ${TRIVY_BASE_IMAGE} AS trivy

FROM ${PYTHON_BASE_IMAGE} AS python-dependencies
WORKDIR /build
COPY backend/pyproject.toml ./backend/pyproject.toml
COPY backend/app ./backend/app
RUN pip install --no-cache-dir --no-compile --prefix=/install ./backend

FROM ${PYTHON_BASE_IMAGE} AS app-runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/dockbastion \
    TRIVY_CACHE_DIR=/var/cache/trivy \
    TMPDIR=/tmp \
    AWS_CONFIG_FILE=/home/dockbastion/.aws/config \
    AWS_SHARED_CREDENTIALS_FILE=/home/dockbastion/.aws/credentials \
    AWS_SDK_LOAD_CONFIG=1 \
    AWS_ECR_DISABLE_CACHE=true

WORKDIR /app

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 dockbastion \
    && adduser -S -D -h /home/dockbastion -u 10001 -G dockbastion dockbastion \
    && mkdir -p /data /var/cache/trivy /home/dockbastion/.docker \
    && printf '{"credsStore":"ecr-login"}\n' > /home/dockbastion/.docker/config.json \
    && chown -R 10001:10001 /data /var/cache/trivy /home/dockbastion

FROM scratch AS app-artifacts
COPY --from=python-dependencies /install/ /artifact/usr/local/
COPY backend/app/ /artifact/app/app/
COPY --from=frontend-build /frontend/dist/ /artifact/app/app/static/
COPY --from=trivy /usr/local/bin/trivy /artifact/usr/local/bin/trivy
COPY --from=ecr-helper-build /go/bin/docker-credential-ecr-login /artifact/usr/local/bin/docker-credential-ecr-login

FROM app-runtime

COPY --from=app-artifacts --chown=10001:10001 /artifact/ /

USER 10001:10001
EXPOSE 3000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "3000", "--no-server-header"]
