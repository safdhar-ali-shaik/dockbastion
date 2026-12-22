ARG TRIVY_BASE_IMAGE=aquasec/trivy:0.77.0
ARG PYTHON_BASE_IMAGE=python:3.12-alpine3.22
FROM ${TRIVY_BASE_IMAGE} AS trivy

FROM ${PYTHON_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRIVY_CACHE_DIR=/var/cache/trivy \
    TMPDIR=/var/cache/trivy/tmp

WORKDIR /app

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY . .

RUN apk upgrade --no-cache \
    && pip install --no-cache-dir --no-compile . \
    && addgroup -S -g 10001 dockbastion \
    && adduser -S -D -H -u 10001 -G dockbastion dockbastion \
    && mkdir -p /data /var/cache/trivy/tmp \
    && chown -R 10001:10001 /data /var/cache/trivy

USER 10001:10001

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
