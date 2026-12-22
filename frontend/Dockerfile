ARG NODE_BASE_IMAGE=node:22-alpine
ARG NGINX_BASE_IMAGE=nginxinc/nginx-unprivileged:1.29-alpine
FROM ${NODE_BASE_IMAGE} AS build

ARG VITE_SCAN_POLL_INTERVAL_MS=2500
ARG VITE_MONITORING_POLL_INTERVAL_MS=30000

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM ${NGINX_BASE_IMAGE}

USER root
RUN apk upgrade --no-cache
USER 101:101

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html

RUN nginx -t

EXPOSE 3000
