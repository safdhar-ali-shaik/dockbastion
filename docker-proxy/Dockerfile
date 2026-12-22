ARG NGINX_BASE_IMAGE=nginx:1.29-alpine
FROM ${NGINX_BASE_IMAGE}

RUN apk upgrade --no-cache

COPY nginx.conf /etc/nginx/nginx.conf

RUN nginx -t

EXPOSE 2375
