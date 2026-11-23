#!/bin/sh
set -eu

section() {
    printf '\n[%s]\n' "$1"
}

section identity
hostname
date -u '+%Y-%m-%dT%H:%M:%SZ'
if [ -r /etc/os-release ]; then
    sed -n 's/^PRETTY_NAME=//p' /etc/os-release
fi

section capacity
df -h /
free -h

section docker
docker version --format 'server={{.Server.Version}}'
docker compose version
docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}'

section listening
ss -lntp

section rageauth
test -d /opt/authgate/docker
cd /opt/authgate/docker
pwd
docker compose ps
docker compose config --services

section source
stat -c '%n|%U:%G|%a|%y' \
    /opt/authgate/docker/docker-compose.yaml \
    /opt/authgate/docker/nginx/nginx.conf \
    /opt/authgate/docker/nginx/snippets/locations.conf \
    /opt/authgate/docker/.env

section environment_names
sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' .env | sort

section local_health
for service in \
    authgate-backend \
    authgate-frontend \
    secure-loader-gateway \
    cod-secure-loader-gateway \
    nginx
do
    container="$(docker compose ps -q "$service" 2>/dev/null || true)"
    if [ -n "$container" ]; then
        health="$(docker inspect \
            --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' \
            "$container")"
        printf '%s|%s|%s\n' "$service" "$container" "$health"
    else
        printf '%s|missing\n' "$service"
    fi
done

section public_health
curl --fail --silent --show-error \
    --connect-timeout 5 \
    --max-time 10 \
    --output /dev/null \
    --write-out 'api_health_http=%{http_code}\n' \
    https://api.ragebyte.xyz/api/health
curl --fail --silent --show-error \
    --connect-timeout 5 \
    --max-time 10 \
    --output /dev/null \
    --write-out 'ragebyte_gateway_health_http=%{http_code}\n' \
    https://api.ragebyte.xyz/loader-gateway/health
curl --fail --silent --show-error \
    --connect-timeout 5 \
    --max-time 10 \
    --output /dev/null \
    --write-out 'cod_gateway_health_http=%{http_code}\n' \
    https://api.ragebyte.xyz/cod-loader-gateway/health
