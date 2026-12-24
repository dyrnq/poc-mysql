#!/usr/bin/env bash
#
# Runs the whole sslMode matrix locally, against the docker compose fixtures.
#
#   ./scripts/run-local.sh                    run every case
#   ./scripts/run-local.sh --mode=VERIFY_CA   run one mode
#   ./scripts/run-local.sh --no-legacy        skip the deprecated properties
#   ./scripts/run-local.sh --client-certs-only  run only the mutual TLS cases
#
# Any argument is passed straight through to the probe, so
#   ./scripts/run-local.sh --server=selfsigned --markdown=report.md
# works too.
set -euo pipefail

cd "$(dirname "$0")/.."

cleanup() {
    if [ "${KEEP_CONTAINERS:-0}" != "1" ]; then
        echo
        echo "==> stopping the fixture servers"
        docker compose down --remove-orphans >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

if [ ! -f certs/server-cert.pem ] || [ ! -f certs/selfsigned-cert.pem ]; then
    echo "==> generating the test certificates"
    ./scripts/generate-certs.sh >/dev/null
fi

echo "==> building the fixture images"
docker compose build >/dev/null

echo "==> starting the fixture servers"
docker compose up -d --wait

echo "==> building the client key stores"
./scripts/prepare-keystores.sh >/dev/null

echo "==> building the probe"
mvn -q -B -DskipTests package

echo
java -jar target/poc-mysql.jar \
    --truststore=target/keystores/truststore.p12 \
    --client-keystore=target/keystores/client.p12 \
    --client-misleading-san-keystore=target/keystores/client-misleading-san.p12 \
    --client-server-eku-keystore=target/keystores/client-server-eku.p12 \
    --client-no-eku-keystore=target/keystores/client-no-eku.p12 \
    --impostor-keystore=target/keystores/impostor.p12 \
    --impostor-poc-san-keystore=target/keystores/impostor-poc-san.p12 \
    "$@"
