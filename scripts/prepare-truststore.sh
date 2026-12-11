#!/usr/bin/env bash
#
# Builds the PKCS12 truststore the JDBC client uses to validate the server certificate.
#
# Connector/J loads truststores through java.security.KeyStore, so a raw PEM file is not
# accepted: trustCertificateKeyStoreUrl has to point at a JKS or PKCS12 file. This script does
# the conversion once, so that the demo and the CI pipeline share the same setup.
set -euo pipefail

CERT_DIR="${CERT_DIR:-certs}"
TRUSTSTORE="${TRUSTSTORE:-truststore.p12}"
ALIAS="${ALIAS:-poc-mysql-ca}"
STOREPASS="${STOREPASS:-changeit}"

command -v keytool >/dev/null 2>&1 || {
    echo "keytool is required" >&2
    exit 1
}

[ -f "$CERT_DIR/ca.pem" ] || {
    echo "$CERT_DIR/ca.pem not found, run scripts/generate-certs.sh first" >&2
    exit 1
}

rm -f "$TRUSTSTORE"
keytool -importcert -noprompt -trustcacerts \
    -alias "$ALIAS" \
    -file "$CERT_DIR/ca.pem" \
    -keystore "$TRUSTSTORE" \
    -storetype PKCS12 \
    -storepass "$STOREPASS" >/dev/null

echo "==> truststore written to $TRUSTSTORE"
keytool -list -keystore "$TRUSTSTORE" -storetype PKCS12 -storepass "$STOREPASS" 2>/dev/null \
    | sed 's/^/    /'
