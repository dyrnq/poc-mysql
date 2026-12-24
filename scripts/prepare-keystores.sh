#!/usr/bin/env bash
#
# Builds the key stores the JDBC client uses.
#
#   truststore.p12   the CA, so the driver can validate the server certificate
#   client.p12       the client key and certificate, for mutual TLS
#   impostor.p12     the same, with a certificate whose CN does not match the account
#   client-misleading-san.p12
#                    the account's own CN, with a subjectAltName that names somebody else
#   client-server-eku.p12
#                    the account's own CN, with an extendedKeyUsage that allows the
#                    certificate to authenticate a server and nothing else
#   client-no-eku.p12
#                    the account's own CN, with no extendedKeyUsage at all
#   impostor-poc-san.p12
#                    somebody else's CN, with the subjectAltName of the account
#
# Connector/J loads key stores through java.security.KeyStore, so a raw PEM file is not
# accepted: trustCertificateKeyStoreUrl and clientCertificateKeyStoreUrl have to point at a JKS
# or PKCS12 file. This script does the conversion once, so that the demo and the CI pipeline
# share the same setup.
#
# The client key stores are built with keytool rather than handed to the driver as PEM, because
# a client key store has to carry the private key together with the certificate chain.
set -euo pipefail

CERT_DIR="${CERT_DIR:-certs}"
KEYSTORE_DIR="${KEYSTORE_DIR:-target/keystores}"
TRUSTSTORE="${TRUSTSTORE:-$KEYSTORE_DIR/truststore.p12}"
CLIENT_KEYSTORE="${CLIENT_KEYSTORE:-$KEYSTORE_DIR/client.p12}"
IMPOSTOR_KEYSTORE="${IMPOSTOR_KEYSTORE:-$KEYSTORE_DIR/impostor.p12}"
MISLEADING_SAN_KEYSTORE="${MISLEADING_SAN_KEYSTORE:-$KEYSTORE_DIR/client-misleading-san.p12}"
SERVER_EKU_KEYSTORE="${SERVER_EKU_KEYSTORE:-$KEYSTORE_DIR/client-server-eku.p12}"
NO_EKU_KEYSTORE="${NO_EKU_KEYSTORE:-$KEYSTORE_DIR/client-no-eku.p12}"
IMPOSTOR_POC_SAN_KEYSTORE="${IMPOSTOR_POC_SAN_KEYSTORE:-$KEYSTORE_DIR/impostor-poc-san.p12}"
ALIAS="${ALIAS:-poc-mysql-ca}"
STOREPASS="${STOREPASS:-changeit}"

command -v keytool >/dev/null 2>&1 || {
    echo "keytool is required" >&2
    exit 1
}

command -v openssl >/dev/null 2>&1 || {
    echo "openssl is required" >&2
    exit 1
}

[ -f "$CERT_DIR/ca.pem" ] || {
    echo "$CERT_DIR/ca.pem not found, run scripts/generate-certs.sh first" >&2
    exit 1
}

# Builds a client key store from a certificate and its key.
#
#   $1 certificate, $2 private key, $3 destination, $4 alias
build_client_keystore() {
    local cert="$1" key="$2" destination="$3" alias="$4"

    [ -f "$cert" ] && [ -f "$key" ] || {
        echo "$cert or $key not found, run scripts/generate-certs.sh first" >&2
        exit 1
    }

    local intermediate="$destination.openssl.p12"
    rm -f "$destination" "$intermediate"

    # OpenSSL writes the PKCS12, keytool reads it back and writes the file the driver uses.
    # Going through keytool leaves a store in the format the JVM itself writes, which removes
    # any doubt about how Connector/J will read it.
    openssl pkcs12 -export \
        -inkey "$key" \
        -in "$cert" \
        -certfile "$CERT_DIR/ca.pem" \
        -name "$alias" \
        -out "$intermediate" \
        -passout "pass:$STOREPASS" 2>/dev/null

    keytool -importkeystore -noprompt \
        -srckeystore "$intermediate" \
        -srcstoretype PKCS12 \
        -srcstorepass "$STOREPASS" \
        -destkeystore "$destination" \
        -deststoretype PKCS12 \
        -deststorepass "$STOREPASS" >/dev/null

    rm -f "$intermediate"
    echo "==> client key store written to $destination"
    keytool -list -keystore "$destination" -storetype PKCS12 -storepass "$STOREPASS" 2>/dev/null \
        | sed 's/^/    /'
}

rm -f "$TRUSTSTORE"
mkdir -p "$KEYSTORE_DIR"
keytool -importcert -noprompt -trustcacerts \
    -alias "$ALIAS" \
    -file "$CERT_DIR/ca.pem" \
    -keystore "$TRUSTSTORE" \
    -storetype PKCS12 \
    -storepass "$STOREPASS" >/dev/null

echo "==> truststore written to $TRUSTSTORE"
keytool -list -keystore "$TRUSTSTORE" -storetype PKCS12 -storepass "$STOREPASS" 2>/dev/null \
    | sed 's/^/    /'

build_client_keystore "$CERT_DIR/client-cert.pem" "$CERT_DIR/client-key.pem" \
    "$CLIENT_KEYSTORE" "poc-mysql-client"
build_client_keystore "$CERT_DIR/impostor-cert.pem" "$CERT_DIR/impostor-key.pem" \
    "$IMPOSTOR_KEYSTORE" "poc-mysql-impostor"
build_client_keystore "$CERT_DIR/client-misleading-san-cert.pem" "$CERT_DIR/client-misleading-san-key.pem" \
    "$MISLEADING_SAN_KEYSTORE" "poc-mysql-client-misleading-san"
build_client_keystore "$CERT_DIR/client-server-eku-cert.pem" "$CERT_DIR/client-server-eku-key.pem" \
    "$SERVER_EKU_KEYSTORE" "poc-mysql-client-server-eku"
build_client_keystore "$CERT_DIR/client-no-eku-cert.pem" "$CERT_DIR/client-no-eku-key.pem" \
    "$NO_EKU_KEYSTORE" "poc-mysql-client-no-eku"
build_client_keystore "$CERT_DIR/impostor-poc-san-cert.pem" "$CERT_DIR/impostor-poc-san-key.pem" \
    "$IMPOSTOR_POC_SAN_KEYSTORE" "poc-mysql-impostor-poc-san"
