#!/usr/bin/env bash
#
# Generates the throwaway TLS material the fixtures use.
#
#   ca.pem / ca-key.pem                the test certificate authority
#   server-cert.pem / server-key.pem   a server certificate signed by that CA, with
#                                      subjectAltName DNS:localhost, IP:127.0.0.1
#   selfsigned-cert.pem / selfsigned-key.pem
#                                      a self-signed server certificate that no CA vouches for
#
# None of this is secret. The private keys live in the repository so that the fixtures and the
# client truststore can be rebuilt from a clean checkout without any manual steps.
set -euo pipefail

CERT_DIR="${1:-certs}"
DAYS="${CERT_DAYS:-3650}"

command -v openssl >/dev/null 2>&1 || {
    echo "openssl is required" >&2
    exit 1
}

mkdir -p "$CERT_DIR"

echo "==> generating the test CA in $CERT_DIR/ca.pem"
openssl req -x509 -newkey rsa:2048 -sha256 -days "$DAYS" -nodes \
    -keyout "$CERT_DIR/ca-key.pem" \
    -out "$CERT_DIR/ca.pem" \
    -subj "/CN=poc-mysql-test-ca/O=poc-mysql" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    2>/dev/null

echo "==> generating the server certificate signed by that CA"
openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout "$CERT_DIR/server-key.pem" \
    -out "$CERT_DIR/server.csr" \
    -subj "/CN=localhost/O=poc-mysql" \
    2>/dev/null

openssl x509 -req -in "$CERT_DIR/server.csr" \
    -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" -CAcreateserial \
    -out "$CERT_DIR/server-cert.pem" -days "$DAYS" -sha256 \
    -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n') \
    2>/dev/null
rm -f "$CERT_DIR/server.csr" "$CERT_DIR/ca.srl"

echo "==> generating the self-signed server certificate"
openssl req -x509 -newkey rsa:2048 -sha256 -days "$DAYS" -nodes \
    -keyout "$CERT_DIR/selfsigned-key.pem" \
    -out "$CERT_DIR/selfsigned-cert.pem" \
    -subj "/CN=localhost/O=poc-mysql-selfsigned" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    2>/dev/null

chmod 644 "$CERT_DIR"/*.pem
chmod 600 "$CERT_DIR"/ca-key.pem "$CERT_DIR"/server-key.pem "$CERT_DIR"/selfsigned-key.pem

echo
echo "==> generated:"
for f in ca.pem ca-key.pem server-cert.pem server-key.pem selfsigned-cert.pem selfsigned-key.pem; do
    printf '    %-24s %s\n' "$f" "$(openssl x509 -in "$CERT_DIR/$f" -noout -subject 2>/dev/null || echo '(private key)')"
done
echo
echo "    CA subject : $(openssl x509 -in "$CERT_DIR/ca.pem" -noout -subject | sed 's/^subject=//')"
echo "    server SAN : $(openssl x509 -in "$CERT_DIR/server-cert.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' \n')"
