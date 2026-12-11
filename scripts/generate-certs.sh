#!/usr/bin/env bash
#
# Generates the throwaway TLS material the fixtures use.
#
#   ca.pem / ca-key.pem                the test certificate authority
#   server-cert.pem / server-key.pem   a server certificate signed by that CA, with
#                                      subjectAltName DNS:localhost, IP:127.0.0.1
#   selfsigned-cert.pem / selfsigned-key.pem
#                                      a self-signed server certificate that no CA vouches for
#   client-cert.pem / client-key.pem   a client certificate signed by that CA, with
#                                      subject CN matching the mTLS account, for mutual TLS
#   impostor-cert.pem / impostor-key.pem
#                                      a client certificate signed by the same CA but with a
#                                      different CN, so the server trusts the chain and still
#                                      refuses the identity
#
# Nothing is generated that is already there and still fits: a certificate is kept as long as
# it chains to the current CA, and is reissued otherwise. Replacing the CA alone would silently
# invalidate the running fixtures, because the certificates are baked into their image, so the
# script never rotates the CA behind the certificates that depend on it.
#
# None of this is secret. The private keys live in the repository so that the fixtures and the
# client key stores can be rebuilt from a clean checkout without any manual steps.
set -euo pipefail

CERT_DIR="${1:-certs}"
DAYS="${CERT_DAYS:-3650}"

# The subject CN of the client certificate has to be the name of the account that demands it,
# because that is what the subject of the certificate is compared against.
CLIENT_CN="${CLIENT_CN:-pocmtls}"
IMPOSTOR_CN="${IMPOSTOR_CN:-impostor}"

command -v openssl >/dev/null 2>&1 || {
    echo "openssl is required" >&2
    exit 1
}

mkdir -p "$CERT_DIR"

# Whether the given certificate is signed by the CA in this directory.
signed_by_ca() {
    [ -f "$1" ] && openssl verify -CAfile "$CERT_DIR/ca.pem" "$1" >/dev/null 2>&1
}

if [ ! -f "$CERT_DIR/ca.pem" ] || [ ! -f "$CERT_DIR/ca-key.pem" ]; then
    echo "==> generating the test CA in $CERT_DIR/ca.pem"
    openssl req -x509 -newkey rsa:2048 -sha256 -days "$DAYS" -nodes \
        -keyout "$CERT_DIR/ca-key.pem" \
        -out "$CERT_DIR/ca.pem" \
        -subj "/CN=poc-mysql-test-ca/O=poc-mysql" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        2>/dev/null
else
    echo "==> keeping the existing test CA in $CERT_DIR/ca.pem"
fi

if ! signed_by_ca "$CERT_DIR/server-cert.pem"; then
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
else
    echo "==> keeping the existing server certificate"
fi

# A client certificate for mutual TLS. The subject carries the common name only, because
# REQUIRE SUBJECT compares the distinguished name of the peer certificate against the one the
# account was created with, and a single component leaves no room for a different ordering.
if ! signed_by_ca "$CERT_DIR/client-cert.pem"; then
    echo "==> generating the client certificate signed by that CA (CN=$CLIENT_CN)"
    openssl req -newkey rsa:2048 -sha256 -nodes \
        -keyout "$CERT_DIR/client-key.pem" \
        -out "$CERT_DIR/client.csr" \
        -subj "/CN=$CLIENT_CN" \
        2>/dev/null

    openssl x509 -req -in "$CERT_DIR/client.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" -CAcreateserial \
        -out "$CERT_DIR/client-cert.pem" -days "$DAYS" -sha256 \
        -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n') \
        2>/dev/null
    rm -f "$CERT_DIR/client.csr" "$CERT_DIR/ca.srl"
else
    echo "==> keeping the existing client certificate"
fi

# The same thing with a different CN. The chain is valid, so a server that only asks for
# REQUIRE X509 accepts the certificate; one that also binds the subject refuses the identity.
if ! signed_by_ca "$CERT_DIR/impostor-cert.pem"; then
    echo "==> generating the impostor client certificate signed by that CA (CN=$IMPOSTOR_CN)"
    openssl req -newkey rsa:2048 -sha256 -nodes \
        -keyout "$CERT_DIR/impostor-key.pem" \
        -out "$CERT_DIR/impostor.csr" \
        -subj "/CN=$IMPOSTOR_CN" \
        2>/dev/null

    openssl x509 -req -in "$CERT_DIR/impostor.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" -CAcreateserial \
        -out "$CERT_DIR/impostor-cert.pem" -days "$DAYS" -sha256 \
        -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n') \
        2>/dev/null
    rm -f "$CERT_DIR/impostor.csr" "$CERT_DIR/ca.srl"
else
    echo "==> keeping the existing impostor client certificate"
fi

if [ ! -f "$CERT_DIR/selfsigned-cert.pem" ]; then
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
else
    echo "==> keeping the existing self-signed server certificate"
fi

chmod 644 "$CERT_DIR"/*.pem
chmod 600 "$CERT_DIR"/ca-key.pem "$CERT_DIR"/server-key.pem "$CERT_DIR"/selfsigned-key.pem \
    "$CERT_DIR"/client-key.pem "$CERT_DIR"/impostor-key.pem

echo
echo "==> material:"
for f in ca.pem ca-key.pem server-cert.pem server-key.pem selfsigned-cert.pem selfsigned-key.pem \
         client-cert.pem client-key.pem impostor-cert.pem impostor-key.pem; do
    printf '    %-24s %s\n' "$f" "$(openssl x509 -in "$CERT_DIR/$f" -noout -subject 2>/dev/null || echo '(private key)')"
done
echo
echo "    CA subject : $(openssl x509 -in "$CERT_DIR/ca.pem" -noout -subject | sed 's/^subject=//')"
echo "    server SAN : $(openssl x509 -in "$CERT_DIR/server-cert.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' \n')"
echo "    client CN  : $(openssl x509 -in "$CERT_DIR/client-cert.pem" -noout -subject | sed 's/^subject=//')"
