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
#   client-misleading-san-cert.pem     the account's own CN, but a subjectAltName that names
#   client-misleading-san-key.pem      somebody else: the server must not look at it
#   client-server-eku-cert.pem         the account's own CN, but an extendedKeyUsage that allows
#   client-server-eku-key.pem          the certificate to authenticate a server and nothing else
#   client-no-eku-cert.pem             the account's own CN, with no extendedKeyUsage at all: the
#   client-no-eku-key.pem              control for the certificate above
#   impostor-poc-san-cert.pem          somebody else's CN, but the subjectAltName of the
#   impostor-poc-san-key.pem           account: the server must not accept it on that basis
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

# Issues a client certificate signed by the CA.
#
#   $1 file name prefix, $2 subject CN, $3 the extensions to put on the certificate
issue_client_certificate() {
    local name="$1" cn="$2" extensions="$3"

    if signed_by_ca "$CERT_DIR/$name-cert.pem"; then
        echo "==> keeping the existing $name client certificate"
        return
    fi

    echo "==> generating the $name client certificate signed by that CA (CN=$cn)"
    openssl req -newkey rsa:2048 -sha256 -nodes \
        -keyout "$CERT_DIR/$name-key.pem" \
        -out "$CERT_DIR/$name.csr" \
        -subj "/CN=$cn" \
        2>/dev/null

    openssl x509 -req -in "$CERT_DIR/$name.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca-key.pem" -CAcreateserial \
        -out "$CERT_DIR/$name-cert.pem" -days "$DAYS" -sha256 \
        -extfile <(printf '%b' "$extensions") \
        2>/dev/null
    rm -f "$CERT_DIR/$name.csr" "$CERT_DIR/ca.srl"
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
CLIENT_EXT='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n'
issue_client_certificate client "$CLIENT_CN" "$CLIENT_EXT"

# The same thing with a different CN. The chain is valid, so a server that only asks for
# REQUIRE X509 accepts the certificate; one that also binds the subject refuses the identity.
issue_client_certificate impostor "$IMPOSTOR_CN" "$CLIENT_EXT"

# The account's own CN, but a subjectAltName that names somebody else. If the server looked at
# the subjectAltName of the client certificate, this one would be turned away; if it only reads
# the subject, it is indistinguishable from the plain client certificate.
issue_client_certificate client-misleading-san "$CLIENT_CN" \
    'subjectAltName=DNS:impostor,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n'

# The account's own CN, but an extendedKeyUsage that allows the certificate to authenticate a
# server and nothing else. A server that enforces the extended key usage refuses it as a client
# certificate, which is what this one does.
issue_client_certificate client-server-eku "$CLIENT_CN" \
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'

# The account's own CN, with no extendedKeyUsage at all. A certificate without that extension is
# not restricted to any purpose, so it serves every purpose - including authenticating a client.
# Together with the certificate above this shows that the refusal is about the extended key usage
# and about nothing else.
issue_client_certificate client-no-eku "$CLIENT_CN" \
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'

# Somebody else's CN, but the subjectAltName of the account. This is the mirror image of the
# certificate above: if the server took the identity from the subjectAltName it would let this
# one in as the account, and if it takes it from the subject it is refused.
issue_client_certificate impostor-poc-san "$IMPOSTOR_CN" \
    'subjectAltName=DNS:pocmtls,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n'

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
    "$CERT_DIR"/client-key.pem "$CERT_DIR"/impostor-key.pem \
    "$CERT_DIR"/client-misleading-san-key.pem "$CERT_DIR"/client-server-eku-key.pem \
    "$CERT_DIR"/client-no-eku-key.pem "$CERT_DIR"/impostor-poc-san-key.pem

echo
echo "==> material:"
for f in ca.pem ca-key.pem server-cert.pem server-key.pem selfsigned-cert.pem selfsigned-key.pem \
         client-cert.pem client-key.pem impostor-cert.pem impostor-key.pem \
         client-misleading-san-cert.pem client-misleading-san-key.pem \
         client-server-eku-cert.pem client-server-eku-key.pem \
         client-no-eku-cert.pem client-no-eku-key.pem \
         impostor-poc-san-cert.pem impostor-poc-san-key.pem; do
    printf '    %-32s %s\n' "$f" "$(openssl x509 -in "$CERT_DIR/$f" -noout -subject 2>/dev/null || echo '(private key)')"
done
echo
echo "    CA subject : $(openssl x509 -in "$CERT_DIR/ca.pem" -noout -subject | sed 's/^subject=//')"
echo "    server SAN : $(openssl x509 -in "$CERT_DIR/server-cert.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' \n')"
echo "    client CN  : $(openssl x509 -in "$CERT_DIR/client-cert.pem" -noout -subject | sed 's/^subject=//')"
