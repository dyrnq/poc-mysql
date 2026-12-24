# Test certificates

Throwaway TLS material for the fixture servers in `docker-compose.yml`.

**The private keys in this directory are not secrets and must never be reused.** They are
published on purpose so that a fresh checkout works without any setup, and they only ever guard a
local test container that nothing outside the machine can reach.

| File | Purpose |
|---|---|
| `ca.pem` | the test certificate authority, and the certificate the client truststore is built from |
| `ca-key.pem` | the CA's private key |
| `server-cert.pem` | the server certificate, signed by that CA, with `subjectAltName = DNS:localhost, IP:127.0.0.1` |
| `server-key.pem` | the server certificate's private key |
| `selfsigned-cert.pem` | a self-signed server certificate that no CA vouches for |
| `selfsigned-key.pem` | the self-signed certificate's private key |
| `client-cert.pem` | the client certificate for mutual TLS, signed by that CA, with subject `CN=pocmtls` and `extendedKeyUsage = clientAuth` |
| `client-key.pem` | the client certificate's private key |
| `client-misleading-san-cert.pem` | the account's own `CN=pocmtls`, but a `subjectAltName` of `DNS:impostor, IP:127.0.0.1` |
| `client-misleading-san-key.pem` | the misleading alternative name certificate's private key |
| `client-server-eku-cert.pem` | the account's own `CN=pocmtls`, but an `extendedKeyUsage` of `serverAuth` only |
| `client-server-eku-key.pem` | the server-only extended key usage certificate's private key |
| `client-no-eku-cert.pem` | the account's own `CN=pocmtls`, with no `extendedKeyUsage` extension at all |
| `client-no-eku-key.pem` | the certificate without an extended key usage's private key |
| `impostor-cert.pem` | a client certificate signed by the same CA, but issued to `CN=impostor` |
| `impostor-key.pem` | the impostor certificate's private key |
| `impostor-poc-san-cert.pem` | issued to `CN=impostor`, but carrying the account's `subjectAltName` of `DNS:pocmtls, IP:127.0.0.1` |
| `impostor-poc-san-key.pem` | the impostor certificate with the account's alternative name's private key |

Regenerate whatever is missing with:

```bash
./scripts/generate-certs.sh
```

The script never rotates the CA behind the certificates that depend on it: the CA, the server
certificate and the self-signed certificate are kept as they are, and only what no longer chains
to the CA is reissued. Replacing the CA on its own would invalidate the running fixtures,
because the certificates are baked into their image.

The `subjectAltName` on the server certificate is what makes the `tls-ca-alias` fixture work: the
CA still validates the certificate when the probe dials `127.0.0.2`, but the hostname check
fails, which is exactly the difference between `VERIFY_CA` and `VERIFY_IDENTITY`.

The client certificates are the subject of the mutual TLS fixture. All of them are signed by the
same CA, so the chain always validates; what they differ in is the subject, the subject alternative
name and the extended key usage.

| Certificate | Subject | Alternative name | Extended key usage | What the server makes of it |
|---|---|---|---|---|
| `client` | `CN=pocmtls` | - | `clientAuth` | the account's own certificate |
| `client-misleading-san` | `CN=pocmtls` | `DNS:impostor` | `clientAuth` | accepted - the alternative name is not read |
| `client-server-eku` | `CN=pocmtls` | - | `serverAuth` | **refused** - it cannot authenticate a client |
| `client-no-eku` | `CN=pocmtls` | - | none | accepted - no purpose is excluded |
| `impostor` | `CN=impostor` | - | `clientAuth` | accepted by `REQUIRE X509`, refused by `REQUIRE SUBJECT` |
| `impostor-poc-san` | `CN=impostor` | `DNS:pocmtls` | `clientAuth` | refused by `REQUIRE SUBJECT` - the alternative name is not read |

That is what separates the two accounts in
[`docker/mysql-mtls/init.sql`](../docker/mysql-mtls/init.sql): `REQUIRE SUBJECT '/CN=pocmtls'`
refuses the impostor, plain `REQUIRE X509` does not. The extended key usage is enforced before
either of them is consulted, because it is checked during the handshake.
