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
| `client-cert.pem` | the client certificate for mutual TLS, signed by that CA, with subject `CN=pocmtls` |
| `client-key.pem` | the client certificate's private key |
| `impostor-cert.pem` | a client certificate signed by the same CA, but issued to `CN=impostor` |
| `impostor-key.pem` | the impostor certificate's private key |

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

The two client certificates are the subject of the mutual TLS fixture. Both are signed by the
same CA, so the server accepts the chain in both cases; only the subject differs. That is what
separates the two accounts in [`docker/mysql-mtls/init.sql`](../docker/mysql-mtls/init.sql):
`REQUIRE SUBJECT '/CN=pocmtls'` refuses the impostor, plain `REQUIRE X509` does not.
