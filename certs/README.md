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

Regenerate the whole set with:

```bash
./scripts/generate-certs.sh
```

The `subjectAltName` on the server certificate is what makes the `tls-ca-alias` fixture work: the
CA still validates the certificate when the probe dials `127.0.0.2`, but the hostname check
fails, which is exactly the difference between `VERIFY_CA` and `VERIFY_IDENTITY`.
