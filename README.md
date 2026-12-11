# poc-mysql

A proof of concept that turns the MySQL Connector/J `sslMode` documentation into something you
can run: an implementation of the five modes, a JDBC client that exercises them against servers
with deliberately different security properties, and a GitHub Actions pipeline that verifies every
case separately.

The point is not to show that TLS works. It is to show, per mode, **what the driver actually
does** - encrypted or not, authenticated or not, and what happens when the server does not play
along.

---

## The five modes

`sslMode` was introduced in Connector/J 8.0.13 and replaced the deprecated `useSSL`,
`requireSSL` and `verifyServerCertificate` properties. It is implemented here in
[`SslMode`](src/main/java/io/dyrnq/poc/mysql/ssl/SslMode.java), deliberately independent of
`com.mysql.cj.conf.PropertyDefinitions.SslMode` so that the expected behaviour is stated in one
readable place and the driver is then checked against it.

| Mode | Encryption | Certificate verified | Host verified | Behaviour when the server has no TLS |
|---|---|---|---|---|
| `DISABLED` | no | no | no | connects in plaintext |
| `PREFERRED` | if available | no | no | falls back to plaintext |
| `REQUIRED` | yes | no | no | **fails** |
| `VERIFY_CA` | yes | yes | no | **fails** |
| `VERIFY_IDENTITY` | yes | yes | yes | **fails** |

`PREFERRED` is the default for every server version.

### The deprecated properties

[`LegacySslProperties`](src/main/java/io/dyrnq/poc/mysql/ssl/LegacySslProperties.java) holds the
documented translation, and the pipeline checks that the driver really performs it:

| Legacy combination | Documented equivalent |
|---|---|
| `useSSL=false` | `DISABLED` |
| `useSSL=true, requireSSL=false, verifyServerCertificate=false` | `PREFERRED` |
| `useSSL=true, requireSSL=true, verifyServerCertificate=false` | `REQUIRED` |
| `useSSL=true, verifyServerCertificate=true` | `VERIFY_CA` |
| *(none)* | `PREFERRED` (the default) |

There is no legacy equivalent for `VERIFY_IDENTITY`. The legacy properties are ignored whenever
`sslMode` is set explicitly.

---

## What the matrix shows

Four fixture servers, each differing in exactly one security relevant property, so that every
column isolates one rule:

| Server | TLS | Certificate | Hostname | Enforces TLS |
|---|---|---|---|---|
| `tls-ca` | yes | signed by the test CA | matches | no |
| `tls-ca-alias` | yes | signed by the test CA | **does not match** (`127.0.0.2`) | no |
| `selfsigned` | yes | **self-signed** | matches | no |
| `notls` | **no** | - | - | no |
| `require-tls` | yes | signed by the test CA | matches | **yes** |

Running the whole matrix produces this, all 51 cases passing:

| Server | `DISABLED` | `PREFERRED` | `REQUIRED` | `VERIFY_CA` | `VERIFY_IDENTITY` |
|---|---|---|---|---|---|
| `tls-ca` | plaintext | encrypted | encrypted | encrypted | encrypted |
| `tls-ca-alias` | plaintext | encrypted | encrypted | encrypted | **rejected: hostname** |
| `selfsigned` | plaintext | encrypted | encrypted | **rejected: certificate** | **rejected: certificate** |
| `notls` | plaintext | plaintext | **rejected: no TLS** | **rejected: no TLS** | **rejected: no TLS** |
| `require-tls` | **rejected: insecure transport** | encrypted | encrypted | encrypted | encrypted |

Three findings are worth spelling out:

- **`REQUIRED` encrypts without authenticating.** Against the `selfsigned` server it connects
  happily. The traffic is encrypted but a man in the middle could be the one encrypting it. Only
  `VERIFY_CA` and `VERIFY_IDENTITY` establish who is on the other end.
- **`VERIFY_CA` and `VERIFY_IDENTITY` differ only in the host check.** Against `tls-ca-alias` the
  certificate still chains to the CA, so `VERIFY_CA` connects, while `VERIFY_IDENTITY` rejects it
  because the certificate does not cover `127.0.0.2`.
- **The client mode does not have the last word.** `require-tls` refuses plaintext connections on
  its own, so `DISABLED` fails there even though the driver was happy to send the password in
  clear. Conversely `notls` accepts the `PREFERRED` fallback in plaintext without complaining.

Encryption is never taken on the client's word for it. After connecting, the probe asks the server
itself - `SHOW SESSION STATUS LIKE 'Ssl_cipher'` - whether the session is running over TLS.

---

## Running it locally

Requirements: Docker, a JDK 21 and Maven.

```bash
./scripts/run-local.sh
```

The script generates the certificates, builds the fixture images, starts the servers, builds the
client truststore, runs the whole matrix and tears the servers down again. It prints one line per
case and exits non-zero if anything did not behave as documented.

To narrow it down:

```bash
./scripts/run-local.sh --mode=VERIFY_CA          # one mode against every server
./scripts/run-local.sh --server=selfsigned       # one server against every mode
./scripts/run-local.sh --no-legacy               # skip the deprecated properties
./scripts/run-local.sh --legacy-only             # only the deprecated properties
./scripts/run-local.sh --markdown=report.md      # write a Markdown report
```

`KEEP_CONTAINERS=1 ./scripts/run-local.sh` leaves the servers running for manual poking:

```bash
docker compose ps
docker compose exec tls-ca mysql -upoc -ppocpass pocdb -e "SHOW SESSION STATUS LIKE 'Ssl_cipher'"
```

### The truststore

Connector/J loads truststores through `java.security.KeyStore`, so a raw PEM file is **not**
accepted: `trustCertificateKeyStoreUrl` has to point at a JKS or PKCS12 file.
[`scripts/prepare-truststore.sh`](scripts/prepare-truststore.sh) does the conversion with
`keytool`, which is why a PEM CA is not enough on its own.

### The certificates

[`certs/`](certs/) holds throwaway TLS material for the fixtures, committed so that a fresh
checkout works without any setup. The private keys are not secrets and must never be reused
anywhere: they are published here on purpose, and they only ever guard a local test container.
[`scripts/generate-certs.sh`](scripts/generate-certs.sh) regenerates the whole set.

---

## The pipeline

[`.github/workflows/mysql-sslmode.yml`](.github/workflows/mysql-sslmode.yml) runs six
independent checks, each a separate job with its own result:

| Job | Verifies |
|---|---|
| `unit tests` | the enum semantics, the legacy translation table and the failure classification |
| `sslMode DISABLED` | `DISABLED` against every server |
| `sslMode PREFERRED` | `PREFERRED` against every server |
| `sslMode REQUIRED` | `REQUIRED` against every server |
| `sslMode VERIFY_CA` | `VERIFY_CA` against every server |
| `sslMode VERIFY_IDENTITY` | `VERIFY_IDENTITY` against every server |
| `deprecated properties` | that each legacy combination behaves like its documented equivalent |

`fail-fast` is off so that one broken expectation does not hide the others. Each job writes a
Markdown table into the run summary, and dumps the server logs if it fails.

The MySQL base image is cached between runs, so only the first job of a fresh cache pays for the
pull.

---

## Layout

```
src/main/java/io/dyrnq/poc/mysql/ssl/
  SslMode.java                 the five modes and their semantics
  LegacySslProperties.java     the deprecated properties and their documented translation
  ProbeMatrix.java             derives the expected outcome of every mode from the rules
  TlsProbe.java                performs one connection and classifies the result
  ProbeOutcome.java            connected/encrypted, and the three ways a connection can be refused
  TlsProbeRunner.java          the command line entry point
docker/mysql-*/Dockerfile      the three fixture images
docker-compose.yml             the four fixture servers
scripts/                       certificate, truststore and local run scripts
```

[`ProbeMatrix`](src/main/java/io/dyrnq/poc/mysql/ssl/ProbeMatrix.java) derives the expectations
from the documented rules rather than from a table of literal cells, so the switch inside it reads
as the specification. The probe then checks the running driver against that derivation.

---

## Notes

- **MySQL 8.0 is required for the `notls` fixture.** The `--skip-ssl` option was removed in MySQL
  8.4, where TLS can no longer be switched off at all. The other three fixtures work on any
  version.
- **`allowPublicKeyRetrieval=true` is set** because the `caching_sha2_password` accounts in the
  fixtures authenticate over a plaintext channel in the `DISABLED` and `PREFERRED`-fallback cases.
  Over a plaintext channel that means fetching the server's RSA public key without encryption, so
  do not carry this setting over to production.
- **Connector/J 8.4.0 is the default driver.** The newer 9.x line keeps the same `sslMode`
  semantics and still accepts the deprecated properties; build with
  `-Dmysql.connector.version=9.7.0` to run the same matrix against it.
