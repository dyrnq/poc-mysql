# poc-mysql

A proof of concept that turns the MySQL Connector/J `sslMode` documentation into something you
can run: an implementation of the five modes, a JDBC client that exercises them against servers
with deliberately different security properties, and a GitHub Actions pipeline that verifies every
case separately.

The point is not to show that TLS works. It is to show, per mode, **what the driver actually
does** - encrypted or not, authenticated or not, and what happens when the server does not play
along.

The same idea is then applied to the half of TLS that `sslMode` does not describe: **mutual
TLS**, where the server also demands a certificate from the client. That half has its own
matrix, its own fixture account and its own findings.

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

There is no legacy equivalent for `VERIFY_IDENTITY`.

### Which one wins

The documentation says the deprecated properties "are ignored if `sslMode` is set explicitly".
That sentence used to stand here with nothing behind it: the matrix drove the driver through one
set of properties or the other, never both, so the rule was not measurable. It is now 140 cases
of its own - every mode sent together with every deprecated combination, with the expectation that
the outcome is the one the mode alone produces.

Each mode is sent with all four deprecated combinations. One case per mode is shown below - the
one where the two would have given the most different answer:

| `sslMode` | deprecated properties sent alongside | what they would have said | what actually happened |
|---|---|---|---|
| `DISABLED` | `useSSL=true, verifyServerCertificate=true` | `VERIFY_CA` - encrypted and verified | **plaintext** |
| `PREFERRED` | `useSSL=true, requireSSL=true` | `REQUIRED` - fail without TLS | **plaintext** against `notls` |
| `REQUIRED` | `useSSL=true, verifyServerCertificate=true` | `VERIFY_CA` - refuse an untrusted server | **encrypted** against `selfsigned` |
| `VERIFY_CA` | `useSSL=false` | `DISABLED` - plaintext | **encrypted and verified** |
| `VERIFY_IDENTITY` | `useSSL=true, requireSSL=false` | `PREFERRED` - no host check | **rejected** against `tls-ca-alias` |

The rule holds, and it holds the way the documentation describes it: `sslMode` does not merely
*override* the deprecated properties, it stops them from being read for the mode at all.
`com.mysql.cj.conf.DefaultPropertySet.initializeProperties()` asks whether `sslMode` was
explicitly set and jumps past the whole translation block when it was - the deprecated properties
are only consulted when `sslMode` is absent. Setting both is therefore not a conflict the driver
complains about; it is a silent no-op, which is worth knowing before you rely on it.

The matrix was checked against the opposite rule to make sure it can fail: with the deprecated
properties given precedence instead, 64 of the 140 cases fail.

---

## What the matrix shows

Five fixture servers, each differing in exactly one security relevant property, so that every
column isolates one rule:

| Server | TLS | Certificate | Hostname | Enforces TLS |
|---|---|---|---|---|
| `tls-ca` | yes | signed by the test CA | matches | no |
| `tls-ca-alias` | yes | signed by the test CA | **does not match** (`127.0.0.2`) | no |
| `selfsigned` | yes | **self-signed** | matches | no |
| `notls` | **no** | - | - | no |
| `require-tls` | yes | signed by the test CA | matches | **yes** |

Two more servers carry an account that demands an encrypted connection of its own. That is a
rule of the account rather than of the server, and it has its own
[section](#the-account-can-demand-tls-too) below.

Running the whole matrix produces this, all 71 cases of this run passing:

| Server | `DISABLED` | `PREFERRED` | `REQUIRED` | `VERIFY_CA` | `VERIFY_IDENTITY` |
|---|---|---|---|---|---|
| `tls-ca` | plaintext | encrypted | encrypted | encrypted | encrypted |
| `tls-ca-alias` | plaintext | encrypted | encrypted | encrypted | **rejected: hostname** |
| `selfsigned` | plaintext | encrypted | encrypted | **rejected: certificate** | **rejected: certificate** |
| `notls` | plaintext | plaintext | **rejected: no TLS** | **rejected: no TLS** | **rejected: no TLS** |
| `require-tls` | **rejected: insecure transport** | encrypted | encrypted | encrypted | encrypted |
| `account-ssl` | **rejected: account demands TLS** | encrypted | encrypted | encrypted | encrypted |
| `account-ssl-notls` | **rejected: account demands TLS** | **rejected: account demands TLS** | **rejected: no TLS** | **rejected: no TLS** | **rejected: no TLS** |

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
  And an account can have the last word of all - see below.

Encryption is never taken on the client's word for it. After connecting, the probe asks the server
itself - `SHOW SESSION STATUS LIKE 'Ssl_cipher'` - whether the session is running over TLS.

---

## The account can demand TLS too

`sslMode` describes what the **client** does. It says nothing about what the **account** accepts,
and the two are independent: a server can be perfectly happy with an unencrypted connection and
still refuse it for one particular account.

MySQL has two ways of saying "this connection has to be encrypted", and they are easy to confuse:

| | `require_secure_transport=ON` | `REQUIRE SSL` on the account |
|---|---|---|
| who decides | the server, for everybody | the account, for itself |
| when | before the password is sent | after the password has been verified |
| what the client sees | `Connections using insecure transport are prohibited while --require_secure_transport=ON.` | `Access denied for user 'pocssl'@'172.21.0.1' (using password: YES)` |

The second row is the one that costs time to diagnose. The account is checked after the
password, so the refusal arrives as an ordinary "access denied" - the very same message a wrong
password produces, and the same message an account with a missing grant produces. Nothing in the
message says that TLS was the problem at all.

The fixtures carry an account `pocssl`, created with `REQUIRE SSL`, on two servers:
`account-ssl` is the ordinary TLS server and `account-ssl-notls` is the one with TLS switched
off. The `poc` account on those very servers accepts the same plaintext connection with the same
password, which is what makes the refusal attributable to the account and to nothing else.

The matrix says:

| Server | `DISABLED` | `PREFERRED` | `REQUIRED` | `VERIFY_CA` | `VERIFY_IDENTITY` |
|---|---|---|---|---|---|
| `account-ssl` | **rejected: account demands TLS** | encrypted | encrypted | encrypted | encrypted |
| `account-ssl-notls` | **rejected: account demands TLS** | **rejected: account demands TLS** | **rejected: no TLS** | **rejected: no TLS** | **rejected: no TLS** |

Four findings are worth spelling out:

- **The account refuses what the client was happy to send.** `DISABLED` against `account-ssl`
  produces a perfectly good plaintext connection - and the account turns it away. The driver
  never gets a say in it, because the refusal happens on the server after the handshake.
- **`PREFERRED` is not safe against an account that demands TLS.** The mode says "encrypt if you
  can", and against a server without TLS the client falls back to plaintext on its own. The
  account then refuses the connection it got. `PREFERRED` does not mean "the server will sort it
  out".
- **The account does not change what the client does.** Against `account-ssl-notls`, `REQUIRED`
  and the verifying modes still fail with "SSL Connection required, but not provided by server" -
  the client gives up during the handshake, and the account is never consulted at all. The
  account only gets the last word when the client got as far as connecting.
- **The account check comes after the password.** The server verifies the password first and only
  then looks at what the account demands, so the password has already crossed the wire when the
  connection is refused. `acl_check_ssl()` in `sql/auth/sql_authentication.cc` is the function
  that does it, and the comment above its call site says why it is there:

  ```c
  /*
    OK. Let's check the SSL. Historically it was checked after the
    password, as an additional layer, not instead of the password (in
    which case it would've been a plugin too).
  */
  if (acl_check_ssl(thd, acl_user)) {
  ```

  The check itself is one line - `REQUIRE SSL` is `SSL_TYPE_ANY`, and any TLS at all is enough:

  ```c
  case SSL_TYPE_ANY:  /* Any kind of SSL is ok */
    return vio_type(vio) != VIO_TYPE_SSL;
  ```

The matrix was checked against the opposite rule to make sure it can fail: with the account rule
left out of the derivation, 18 of the 281 cases fail - six in the mode and deprecated matrices,
twelve in the precedence matrix.

---

## Mutual TLS: the other direction

`sslMode` describes one half of the TLS handshake only: how the **client validates the server**.
The other half - how the **server validates the client** - is a separate mechanism, and it is
what mutual TLS adds. A client certificate is a property of the driver, not of the mode: the
driver offers it whenever the server asks for one.

The `mtls` fixture is an ordinary TLS server with `--ssl-ca`, so it asks every client for a
certificate. It offers two accounts, and the difference between them is the whole point:

| Account | Created with | What it demands |
|---|---|---|
| `pocmtls` | `REQUIRE SUBJECT '/CN=pocmtls'` | a certificate whose subject is exactly this one |
| `pocx509` | `REQUIRE X509` | any certificate signed by the CA |

The client side of the matrix offers seven states: no certificate at all, and six certificates
that differ from the one issued for the account in exactly one way. Two accounts × five modes ×
seven certificates gives 70 cases.

| Client certificate | What differs from the plain one |
|---|---|
| none | nothing is offered |
| matching CN | - (the plain one) |
| matching CN, SAN names impostor | `subjectAltName = DNS:impostor, IP:127.0.0.1` |
| matching CN, server-only EKU | `extendedKeyUsage = serverAuth` |
| matching CN, no EKU | the `extendedKeyUsage` extension is absent |
| mismatched CN | the subject is `CN=impostor` |
| mismatched CN, SAN names pocmtls | the subject is `CN=impostor` and `subjectAltName = DNS:pocmtls, IP:127.0.0.1` |

Every one of them is signed by the same CA, so the chain always validates. What the matrix
varies is only what the certificate *says*.

Against the account that binds the subject (`pocmtls`):

| Client certificate | `DISABLED` | `PREFERRED` … `VERIFY_IDENTITY` |
|---|---|---|
| none | **rejected: client certificate** | **rejected: client certificate** |
| matching CN | **rejected: client certificate** | encrypted, authenticated |
| matching CN, SAN names impostor | **rejected: client certificate** | encrypted, authenticated |
| matching CN, server-only EKU | **rejected: client certificate** | **rejected: client certificate** |
| matching CN, no EKU | **rejected: client certificate** | encrypted, authenticated |
| mismatched CN | **rejected: client certificate** | **rejected: client certificate** |
| mismatched CN, SAN names pocmtls | **rejected: client certificate** | **rejected: client certificate** |

Against the account that only asks for a certificate (`pocx509`):

| Client certificate | `DISABLED` | `PREFERRED` … `VERIFY_IDENTITY` |
|---|---|---|
| none | **rejected: client certificate** | **rejected: client certificate** |
| matching CN | **rejected: client certificate** | encrypted, authenticated |
| matching CN, SAN names impostor | **rejected: client certificate** | encrypted, authenticated |
| matching CN, server-only EKU | **rejected: client certificate** | **rejected: client certificate** |
| matching CN, no EKU | **rejected: client certificate** | encrypted, authenticated |
| mismatched CN | **rejected: client certificate** | encrypted, authenticated |
| mismatched CN, SAN names pocmtls | **rejected: client certificate** | encrypted, authenticated |

Six findings are worth spelling out:

- **A client certificate cannot travel over a plaintext connection.** It only exists inside the
  TLS handshake, so `DISABLED` can never satisfy an account that demands one - the driver has
  nothing to present and the account turns the client away.
- **`REQUIRE X509` alone does not bind the certificate to the account.** The manual is explicit
  about it: with `REQUIRE X509` "the exact certificate, issuer, and subject are not significant.
  The only requirement is that it should be possible to verify its signature using one of the CA
  certificates". The impostor certificate is signed by that very CA, so the account lets it in -
  it authenticates a client as *somebody*, not as *this user*. `REQUIRE SUBJECT` is what binds
  the identity, and only the account that uses it refuses the impostor.
  ([MySQL manual](https://dev.mysql.com/doc/refman/8.4/en/create-user.html))
- **`REQUIRE` takes a list, but only of the three options that carry a string.** `SUBJECT`,
  `ISSUER` and `CIPHER` can be combined with an optional `AND`, which is what the manual shows:
  `REQUIRE SUBJECT '...' AND ISSUER '...'`. `SSL`, `X509` and `NONE` are separate productions
  that cannot be combined with anything, so the obvious way to write the strict account -
  `REQUIRE X509 AND SUBJECT '/CN=pocmtls'` - is a syntax error (1064, near `AND`), and so is
  `REQUIRE SSL AND X509`. `REQUIRE SUBJECT` asks for a valid client certificate anyway, since
  that is what the subject is compared against, so it alone does the job.

  The same trap sits in the fixture itself: `CREATE USER IF NOT EXISTS` leaves an existing
  account exactly as it is, so an account whose definition changed in the init file keeps the
  old one in the data directory. The fixture drops and recreates the accounts on every start for
  exactly that reason.
- **The mode still decides how much the client trusts the server.** Presenting a client
  certificate does not make the client any more trusting: against a server whose certificate does
  not chain to the CA, `VERIFY_CA` and `VERIFY_IDENTITY` still refuse the connection.
- **The server never reads the subject alternative name of the client certificate.** Two
  certificates show this from both sides. One that carries the account's own subject but names
  somebody else in its alternative name is let in, and one that belongs to somebody else but
  carries the account's alternative name is refused. The identity comes from the subject and from
  nothing else, so an alternative name cannot buy a client an account it does not have.

  The source agrees: `vio/viosslfactories.cc` builds the server's SSL object through
  `new_VioSSLAcceptorFd`, which passes `server_host = nullptr`. The calls that would make the
  server compare the alternative name - `X509_VERIFY_PARAM_set1_host()` and
  `X509_VERIFY_PARAM_set1_ip_asc()` - are guarded by `assert(is_client)` in the server's own
  code path, so they are never reached.
- **The server does enforce the extended key usage.** A certificate whose only extended key usage
  is `serverAuth` is turned away during the handshake, with the TLS alert
  `unsupported_certificate` - "a certificate was recognized, but was not acceptable for the
  requested purpose". The reason is not in MySQL but in OpenSSL, which sets the purpose of the
  verification itself, according to the role the SSL object plays:

  ```c
  /* ssl/ssl_cert.c, in ssl_verify_cert_chain() */
  X509_STORE_CTX_set_default(ctx, s->server ? "ssl_client" : "ssl_server");
  ```

  A server that verifies a client therefore requires the `clientAuth` purpose, and a certificate
  that says it may only authenticate a server cannot serve it. The certificate with *no* extended
  key usage at all is let in, which is the control that shows the refusal is about that extension
  and about nothing else.

  Two things follow from the role being automatic. The refusal happens during the handshake, so it
  happens before the account is consulted - which is why even the account that accepts any
  certificate the CA signed turns this one away. And the same rule runs the other way: a client
  verifying a server requires the `serverAuth` purpose.

  This is worth stating against the expectation the source alone suggests. Reading
  `viosslfactories.cc` gives no sign of the purpose ever being set, and MySQL calls neither
  `SSL_CTX_set_purpose()` nor `SSL_set_purpose()`, so the natural conclusion is that the extended
  key usage is not enforced. The measurement says otherwise: it is enforced, by OpenSSL, and the
  matrix is what turned that assumption into a red test.

---

## Running it locally

Requirements: Docker, a JDK 21 and Maven.

```bash
./scripts/run-local.sh
```

The script generates the certificates, builds the fixture images, starts the servers, builds the
client key stores, runs the matrix (the 71 cases that do not involve a client certificate) and
tears the servers down again. It prints one line per case and exits non-zero if anything did not
behave as documented.

The other 70 cases - the ones that present a client certificate - are a separate run, because
they only make sense against the `mtls` fixture and their expectations are derived differently:

```bash
./scripts/run-local.sh --client-certs-only
```

And the 140 cases that send the deprecated properties alongside an explicit `sslMode` are a third:

```bash
./scripts/run-local.sh --precedence-only
```

Between them the three runs are the 281 cases the pipeline covers.

To narrow it down:

```bash
./scripts/run-local.sh --mode=VERIFY_CA          # one mode against every server
./scripts/run-local.sh --server=selfsigned       # one server against every mode
./scripts/run-local.sh --no-legacy               # skip the deprecated properties
./scripts/run-local.sh --legacy-only             # only the deprecated properties
./scripts/run-local.sh --client-certs-only       # only the mutual TLS cases
./scripts/run-local.sh --precedence-only         # only the deprecated-vs-sslMode cases
./scripts/run-local.sh --markdown=report.md      # write a Markdown report
```

`KEEP_CONTAINERS=1 ./scripts/run-local.sh` leaves the servers running for manual poking:

```bash
docker compose ps
docker compose exec tls-ca mysql -upoc -ppocpass pocdb -e "SHOW SESSION STATUS LIKE 'Ssl_cipher'"
```

### The key stores

Connector/J loads key stores through `java.security.KeyStore`, so a raw PEM file is **not**
accepted: `trustCertificateKeyStoreUrl` and `clientCertificateKeyStoreUrl` have to point at a JKS
or PKCS12 file. [`scripts/prepare-keystores.sh`](scripts/prepare-keystores.sh) does the
conversion with `keytool`, which is why a PEM CA is not enough on its own. It builds seven
stores under `target/keystores/`:

| Store | Contents |
|---|---|
| `truststore.p12` | the CA, so the driver can validate the server certificate |
| `client.p12` | the client certificate and its key, for mutual TLS |
| `client-misleading-san.p12` | the account's own CN, with a `subjectAltName` that names somebody else |
| `client-server-eku.p12` | the account's own CN, with an `extendedKeyUsage` of `serverAuth` only |
| `client-no-eku.p12` | the account's own CN, with no `extendedKeyUsage` at all |
| `impostor.p12` | the same, with a certificate whose CN does not match the account |
| `impostor-poc-san.p12` | somebody else's CN, with the `subjectAltName` of the account |

### The certificates

[`certs/`](certs/) holds throwaway TLS material for the fixtures, committed so that a fresh
checkout works without any setup. The private keys are not secrets and must never be reused
anywhere: they are published here on purpose, and they only ever guard a local test container.
[`scripts/generate-certs.sh`](scripts/generate-certs.sh) regenerates whatever is missing, and
reissues whatever no longer chains to the CA - it never rotates the CA behind the certificates
that depend on it, because that would silently invalidate the running fixtures.

---

## The pipeline

[`.github/workflows/mysql-sslmode.yml`](.github/workflows/mysql-sslmode.yml) runs nine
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
| `client certificates` | the mutual TLS matrix: every mode against every client certificate |
| `sslMode precedence` | that the deprecated properties change nothing when `sslMode` is set |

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
  ProbeOutcome.java            connected/encrypted, and the ways a connection can be refused
  ProbeCase.java               one scenario: a server, a client configuration, a certificate
  ClientCertificate.java       the client certificate the driver presents
  ServerProfile.java           what a server offers and what its account demands
  TlsProbeRunner.java          the command line entry point
docker/mysql-*/Dockerfile      the three fixture images
docker/mysql-mtls/init.sql     the two accounts that demand a client certificate
docker/accounts/init.sql       the account that demands an encrypted connection
docker-compose.yml             the fixture servers
scripts/                       certificate, key store and local run scripts
```

[`ProbeMatrix`](src/main/java/io/dyrnq/poc/mysql/ssl/ProbeMatrix.java) derives the expectations
from the documented rules rather than from a table of literal cells, so the switch inside it reads
as the specification. The probe then checks the running driver against that derivation.

---

## Notes

- **MySQL 8.0 is required for the `notls` fixture.** The `--skip-ssl` option was removed in MySQL
  8.4, where TLS can no longer be switched off at all. The other fixtures work on any version.
- **The fixtures are pinned to `mysql:8.0.46`, the last release of the 8.0 series.** The 8.0
  line reached end of life on 2026-04-30, so that image no longer receives fixes from Oracle.
  The pin is a deliberate trade: 8.0 is the newest version in which TLS can still be switched
  off, which is exactly what the `notls` fixture needs to exist. Everything else could move to
  the 8.4 LTS line tomorrow; the `notls` fixture is what holds the project on 8.0.
- **The client certificate is a driver property, not a mode.** Connector/J offers the certificate
  whenever the server asks for one, so it is passed as
  `clientCertificateKeyStoreUrl` / `clientCertificateKeyStorePassword` / `clientCertificateKeyStoreType`.
  There is no `sslMode` value that switches it on.
- **A server that demands a client certificate does not fail the handshake.** MySQL does not set
  `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, so the TLS handshake completes even when the client presents
  no certificate; the account rejects it afterwards. That is why the refusal shows up as an
  ordinary "access denied" and has to be recognised in the context of the account.
- **`allowPublicKeyRetrieval=true` is set** because the `caching_sha2_password` accounts in the
  fixtures authenticate over a plaintext channel in the `DISABLED` and `PREFERRED`-fallback cases.
  Over a plaintext channel that means fetching the server's RSA public key without encryption, so
  do not carry this setting over to production.
- **Connector/J 8.4.0 is the default driver.** The newer line keeps the same `sslMode` semantics
  and still accepts the deprecated properties. The whole matrix - all 281 cases - was run against
  26.10.0 as well, and every case behaved identically; build with
  `-Dmysql.connector.version=26.10.0` to run it against that driver.
