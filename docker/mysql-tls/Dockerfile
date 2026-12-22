# MySQL with TLS enabled, serving a certificate signed by the test CA in certs/ca.pem.
#
# The certificate is baked into the image rather than bind mounted so that mysqld always sees a
# private key it owns and that only it can read.
#
# 8.0.46 is the last release of the 8.0 series, which went end of life on 2026-04-30. This
# image could move to the 8.4 LTS line; the fixture set stays on 8.0 because the notls fixture
# needs --skip-ssl, which was removed in 8.4.
FROM mysql:8.0.46

USER root
COPY certs/ca.pem certs/server-cert.pem certs/server-key.pem /tmp/poc-certs/
RUN mkdir -p /certs \
 && cp /tmp/poc-certs/ca.pem /tmp/poc-certs/server-cert.pem /tmp/poc-certs/server-key.pem /certs/ \
 && chmod 644 /certs/ca.pem /certs/server-cert.pem \
 && chmod 600 /certs/server-key.pem \
 && chown -R mysql:mysql /certs \
 && rm -rf /tmp/poc-certs
