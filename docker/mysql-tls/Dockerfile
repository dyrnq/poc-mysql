# MySQL with TLS enabled, serving a certificate signed by the test CA in certs/ca.pem.
#
# The certificate is baked into the image rather than bind mounted so that mysqld always sees a
# private key it owns and that only it can read.
FROM mysql:8.0.46

USER root
COPY certs/ca.pem certs/server-cert.pem certs/server-key.pem /tmp/poc-certs/
RUN mkdir -p /certs \
 && cp /tmp/poc-certs/ca.pem /tmp/poc-certs/server-cert.pem /tmp/poc-certs/server-key.pem /certs/ \
 && chmod 644 /certs/ca.pem /certs/server-cert.pem \
 && chmod 600 /certs/server-key.pem \
 && chown -R mysql:mysql /certs \
 && rm -rf /tmp/poc-certs
