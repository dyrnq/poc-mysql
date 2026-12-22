# MySQL with TLS enabled, serving a self-signed certificate that no CA in the client
# truststore vouches for. The connection is encrypted but not authenticated, which is exactly
# the gap REQUIRED leaves open.
#
# 8.0.46 is the last release of the 8.0 series, which went end of life on 2026-04-30. This
# image could move to the 8.4 LTS line; the fixture set stays on 8.0 because the notls fixture
# needs --skip-ssl, which was removed in 8.4.
FROM mysql:8.0.46

USER root
COPY certs/selfsigned-cert.pem certs/selfsigned-key.pem /tmp/poc-certs/
RUN mkdir -p /certs \
 && cp /tmp/poc-certs/selfsigned-cert.pem /tmp/poc-certs/selfsigned-key.pem /certs/ \
 && chmod 644 /certs/selfsigned-cert.pem \
 && chmod 600 /certs/selfsigned-key.pem \
 && chown -R mysql:mysql /certs \
 && rm -rf /tmp/poc-certs
