# MySQL with TLS enabled, serving a self-signed certificate that no CA in the client
# truststore vouches for. The connection is encrypted but not authenticated, which is exactly
# the gap REQUIRED leaves open.
FROM mysql:8.0.46

USER root
COPY certs/selfsigned-cert.pem certs/selfsigned-key.pem /tmp/poc-certs/
RUN mkdir -p /certs \
 && cp /tmp/poc-certs/selfsigned-cert.pem /tmp/poc-certs/selfsigned-key.pem /certs/ \
 && chmod 644 /certs/selfsigned-cert.pem \
 && chmod 600 /certs/selfsigned-key.pem \
 && chown -R mysql:mysql /certs \
 && rm -rf /tmp/poc-certs
