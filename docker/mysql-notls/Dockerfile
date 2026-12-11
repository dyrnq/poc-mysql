# MySQL with TLS switched off entirely, so that PREFERRED can be observed falling back to an
# unencrypted connection and REQUIRED can be observed failing.
#
# This needs MySQL 8.0: the --skip-ssl option was removed in 8.4, where TLS can no longer be
# disabled at all.
FROM mysql:8.0.46
