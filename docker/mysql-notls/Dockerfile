# MySQL with TLS switched off entirely, so that PREFERRED can be observed falling back to an
# unencrypted connection and REQUIRED can be observed failing.
#
# This needs MySQL 8.0: the --skip-ssl option was removed in 8.4, where TLS can no longer be
# disabled at all. 8.0.46 is the last release of that series, and it went end of life on
# 2026-04-30, so this is as close to the end of the road as the fixture can get.
FROM mysql:8.0.46
