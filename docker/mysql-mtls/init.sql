-- The accounts that the mutual TLS fixture authenticates.
--
-- Both demand a client certificate, but they differ in how tightly the certificate is bound to
-- the account, which is the whole point of having two of them:
--
--   pocmtls   REQUIRE SUBJECT '/CN=pocmtls'
--             the client has to present a certificate whose subject is exactly this one
--
--   pocx509   REQUIRE X509
--             the client only has to present a certificate the CA in --ssl-ca signed. The
--             manual is explicit that "the exact certificate, issuer, and subject are not
--             significant", so any certificate that CA signed can authenticate as this account.
--
-- REQUIRE takes a list, but only of the options that carry a string: SUBJECT, ISSUER and CIPHER
-- can be combined with an optional AND. SSL, X509 and NONE are separate productions that cannot
-- be combined with anything, so "REQUIRE X509 AND SUBJECT '/CN=pocmtls'" is a syntax error.
-- REQUIRE SUBJECT asks for a valid client certificate anyway - it is what the subject is
-- compared against - so it alone is enough to bind the identity.
--
-- The accounts are dropped and created again on every start, because CREATE USER IF NOT EXISTS
-- leaves an existing account exactly as it is: a definition that changed in this file would
-- otherwise survive in the data directory and quietly contradict the file.
--
-- The file is passed to mysqld with --init-file, so it runs on every start and stays idempotent.
-- It also creates the schema and the grants, because the entrypoint creates those after the
-- temporary server has already run this file.
CREATE DATABASE IF NOT EXISTS pocdb;

DROP USER IF EXISTS 'pocmtls'@'%';
CREATE USER 'pocmtls'@'%' IDENTIFIED BY 'pocpass' REQUIRE SUBJECT '/CN=pocmtls';

DROP USER IF EXISTS 'pocx509'@'%';
CREATE USER 'pocx509'@'%' IDENTIFIED BY 'pocpass' REQUIRE X509;

GRANT SELECT ON pocdb.* TO 'pocmtls'@'%', 'pocx509'@'%';
