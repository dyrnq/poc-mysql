-- The account that demands an encrypted connection of its own.
--
-- Unlike require_secure_transport=ON, which is a setting of the server and refuses every
-- unencrypted connection with a message of its own, REQUIRE SSL is a property of the account.
-- It is checked by acl_check_ssl() in sql/auth/sql_authentication.cc, which runs after the
-- password has been verified - so the password crosses the wire before the server refuses the
-- connection, and the refusal arrives as an ordinary "access denied".
--
-- The account is mounted into two fixtures:
--
--   account-ssl        the tls-ca server, which does offer TLS. Here only DISABLED produces an
--                      unencrypted connection, and the account turns it away.
--
--   account-ssl-notls  the notls server, which has no TLS at all. Here PREFERRED produces an
--                      unencrypted connection, because the client falls back to plaintext on its
--                      own, and the account turns that away too.
--
-- The 'poc' account on the very same servers accepts the same unencrypted connection with the
-- same password, so the refusal can only come from the account and not from the credentials.
--
-- The file is passed to mysqld with --init-file, so it runs on every start and stays idempotent.
-- It also creates the schema, because the entrypoint creates that after the temporary server has
-- already run this file.
CREATE DATABASE IF NOT EXISTS pocdb;

DROP USER IF EXISTS 'pocssl'@'%';
CREATE USER 'pocssl'@'%' IDENTIFIED BY 'pocpass' REQUIRE SSL;

GRANT SELECT ON pocdb.* TO 'pocssl'@'%';
