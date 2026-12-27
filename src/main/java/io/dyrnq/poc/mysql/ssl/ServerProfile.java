package io.dyrnq.poc.mysql.ssl;

/**
 * A server together with the security properties that determine what each {@link SslMode} is
 * supposed to do against it.
 *
 * @param name             the label used in reports
 * @param endpoint         the server to dial
 * @param tlsSupported     whether the server offers TLS at all
 * @param certTrusted      whether the server certificate chains to the CA in the truststore
 * @param hostnameMatches  whether the server certificate covers the host that is dialled
 * @param serverForcesTls  whether the server rejects unencrypted connections
 *                         ({@code require_secure_transport=ON})
 * @param accountRequiresTls whether the account being authenticated demands an encrypted
 *                         connection of its own ({@code REQUIRE SSL}), independently of what the
 *                         server as a whole allows
 * @param requiresClientCertificate whether the account being authenticated demands a client
 *                         certificate ({@code REQUIRE X509})
 * @param requiresClientCertificateSubject whether the account also binds the certificate to
 *                         itself, so that only the certificate with the matching subject is
 *                         accepted ({@code REQUIRE SUBJECT})
 */
public record ServerProfile(String name,
                            ServerEndpoint endpoint,
                            boolean tlsSupported,
                            boolean certTrusted,
                            boolean hostnameMatches,
                            boolean serverForcesTls,
                            boolean accountRequiresTls,
                            boolean requiresClientCertificate,
                            boolean requiresClientCertificateSubject) {
}
