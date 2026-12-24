package io.dyrnq.poc.mysql.ssl;

/**
 * The client certificate the driver is asked to present.
 *
 * <p>This is the dimension that mutual TLS adds, and it is independent of {@link SslMode}:
 * {@code sslMode} decides how the client validates the <em>server</em>, while the client
 * certificate decides whether the <em>server</em> accepts the client. A connection can therefore
 * be encrypted and one-sidedly authenticated, or encrypted and authenticated in both directions.
 */
public enum ClientCertificate {

    /** No client certificate is offered. */
    NONE("none"),

    /**
     * A client certificate signed by the CA the server trusts, with a subject CN that matches
     * the account being authenticated.
     */
    TRUSTED("matching CN"),

    /**
     * The same subject as {@link #TRUSTED}, but the certificate carries a subject alternative
     * name that belongs to somebody else.
     *
     * <p>If the server read the alternative name it would turn this client away; if it only reads
     * the subject, it cannot tell this certificate from {@link #TRUSTED}.
     */
    TRUSTED_WITH_MISLEADING_SAN("matching CN, SAN names impostor"),

    /**
     * The same subject as {@link #TRUSTED}, but the certificate says it may be used to
     * authenticate a server and nothing else.
     *
     * <p>This is the case that shows the extended key usage <em>is</em> enforced. The server
     * verifies the client certificate against the {@code ssl_client} purpose, and a certificate
     * that excludes {@code clientAuth} cannot serve that purpose, so the handshake is refused.
     */
    TRUSTED_WITH_SERVER_EKU("matching CN, server-only EKU"),

    /**
     * The same subject as {@link #TRUSTED}, but the certificate carries no extended key usage at
     * all.
     *
     * <p>A certificate without that extension is not restricted to any purpose, so it is the
     * control for {@link #TRUSTED_WITH_SERVER_EKU}: if the server refused this one as well, the
     * refusal would have to be about something other than the extended key usage.
     */
    TRUSTED_WITHOUT_EKU("matching CN, no EKU"),

    /**
     * A client certificate signed by the same CA, but with a subject CN that does not match the
     * account. The chain is valid, so the server accepts the certificate and then refuses the
     * identity - which is the mirror image of what {@code VERIFY_IDENTITY} does on the client
     * side.
     */
    IMPOSTOR("mismatched CN"),

    /**
     * The same subject as {@link #IMPOSTOR}, but the certificate carries the subject alternative
     * name of the account.
     *
     * <p>This is the mirror image of {@link #TRUSTED_WITH_MISLEADING_SAN}: if the server took
     * the identity from the alternative name it would let this client in as the account, and if it
     * takes it from the subject it is refused.
     */
    IMPOSTOR_WITH_ACCOUNT_SAN("mismatched CN, SAN names pocmtls");

    private final String description;

    ClientCertificate(String description) {
        this.description = description;
    }

    /** Whether this state presents a certificate to the server at all. */
    public boolean presentsCertificate() {
        return this != NONE;
    }

    /**
     * Whether the subject of the certificate is the one the account was created with.
     *
     * <p>This is what the account compares. The alternative name of the certificate takes no part
     * in it, which is what {@link #TRUSTED_WITH_MISLEADING_SAN} and
     * {@link #IMPOSTOR_WITH_ACCOUNT_SAN} demonstrate.
     */
    public boolean subjectMatchesAccount() {
        return switch (this) {
            case TRUSTED, TRUSTED_WITH_MISLEADING_SAN, TRUSTED_WITH_SERVER_EKU, TRUSTED_WITHOUT_EKU -> true;
            case NONE, IMPOSTOR, IMPOSTOR_WITH_ACCOUNT_SAN -> false;
        };
    }

    /**
     * Whether the certificate may be used to authenticate a client.
     *
     * <p>The server verifies the certificate against the {@code ssl_client} purpose, which
     * OpenSSL sets on its own when it is the one doing the verifying. A certificate that declares
     * an extended key usage that does not include {@code clientAuth} cannot serve that purpose,
     * and the server turns it away before the account is ever consulted. A certificate with no
     * extended key usage at all is not restricted to any purpose, so it passes.
     */
    public boolean allowsClientAuthentication() {
        return switch (this) {
            case TRUSTED_WITH_SERVER_EKU -> false;
            case NONE, TRUSTED, TRUSTED_WITH_MISLEADING_SAN, TRUSTED_WITHOUT_EKU, IMPOSTOR,
                 IMPOSTOR_WITH_ACCOUNT_SAN -> true;
        };
    }

    /** A short rendering for the reports. */
    public String describe() {
        return description;
    }
}
