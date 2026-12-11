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
     * A client certificate signed by the same CA, but with a subject CN that does not match the
     * account. The chain is valid, so the server accepts the certificate and then refuses the
     * identity - which is the mirror image of what {@code VERIFY_IDENTITY} does on the client
     * side.
     */
    IMPOSTOR("mismatched CN");

    private final String description;

    ClientCertificate(String description) {
        this.description = description;
    }

    /** Whether this state presents a certificate to the server at all. */
    public boolean presentsCertificate() {
        return this != NONE;
    }

    /** A short rendering for the reports. */
    public String describe() {
        return description;
    }
}
