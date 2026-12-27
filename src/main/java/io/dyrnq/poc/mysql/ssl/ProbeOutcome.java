package io.dyrnq.poc.mysql.ssl;

/**
 * The observable result of a single connection attempt.
 *
 * <p>The distinction between {@link #FAILED_CERTIFICATE}, {@link #FAILED_HOSTNAME} and
 * {@link #FAILED_TLS} is what turns a PoC into a verification: it shows <em>which</em> security
 * check rejected the connection rather than merely that something went wrong.
 */
public enum ProbeOutcome {

    /** Connected, and the server reports an active TLS cipher. */
    CONNECTED_ENCRYPTED,

    /** Connected without TLS. The server reports no cipher. */
    CONNECTED_PLAINTEXT,

    /** The server certificate could not be validated against the configured CA. */
    FAILED_CERTIFICATE,

    /** The certificate was trusted, but it does not match the host that was dialled. */
    FAILED_HOSTNAME,

    /** TLS could not be negotiated at all, for example because the server does not offer TLS. */
    FAILED_TLS,

    /**
     * The server refused the connection because the client did not present an acceptable client
     * certificate: none at all, or one the server does not accept.
     *
     * <p>This is the outcome that belongs to mutual TLS rather than to {@code sslMode}: the
     * decision was made by the server, not by the client.
     */
    FAILED_CLIENT_CERTIFICATE,

    /**
     * The account refused the connection because it was not encrypted ({@code REQUIRE SSL}).
     *
     * <p>The server reports this as an ordinary "access denied", the same message a wrong
     * password produces, because the account is checked after the password has been verified.
     */
    FAILED_ACCOUNT_REQUIRES_TLS,

    /** The attempt failed for a reason unrelated to TLS. */
    FAILED_OTHER;

    /** Whether this outcome represents a successful connection. */
    public boolean isConnected() {
        return this == CONNECTED_ENCRYPTED || this == CONNECTED_PLAINTEXT;
    }

    /** Whether this outcome represents a connection that is encrypted on the wire. */
    public boolean isEncrypted() {
        return this == CONNECTED_ENCRYPTED;
    }
}
