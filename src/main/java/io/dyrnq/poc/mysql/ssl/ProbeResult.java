package io.dyrnq.poc.mysql.ssl;

/**
 * The result of a single connection attempt.
 *
 * @param server        the label of the server that was dialled
 * @param host          the host that was dialled
 * @param port          the port that was dialled
 * @param variant       how the client was configured, for example {@code sslMode=VERIFY_CA}
 *                      or {@code useSSL=true, requireSSL=false}
 * @param mode          the {@link SslMode} under test, {@code null} for a legacy combination
 *                      that the documentation leaves without an equivalent
 * @param outcome       the classified outcome
 * @param cipher        the cipher the server reports, empty when the connection is plaintext
 * @param tlsVersion    the TLS version the server reports, empty when the connection is plaintext
 * @param errorMessage  the driver's error message, {@code null} when the attempt succeeded
 * @param durationMillis how long the attempt took
 */
public record ProbeResult(String server,
                          String host,
                          int port,
                          String variant,
                          SslMode mode,
                          ProbeOutcome outcome,
                          String cipher,
                          String tlsVersion,
                          String errorMessage,
                          long durationMillis) {

    /** Whether the attempt produced a usable connection. */
    public boolean connected() {
        return outcome.isConnected();
    }

    /** Whether the connection was actually encrypted on the wire. */
    public boolean encrypted() {
        return outcome.isEncrypted();
    }

    /** A short rendering of the outcome, including the cipher when there is one. */
    public String describeOutcome() {
        if (!outcome.isConnected()) {
            return outcome.name();
        }
        return outcome.name() + (cipher == null || cipher.isBlank() ? "" : " (" + cipher + ")");
    }
}
