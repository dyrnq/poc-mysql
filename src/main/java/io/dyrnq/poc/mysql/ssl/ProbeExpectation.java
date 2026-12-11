package io.dyrnq.poc.mysql.ssl;

/**
 * What a {@link ProbeCase} is supposed to do, and the check that decides whether the driver
 * behaved that way.
 *
 * @param testCase        the scenario under test
 * @param expectConnected whether the connection is expected to succeed, {@code null} to ignore
 * @param expectEncrypted whether the connection is expected to be encrypted, {@code null} to ignore
 * @param expectFailure   the expected failure classification, {@code null} when a connection is
 *                        expected to succeed
 */
public record ProbeExpectation(ProbeCase testCase,
                                Boolean expectConnected,
                                Boolean expectEncrypted,
                                ProbeOutcome expectFailure) {

    /** The connection is expected to succeed, encrypted or not. */
    public static ProbeExpectation connect(ProbeCase testCase, boolean encrypted) {
        return new ProbeExpectation(testCase, Boolean.TRUE, encrypted, null);
    }

    /** The connection is expected to be rejected with the given classification. */
    public static ProbeExpectation reject(ProbeCase testCase, ProbeOutcome kind) {
        return new ProbeExpectation(testCase, Boolean.FALSE, null, kind);
    }

    /** Whether the observed result matches this expectation. */
    public boolean matches(ProbeResult result) {
        if (expectConnected != null && expectConnected != result.connected()) {
            return false;
        }
        if (expectEncrypted != null && expectEncrypted != result.encrypted()) {
            return false;
        }
        return expectFailure == null || expectFailure == result.outcome();
    }

    /** A short rendering of the expectation, for example {@code connect, encrypted}. */
    public String describe() {
        if (Boolean.TRUE.equals(expectConnected)) {
            return "connect, " + (Boolean.TRUE.equals(expectEncrypted) ? "encrypted" : "plaintext");
        }
        return "reject with " + expectFailure;
    }
}
