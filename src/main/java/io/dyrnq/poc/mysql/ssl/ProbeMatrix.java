package io.dyrnq.poc.mysql.ssl;

import java.util.ArrayList;
import java.util.List;

/**
 * Derives what each {@link SslMode} is supposed to do against each configured server.
 *
 * <p>The expectations are <em>computed</em> from the documented rules rather than typed out as a
 * table of literal cells. The switch below therefore reads as the specification: it says what
 * {@code PREFERRED} must do when the server does and does not offer TLS, what {@code VERIFY_CA}
 * must do when the certificate is not trusted, and so on. The PoC then checks the running driver
 * against that derivation.
 */
public final class ProbeMatrix {

    private ProbeMatrix() {
    }

    /** The expectations for one mode against every configured server. */
    public static List<ProbeExpectation> forMode(ProbeConfig config, SslMode mode) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        for (ServerProfile profile : config.servers()) {
            ProbeCase testCase = ProbeCase.ofSslMode(profile.endpoint(), mode);
            expectations.add(expectationFor(profile, mode, testCase));
        }
        return expectations;
    }

    /**
     * The expectations for the deprecated property combinations.
     *
     * <p>Each combination is expected to behave exactly like the {@link SslMode} the
     * documentation says it translates to, against every server.
     */
    public static List<ProbeExpectation> forLegacyProperties(ProbeConfig config) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        for (LegacySslProperties legacy : LegacySslProperties.DOCUMENTED_COMBINATIONS) {
            SslMode equivalent = legacy.toSslMode();
            for (ServerProfile profile : config.servers()) {
                ProbeCase testCase = ProbeCase.ofLegacy(profile.endpoint(), legacy);
                expectations.add(expectationFor(profile, equivalent, testCase));
            }
        }
        return expectations;
    }

    /**
     * The cases that show what happens when a certificate-verifying mode has no CA to verify
     * against - a common misconfiguration that fails with a message that does not mention TLS.
     */
    public static List<ProbeExpectation> withoutTruststore(ProbeConfig config) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        for (ServerProfile profile : config.servers()) {
            if (!profile.tlsSupported() || !profile.certTrusted()) {
                continue;
            }
            for (SslMode mode : new SslMode[]{SslMode.VERIFY_CA, SslMode.VERIFY_IDENTITY}) {
                ProbeCase testCase = ProbeCase.withoutTruststore(profile.endpoint(), mode);
                expectations.add(ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CERTIFICATE));
            }
        }
        return expectations;
    }

    /**
     * The documented rules, applied to one server.
     *
     * @param mode     the mode under test
     * @param testCase the case to run, which may carry legacy properties instead of the mode
     */
    private static ProbeExpectation expectationFor(ServerProfile profile,
                                                    SslMode mode,
                                                    ProbeCase testCase) {
        return switch (mode) {
            // "Establish unencrypted connections" - unless the server refuses plaintext.
            case DISABLED -> profile.serverForcesTls()
                    ? ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_TLS)
                    : ProbeExpectation.connect(testCase, false);

            // "Establish encrypted connections if the server enabled them, otherwise fall back".
            case PREFERRED -> profile.tlsSupported()
                    ? ProbeExpectation.connect(testCase, true)
                    : ProbeExpectation.connect(testCase, false);

            // "Establish secure connections if the server enabled them, fail otherwise".
            case REQUIRED -> profile.tlsSupported()
                    ? ProbeExpectation.connect(testCase, true)
                    : ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_TLS);

            // "Like REQUIRED but additionally verify the server TLS certificate against the CA".
            case VERIFY_CA -> {
                if (!profile.tlsSupported()) {
                    yield ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_TLS);
                }
                if (!profile.certTrusted()) {
                    yield ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CERTIFICATE);
                }
                yield ProbeExpectation.connect(testCase, true);
            }

            // "Like VERIFY_CA, but additionally verify that the server certificate matches the host".
            case VERIFY_IDENTITY -> {
                if (!profile.tlsSupported()) {
                    yield ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_TLS);
                }
                if (!profile.certTrusted()) {
                    yield ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CERTIFICATE);
                }
                if (!profile.hostnameMatches()) {
                    yield ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_HOSTNAME);
                }
                yield ProbeExpectation.connect(testCase, true);
            }
        };
    }
}
