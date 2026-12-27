package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Checks the rule that decides what happens when the deprecated properties and an explicit
 * {@code sslMode} are sent together.
 *
 * <p>The documentation says the deprecated properties are ignored when {@code sslMode} is set
 * explicitly. These tests pin down that the matrix expresses the rule that way: the shadow
 * properties are sent, and the expectation is the one the mode alone produces.
 */
class SslModePrecedenceTest {

    private static final ServerEndpoint ENDPOINT =
            new ServerEndpoint("tls-ca", "127.0.0.1", 13307, "poc", "pocpass", "pocdb");

    /** The expectation for one mode against one server, without any deprecated properties. */
    private static ProbeExpectation plain(SslMode mode) {
        for (ProbeExpectation expectation : ProbeMatrix.forMode(config(), mode)) {
            if (expectation.testCase().endpoint().name().equals("tls-ca")) {
                return expectation;
            }
        }
        throw new AssertionError("no expectation for " + mode);
    }

    /** The expectation for one mode with one deprecated combination sent alongside it. */
    private static ProbeExpectation shadowed(SslMode mode, LegacySslProperties legacy) {
        for (ProbeExpectation expectation : ProbeMatrix.forPrecedence(config())) {
            ProbeCase testCase = expectation.testCase();
            if (testCase.endpoint().name().equals("tls-ca")
                    && testCase.mode() == mode
                    && testCase.legacy().equals(legacy)) {
                return expectation;
            }
        }
        throw new AssertionError("no expectation for " + mode + " + " + legacy.describe());
    }

    /** A configuration that mirrors the shipped one: seven ordinary servers and two mutual TLS. */
    private static ProbeConfig config() {
        Properties props = new Properties();
        props.setProperty("server.tls-ca.tls", "true");
        props.setProperty("server.tls-ca.trusted", "true");
        props.setProperty("server.selfsigned.tls", "true");
        props.setProperty("server.selfsigned.trusted", "false");
        props.setProperty("server.notls.tls", "false");
        props.setProperty("server.account-ssl.tls", "true");
        props.setProperty("server.account-ssl.trusted", "true");
        props.setProperty("server.account-ssl.accountRequiresTls", "true");
        props.setProperty("server.account-ssl-notls.tls", "false");
        props.setProperty("server.account-ssl-notls.trusted", "false");
        props.setProperty("server.account-ssl-notls.accountRequiresTls", "true");
        props.setProperty("server.mtls.requiresClientCertificate", "true");
        props.setProperty("server.mtls-any.requiresClientCertificate", "true");
        return ProbeConfig.from(props);
    }

    @Test
    @DisplayName("the precedence case sends the mode and the deprecated properties together")
    void theCaseSendsBoth() {
        Map<String, String> props =
                ProbeCase.ofPrecedence(ENDPOINT, SslMode.VERIFY_CA,
                        new LegacySslProperties(Boolean.TRUE, null, Boolean.TRUE))
                        .connectionProperties();

        assertEquals("VERIFY_CA", props.get("sslMode"));
        assertEquals("true", props.get("useSSL"));
        assertEquals("true", props.get("verifyServerCertificate"));
    }

    @Test
    @DisplayName("a probe that drives the driver through the deprecated properties leaves sslMode unset")
    void theLegacyProbeLeavesSslModeUnset() {
        Map<String, String> props =
                ProbeCase.ofLegacy(ENDPOINT, new LegacySslProperties(Boolean.TRUE, null, Boolean.TRUE))
                        .connectionProperties();

        assertFalse(props.containsKey("sslMode"));
        assertEquals("true", props.get("useSSL"));
    }

    @Test
    @DisplayName("the deprecated properties change nothing when the mode is explicit")
    void theDeprecatedPropertiesChangeNothing() {
        // The documented rule, stated as a test: the outcome has to be the one the mode alone
        // produces, whichever deprecated combination is sent alongside it.
        for (SslMode mode : SslMode.values()) {
            ProbeExpectation expected = plain(mode);
            for (LegacySslProperties legacy : LegacySslProperties.DOCUMENTED_COMBINATIONS) {
                ProbeExpectation actual = shadowed(mode, legacy);

                assertEquals(expected.expectConnected(), actual.expectConnected(),
                        mode + " + " + legacy.describe());
                assertEquals(expected.expectEncrypted(), actual.expectEncrypted(),
                        mode + " + " + legacy.describe());
                assertEquals(expected.expectFailure(), actual.expectFailure(),
                        mode + " + " + legacy.describe());
            }
        }
    }

    @Test
    @DisplayName("the matrix pairs every mode with every deprecated combination")
    void theMatrixIsComplete() {
        List<ProbeExpectation> expectations = ProbeMatrix.forPrecedence(config());

        assertEquals(7 * SslMode.values().length * LegacySslProperties.DOCUMENTED_COMBINATIONS.size(),
                expectations.size());
        assertTrue(expectations.stream()
                .allMatch(e -> e.testCase().legacy() != null
                        && e.testCase().sslModeExplicit()));
    }

    @Test
    @DisplayName("the precedence matrix leaves the mutual TLS servers alone")
    void thePrecedenceMatrixSkipsTheMutualTlsServers() {
        for (ProbeExpectation expectation : ProbeMatrix.forPrecedence(config())) {
            assertTrue(!expectation.testCase().endpoint().name().equals("mtls")
                    && !expectation.testCase().endpoint().name().equals("mtls-any"),
                    "the mutual TLS server belongs to the other matrix");
        }
    }
}
