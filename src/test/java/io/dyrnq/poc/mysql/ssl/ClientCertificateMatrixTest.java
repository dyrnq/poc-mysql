package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Checks the expectations the mutual TLS matrix derives.
 *
 * <p>These are the rules the server applies, written out before the probe runs against it. The
 * interesting one is the difference between an account that merely asks for a certificate and one
 * that also binds the certificate to the account.
 */
class ClientCertificateMatrixTest {

    /** A configuration with one account that binds the subject and one that does not. */
    private static ProbeConfig config() {
        Properties props = new Properties();
        props.setProperty("server.mtls.requiresClientCertificate", "true");
        props.setProperty("server.mtls.requiresClientCertificateSubject", "true");
        props.setProperty("server.mtls-any.requiresClientCertificate", "true");
        props.setProperty("server.mtls-any.requiresClientCertificateSubject", "false");
        return ProbeConfig.from(props);
    }

    /** The expectation for one server, one mode and one client certificate. */
    private static ProbeExpectation expectation(String server,
                                                SslMode mode,
                                                ClientCertificate clientCertificate) {
        for (ProbeExpectation expectation : ProbeMatrix.forClientCertificates(config())) {
            ProbeCase testCase = expectation.testCase();
            if (testCase.endpoint().name().equals(server)
                    && testCase.mode() == mode
                    && testCase.clientCertificate() == clientCertificate) {
                return expectation;
            }
        }
        throw new AssertionError("no expectation for " + server + " / " + mode + " / " + clientCertificate);
    }

    @Test
    @DisplayName("the account that binds the subject accepts the certificate it names")
    void strictAccountAcceptsItsOwnCertificate() {
        ProbeExpectation expectation = expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.TRUSTED);

        assertEquals(Boolean.TRUE, expectation.expectConnected());
        assertEquals(Boolean.TRUE, expectation.expectEncrypted());
    }

    @Test
    @DisplayName("the account that binds the subject refuses a certificate issued to somebody else")
    void strictAccountRefusesAForeignCertificate() {
        ProbeExpectation expectation = expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.IMPOSTOR);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("an account that demands a certificate turns away a client that offers none")
    void accountDemandsACertificate() {
        ProbeExpectation expectation = expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.NONE);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("an account that only asks for a certificate accepts any certificate the CA signed")
    void laxAccountAcceptsAnyCertificateTheCaSigned() {
        // The manual is explicit about this: with REQUIRE X509 alone "the exact certificate,
        // issuer, and subject are not significant". The impostor certificate is signed by the
        // very same CA, so the account lets it in.
        ProbeExpectation expectation = expectation("mtls-any", SslMode.VERIFY_CA, ClientCertificate.IMPOSTOR);

        assertEquals(Boolean.TRUE, expectation.expectConnected());
        assertEquals(Boolean.TRUE, expectation.expectEncrypted());
    }

    @Test
    @DisplayName("an account that only asks for a certificate still turns away a client that offers none")
    void laxAccountStillNeedsACertificate() {
        ProbeExpectation expectation = expectation("mtls-any", SslMode.VERIFY_CA, ClientCertificate.NONE);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("a mode without TLS cannot satisfy an account that demands a certificate")
    void disabledModeCannotPresentACertificate() {
        for (ClientCertificate clientCertificate : ClientCertificate.values()) {
            ProbeExpectation expectation = expectation("mtls", SslMode.DISABLED, clientCertificate);

            assertEquals(Boolean.FALSE, expectation.expectConnected());
            assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
        }
    }

    @Test
    @DisplayName("the mode still decides whether the client validates the server")
    void theModeStillApplies() {
        // A client certificate does not make the client any more trusting: an untrusted server
        // certificate is still refused, whatever the client offers.
        Properties props = new Properties();
        props.setProperty("server.mtls.tls", "true");
        props.setProperty("server.mtls.trusted", "false");
        props.setProperty("server.mtls.requiresClientCertificate", "true");
        props.setProperty("server.mtls.requiresClientCertificateSubject", "true");

        for (ProbeExpectation expectation : ProbeMatrix.forClientCertificates(ProbeConfig.from(props))) {
            if (expectation.testCase().mode() == SslMode.VERIFY_CA
                    && expectation.testCase().clientCertificate() == ClientCertificate.TRUSTED) {
                assertEquals(Boolean.FALSE, expectation.expectConnected());
                assertEquals(ProbeOutcome.FAILED_CERTIFICATE, expectation.expectFailure());
                return;
            }
        }
        throw new AssertionError("no expectation for the untrusted server");
    }

    @Test
    @DisplayName("the ordinary matrix leaves the mutual TLS servers alone")
    void ordinaryMatrixSkipsTheMutualTlsServers() {
        for (ProbeExpectation expectation : ProbeMatrix.forMode(config(), SslMode.VERIFY_CA)) {
            String server = expectation.testCase().endpoint().name();
            assertTrue(!server.equals("mtls") && !server.equals("mtls-any"),
                    "the mutual TLS server " + server + " belongs to the other matrix");
        }
    }

    @Test
    @DisplayName("the matrix covers every mode and every certificate for both accounts")
    void theMatrixIsComplete() {
        List<ProbeExpectation> expectations = ProbeMatrix.forClientCertificates(config());

        assertEquals(2 * SslMode.values().length * ClientCertificate.values().length, expectations.size());
        assertTrue(expectations.stream().allMatch(e -> e.testCase().clientCertificate() != null));
        assertNotNull(expectation("mtls", SslMode.PREFERRED, ClientCertificate.TRUSTED));
    }
}
