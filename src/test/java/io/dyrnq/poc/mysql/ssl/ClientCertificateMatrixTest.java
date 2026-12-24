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
    @DisplayName("the alternative name of the client certificate does not decide the outcome")
    void theAlternativeNameIsIgnored() {
        // The certificate carries the subject of the account but an alternative name that belongs
        // to somebody else. If the server read the alternative name it would turn this client
        // away, so being let in shows that it only ever looks at the subject.
        ProbeExpectation expectation =
                expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.TRUSTED_WITH_MISLEADING_SAN);

        assertEquals(Boolean.TRUE, expectation.expectConnected());
        assertEquals(Boolean.TRUE, expectation.expectEncrypted());
    }

    @Test
    @DisplayName("the extended key usage of the client certificate does decide the outcome")
    void theExtendedKeyUsageIsEnforced() {
        // The certificate says it may be used to authenticate a server and nothing else. The
        // server verifies the client certificate against the "ssl_client" purpose, which OpenSSL
        // sets on its own when it is the one doing the verifying, so this certificate cannot serve
        // that purpose and the handshake is refused.
        ProbeExpectation expectation =
                expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.TRUSTED_WITH_SERVER_EKU);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("a certificate with no extended key usage is good for every purpose")
    void aCertificateWithoutAnExtendedKeyUsageIsAccepted() {
        // The control for the certificate above. A certificate that carries no extended key usage
        // is not restricted to any purpose, so it serves the "ssl_client" purpose as well - which
        // shows that the refusal above is about the extended key usage and about nothing else.
        ProbeExpectation expectation =
                expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.TRUSTED_WITHOUT_EKU);

        assertEquals(Boolean.TRUE, expectation.expectConnected());
        assertEquals(Boolean.TRUE, expectation.expectEncrypted());
    }

    @Test
    @DisplayName("the extended key usage is enforced before the account is consulted")
    void theExtendedKeyUsageIsEnforcedBeforeTheAccountIsConsulted() {
        // The account that only asks for a certificate accepts anything the CA signed. It never
        // gets the chance to, though: the handshake fails over the extended key usage first.
        ProbeExpectation expectation =
                expectation("mtls-any", SslMode.VERIFY_CA, ClientCertificate.TRUSTED_WITH_SERVER_EKU);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("the alternative name cannot stand in for the subject")
    void theAlternativeNameCannotImpersonateTheAccount() {
        // The certificate belongs to somebody else but carries the alternative name of the
        // account. If the server took the identity from the alternative name it would let this
        // client in, so being turned away shows that the subject is what it compares.
        ProbeExpectation expectation =
                expectation("mtls", SslMode.VERIFY_CA, ClientCertificate.IMPOSTOR_WITH_ACCOUNT_SAN);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("an account that only asks for a certificate accepts every certificate the CA signed")
    void laxAccountAcceptsEveryCertificateTheCaSigned() {
        // REQUIRE X509 asks for a certificate that chains to the CA and nothing more, so the
        // subject and the alternative name of the certificate make no difference to it. The
        // extended key usage is the one thing that does not get that far: the server refuses such
        // a certificate during the handshake, before the account is consulted at all.
        for (ClientCertificate clientCertificate : ClientCertificate.values()) {
            if (clientCertificate == ClientCertificate.NONE
                    || clientCertificate == ClientCertificate.TRUSTED_WITH_SERVER_EKU) {
                continue;
            }
            ProbeExpectation expectation = expectation("mtls-any", SslMode.VERIFY_CA, clientCertificate);

            assertEquals(Boolean.TRUE, expectation.expectConnected(),
                    "the account only asks for a certificate, so it accepts " + clientCertificate);
        }
    }

    @Test
    @DisplayName("the outcome follows the purpose and the subject of the certificate")
    void theOutcomeFollowsThePurposeAndTheSubject() {
        // The rule the whole mutual TLS matrix rests on, in the order the server applies it: the
        // certificate has to be usable for authenticating a client, and then the account compares
        // the subject. The alternative name takes no part in either step.
        for (ProbeExpectation expectation : ProbeMatrix.forClientCertificates(config())) {
            ClientCertificate clientCertificate = expectation.testCase().clientCertificate();
            if (expectation.testCase().mode() == SslMode.DISABLED) {
                // A certificate cannot travel over a plaintext connection, whatever it says.
                continue;
            }
            String server = expectation.testCase().endpoint().name();
            boolean expected = clientCertificate.allowsClientAuthentication()
                    && (server.equals("mtls")
                            ? clientCertificate.subjectMatchesAccount()
                            : clientCertificate.presentsCertificate());

            assertEquals(expected, Boolean.TRUE.equals(expectation.expectConnected()),
                    server + " / " + clientCertificate);
        }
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
