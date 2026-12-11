package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.mysql.cj.exceptions.CJCommunicationsException;
import com.mysql.cj.exceptions.CJException;
import java.io.IOException;
import java.security.cert.CertPathValidatorException;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Checks that a failed connection is classified by <em>what</em> rejected it.
 *
 * <p>These cases need no server: they pin down the classification that the end to end matrix
 * relies on to tell a certificate problem apart from a missing TLS capability.
 */
class FailureClassificationTest {

    @Test
    @DisplayName("a certificate that does not chain to a CA is a certificate failure")
    void untrustedCertificate() {
        SSLHandshakeException handshake = new SSLHandshakeException(
                "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: "
                        + "unable to find valid certification path to requested target");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CERTIFICATE, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a certificate path validator error is a certificate failure even on its own")
    void certPathValidatorException() {
        assertEquals(ProbeOutcome.FAILED_CERTIFICATE,
                TlsProbe.classifyFailure(new CertPathValidatorException("no anchor")));
    }

    @Test
    @DisplayName("a missing truststore is reported as a certificate failure")
    void missingTruststore() {
        CJException error = new CJException("No truststore provided to verify the Server certificate.");
        assertEquals(ProbeOutcome.FAILED_CERTIFICATE, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a certificate that does not match the host is a hostname failure")
    void hostnameMismatch() {
        CJException error = new CJException(
                "Server identity verification failed. None of the certificate's DNS or IP "
                        + "Subject Alternative Name entries matched the server hostname/IP");
        assertEquals(ProbeOutcome.FAILED_HOSTNAME, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a server that does not offer TLS is a TLS failure")
    void noTlsOnServer() {
        SSLHandshakeException handshake = new SSLHandshakeException("Remote host terminated the handshake");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_TLS, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a server that refuses insecure transports is a TLS failure")
    void serverRefusesPlaintext() {
        CJException error = new CJException(
                "Connections using insecure transport are prohibited while --require_secure_transport=ON.");
        assertEquals(ProbeOutcome.FAILED_TLS, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a server that does not offer TLS is reported by the driver as a TLS requirement")
    void serverWithoutTlsCapability() {
        // The driver detects this during the handshake and reports it as a plain connection
        // failure, so the wording has to be recognised explicitly.
        java.sql.SQLNonTransientConnectionException error =
                new java.sql.SQLNonTransientConnectionException(
                        "SSL Connection required, but not provided by server.");
        assertEquals(ProbeOutcome.FAILED_TLS, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("an unrelated failure is not mistaken for a TLS problem")
    void unrelatedFailure() {
        CJCommunicationsException error = new CJCommunicationsException(
                "Communications link failure", new IOException("Connection reset"));

        assertEquals(ProbeOutcome.FAILED_OTHER, TlsProbe.classifyFailure(error));
    }

    @Test
    @DisplayName("a certificate failure wrapped in a handshake error is not downgraded to a TLS failure")
    void nestedCertificateFailureKeepsItsClassification() {
        // The outer exception is an SSL failure, the inner one says exactly what went wrong.
        SSLHandshakeException handshake = new SSLHandshakeException(
                "Received fatal alert: certificate_unknown");
        handshake.initCause(new CertPathValidatorException("unable to find valid certification path"));

        assertEquals(ProbeOutcome.FAILED_CERTIFICATE, TlsProbe.classifyFailure(handshake));
    }
}
