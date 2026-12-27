package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.mysql.cj.exceptions.CJCommunicationsException;
import com.mysql.cj.exceptions.CJException;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Checks how a failure caused by the client certificate is told apart from the other failures.
 *
 * <p>Mutual TLS adds a second way for a connection to be refused: the handshake can succeed and
 * the account can still turn the client away, because the certificate it presented was not the
 * one the account asks for. That refusal arrives as an ordinary "access denied", so it is only
 * recognisable in the context of the server the probe was talking to.
 */
class ClientCertificateClassificationTest {

    /** A server whose account demands a client certificate. */
    private static ServerProfile demandsACertificate() {
        ServerEndpoint endpoint = new ServerEndpoint("mtls", "127.0.0.1", 13311, "pocmtls", "pocpass", "pocdb");
        return new ServerProfile("mtls", endpoint, true, true, true, false, false, true, true);
    }

    /** A server whose account makes no demand beyond the credentials. */
    private static ServerProfile ordinaryAccount() {
        ServerEndpoint endpoint = new ServerEndpoint("tls-ca", "127.0.0.1", 13307, "poc", "pocpass", "pocdb");
        return new ServerProfile("tls-ca", endpoint, true, true, true, false, false, false, false);
    }

    @Test
    @DisplayName("the server refusing the account is a client certificate failure when the account wants one")
    void accessDeniedOnAnAccountThatDemandsACertificate() {
        CJException error = new CJException("Access denied for user 'pocmtls'@'172.19.0.1' (using password: YES)");

        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, demandsACertificate()));
    }

    @Test
    @DisplayName("the same refusal on an ordinary account is not blamed on the certificate")
    void accessDeniedOnAnOrdinaryAccount() {
        CJException error = new CJException("Access denied for user 'poc'@'172.19.0.1' (using password: YES)");

        assertEquals(ProbeOutcome.FAILED_OTHER,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, ordinaryAccount()));
    }

    @Test
    @DisplayName("the certificate the account calls for is not blamed on the certificate")
    void accessDeniedDespiteTheRightCertificate() {
        // The account demanded a certificate, the driver presented the one the account asked for
        // and the connection was still refused. That is a problem with the grant, not with the
        // certificate, so the two must not be confused.
        CJException error = new CJException("Access denied for user 'pocmtls'@'172.19.0.1' (using password: YES)");

        assertEquals(ProbeOutcome.FAILED_OTHER,
                TlsProbe.classifyFailure(error, ClientCertificate.TRUSTED, demandsACertificate()));
    }

    @Test
    @DisplayName("a rejected client certificate is recognised from the TLS alert")
    void rejectedClientCertificate() {
        SSLHandshakeException handshake = new SSLHandshakeException("Received fatal alert: unknown_ca");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.TRUSTED, demandsACertificate()));
    }

    @Test
    @DisplayName("a certificate the server does not accept is recognised from the TLS alert")
    void badClientCertificate() {
        SSLHandshakeException handshake = new SSLHandshakeException("Received fatal alert: bad_certificate");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.TRUSTED, demandsACertificate()));
    }

    @Test
    @DisplayName("a server that insists on a certificate is recognised from the TLS alert")
    void clientCertificateRequired() {
        SSLHandshakeException handshake = new SSLHandshakeException("Received fatal alert: certificate_required");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, demandsACertificate()));
    }

    @Test
    @DisplayName("a certificate that is not usable for the purpose is recognised from the TLS alert")
    void certificateNotUsableForThePurpose() {
        // "A certificate was recognized, but was not acceptable for the requested purpose": the
        // server verifies the client certificate against the "ssl_client" purpose, and a
        // certificate that may only authenticate a server cannot serve that one.
        SSLHandshakeException handshake = new SSLHandshakeException(
                "Received fatal alert: unsupported_certificate");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CLIENT_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.TRUSTED_WITH_SERVER_EKU, demandsACertificate()));
    }

    @Test
    @DisplayName("a certificate that does not chain to a CA is still a certificate failure")
    void untrustedClientCertificate() {
        // The chain does not validate against the CA the server was given, which is a trust
        // problem rather than an identity problem.
        SSLHandshakeException handshake = new SSLHandshakeException(
                "PKIX path building failed: unable to find valid certification path to requested target");
        CJCommunicationsException error = new CJCommunicationsException("Communications link failure", handshake);

        assertEquals(ProbeOutcome.FAILED_CERTIFICATE,
                TlsProbe.classifyFailure(error, ClientCertificate.TRUSTED, demandsACertificate()));
    }

    @Test
    @DisplayName("a client certificate cannot travel over a plaintext connection")
    void certificateNeedsTls() {
        ServerEndpoint endpoint = new ServerEndpoint("mtls", "127.0.0.1", 13311, "pocmtls", "pocpass", "pocdb");
        ProbeCase disabled = ProbeCase.withClientCertificate(endpoint, SslMode.DISABLED, ClientCertificate.TRUSTED);
        ProbeCase required = ProbeCase.withClientCertificate(endpoint, SslMode.REQUIRED, ClientCertificate.TRUSTED);

        assertEquals(ClientCertificate.NONE, TlsProbe.effectiveClientCertificate(disabled));
        assertEquals(ClientCertificate.TRUSTED, TlsProbe.effectiveClientCertificate(required));
    }
}
