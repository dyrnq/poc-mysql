package io.dyrnq.poc.mysql.ssl;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/**
 * Performs a single connection attempt against a MySQL server and reports what actually
 * happened on the wire.
 *
 * <p>Encryption is not taken from the client's own word for it. After connecting, the probe asks
 * the server itself - {@code SHOW SESSION STATUS LIKE 'Ssl_cipher'} - whether the session is
 * running over TLS. That way a mode that claims to be encrypted but silently degraded to
 * plaintext still shows up as {@link ProbeOutcome#CONNECTED_PLAINTEXT}.
 */
public final class TlsProbe {

    private final ProbeConfig config;

    /** Creates a probe that reads its key stores and server profiles from the configuration. */
    public TlsProbe(ProbeConfig config) {
        this.config = config;
    }

    /** Runs a {@link ProbeCase} and returns the observed result. */
    public ProbeResult run(ProbeCase testCase) {
        ServerEndpoint endpoint = testCase.endpoint();
        String query = testCase.connectionProperties().entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue())
                .reduce((a, b) -> a + "&" + b)
                .orElse("");

        long start = System.nanoTime();
        Properties properties = new Properties();
        endpoint.baseConnectionProperties().forEach(properties::setProperty);

        KeyStoreSettings truststore = config.truststore();
        if (testCase.useTruststore() && truststore != null && !truststore.url().isBlank()) {
            properties.setProperty("trustCertificateKeyStoreUrl", truststore.url());
            properties.setProperty("trustCertificateKeyStorePassword", truststore.password());
            properties.setProperty("trustCertificateKeyStoreType", truststore.type());
        }

        // The client certificate is a property of the driver, not of the mode: the driver offers
        // it whenever the server asks for one, which it does only over TLS.
        KeyStoreSettings clientKeyStore = config.clientKeyStore(testCase.clientCertificate());
        if (clientKeyStore != null && !clientKeyStore.url().isBlank()) {
            properties.setProperty("clientCertificateKeyStoreUrl", clientKeyStore.url());
            properties.setProperty("clientCertificateKeyStorePassword", clientKeyStore.password());
            properties.setProperty("clientCertificateKeyStoreType", clientKeyStore.type());
        }

        String url = endpoint.jdbcUrl(query);
        try (Connection connection = DriverManager.getConnection(url, properties)) {
            String cipher = sessionStatus(connection, "Ssl_cipher");
            String tlsVersion = sessionStatus(connection, "Ssl_version");
            ProbeOutcome outcome = (cipher != null && !cipher.isBlank())
                    ? ProbeOutcome.CONNECTED_ENCRYPTED
                    : ProbeOutcome.CONNECTED_PLAINTEXT;
            return new ProbeResult(endpoint.name(), endpoint.host(), endpoint.port(),
                    testCase.variant(), testCase.mode(), outcome, cipher, tlsVersion, null,
                    elapsedMillis(start));
        } catch (Exception e) {
            // Connector/J reports a failed handshake as CJException, which is a RuntimeException
            // rather than a SQLException, so both have to be caught for the failure to be
            // classified rather than escaping as an unhandled error.
            ServerProfile profile = config.server(endpoint.name());
            ClientCertificate presented = effectiveClientCertificate(testCase);
            return new ProbeResult(endpoint.name(), endpoint.host(), endpoint.port(),
                    testCase.variant(), testCase.mode(),
                    classifyFailure(e, presented, profile),
                    null, null, rootMessage(e), elapsedMillis(start));
        }
    }

    /**
     * The certificate the driver is actually able to present.
     *
     * <p>A client certificate only travels inside the TLS handshake, so a mode that turns TLS
     * off leaves the client without one no matter what the key store holds. The account then
     * turns the client away, which is a different outcome from the one a rejected certificate
     * produces.
     */
    static ClientCertificate effectiveClientCertificate(ProbeCase testCase) {
        return testCase.mode() == SslMode.DISABLED ? ClientCertificate.NONE : testCase.clientCertificate();
    }

    /**
     * Reads a session status variable.
     *
     * @return the value, an empty string when the session is not using TLS, or {@code null} when
     *         the server does not expose the variable
     */
    private static String sessionStatus(Connection connection, String variable) {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SHOW SESSION STATUS LIKE '" + variable + "'")) {
            if (rs.next()) {
                return rs.getString(2);
            }
        } catch (SQLException e) {
            return null;
        }
        return null;
    }

    /**
     * Classifies a failed connection attempt.
     *
     * <p>The cause chain is scanned in several passes on purpose. A rejected certificate usually
     * surfaces as an {@code SSLHandshakeException} wrapping a
     * {@code CertPathValidatorException}, so a single pass that stopped at the outermost
     * exception would report every certificate problem as a generic TLS failure and lose the
     * distinction that makes this PoC worthwhile.
     */
    static ProbeOutcome classifyFailure(Throwable error) {
        return classifyFailure(error, ClientCertificate.NONE, null);
    }

    /**
     * Classifies a failed connection attempt, taking the mutual TLS context into account.
     *
     * @param error                         the failure to classify
     * @param clientCertificate             the client certificate the driver was asked to present
     * @param profile                       what the account demands, or {@code null} when it is
     *                                     not known
     */
    static ProbeOutcome classifyFailure(Throwable error,
                                        ClientCertificate clientCertificate,
                                        ServerProfile profile) {
        List<Throwable> causes = causeChain(error);
        boolean serverRequiresClientCertificate = profile != null && profile.requiresClientCertificate();
        boolean accountRequiresTls = profile != null && profile.accountRequiresTls();

        for (Throwable cause : causes) {
            String message = lowerCaseMessage(cause);
            if (message.contains("none of the certificate's dns or ip subject alternative name")
                    || message.contains("server identity verification failed")
                    || (message.contains("certificate") && message.contains("does not match")
                        && (message.contains("host") || message.contains("identity")))) {
                return ProbeOutcome.FAILED_HOSTNAME;
            }
        }

        for (Throwable cause : causes) {
            String message = lowerCaseMessage(cause);
            String type = cause.getClass().getName();
            if (type.contains("CertPathValidatorException")
                    || message.contains("unable to find valid certification path")
                    || message.contains("unable to find certification path")
                    || message.contains("pkix path building failed")
                    || message.contains("no truststore provided")) {
                return ProbeOutcome.FAILED_CERTIFICATE;
            }
        }

        // The server rejected the client certificate during the handshake. These are TLS alerts
        // that the client raises, so they have to be recognised before the generic TLS pass.
        for (Throwable cause : causes) {
            String message = lowerCaseMessage(cause);
            if (message.contains("bad_certificate")
                    || message.contains("unknown_ca")
                    || message.contains("certificate_required")
                    || message.contains("certificate_unknown")
                    // "A certificate was recognized, but was not acceptable for the requested
                    // purpose": the server verifies the client certificate against the
                    // "ssl_client" purpose, so a certificate that may only authenticate a server
                    // is refused here.
                    || message.contains("unsupported_certificate")) {
                return ProbeOutcome.FAILED_CLIENT_CERTIFICATE;
            }
        }

        for (Throwable cause : causes) {
            String message = lowerCaseMessage(cause);
            String type = cause.getClass().getName();
            if (type.contains("SSLHandshakeException")
                    || type.contains("SSLPeerUnverifiedException")
                    || type.contains("SSLException")
                    || message.contains("ssl connection error")
                    // The driver reports a server without TLS capability this way, rather than
                    // letting the handshake fail.
                    || message.contains("ssl connection required")
                    || message.contains("remote host terminated the handshake")
                    || message.contains("insecure transport are prohibited")) {
                return ProbeOutcome.FAILED_TLS;
            }
        }

        // The handshake was fine and the server refused the account. On an account that demands an
        // encrypted connection that means the connection was not encrypted, and the server says
        // so with an ordinary "access denied" - the same message a wrong password produces,
        // because the account is checked after the password.
        if (accountRequiresTls && mentionsAccessDenied(causes)) {
            return ProbeOutcome.FAILED_ACCOUNT_REQUIRES_TLS;
        }

        // The handshake was fine and the server refused the account. On an account that demands a
        // client certificate that means the certificate was missing or was not the one the
        // account calls for, because the only thing that differs between the cases is the
        // certificate the driver offers.
        if (serverRequiresClientCertificate
                && !clientCertificate.subjectMatchesAccount()
                && mentionsAccessDenied(causes)) {
            return ProbeOutcome.FAILED_CLIENT_CERTIFICATE;
        }

        return ProbeOutcome.FAILED_OTHER;
    }

    /** Whether the failure is the server refusing the account. */
    private static boolean mentionsAccessDenied(List<Throwable> causes) {
        for (Throwable cause : causes) {
            if (lowerCaseMessage(cause).contains("access denied for user")) {
                return true;
            }
        }
        return false;
    }

    /** The chain of causes, outermost first, without cycles. */
    private static List<Throwable> causeChain(Throwable error) {
        List<Throwable> chain = new ArrayList<>();
        Throwable current = error;
        while (current != null && chain.size() < 32 && !chain.contains(current)) {
            chain.add(current);
            current = current.getCause();
        }
        return chain;
    }

    private static String lowerCaseMessage(Throwable throwable) {
        String message = throwable.getMessage();
        return message == null ? "" : message.toLowerCase(Locale.ROOT);
    }

    /**
     * The most specific message available. The outermost exception is often a generic
     * "Communications link failure", so the innermost one usually says far more.
     */
    private static String rootMessage(Throwable error) {
        List<Throwable> chain = causeChain(error);
        for (Throwable cause : chain) {
            String message = cause.getMessage();
            if (message != null && !message.isBlank() && !message.contains("Communications link failure")) {
                return cause.getClass().getSimpleName() + ": " + message;
            }
        }
        Throwable first = chain.isEmpty() ? error : chain.get(0);
        return first.getClass().getSimpleName() + ": " + first.getMessage();
    }

    private static long elapsedMillis(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000L;
    }
}
