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

    private final String truststoreUrl;
    private final String truststorePassword;
    private final String truststoreType;

    /** Creates a probe that offers the given PKCS12 truststore to the driver. */
    public TlsProbe(String truststoreUrl, String truststorePassword) {
        this(truststoreUrl, truststorePassword, "PKCS12");
    }

    public TlsProbe(String truststoreUrl, String truststorePassword, String truststoreType) {
        this.truststoreUrl = truststoreUrl;
        this.truststorePassword = truststorePassword;
        this.truststoreType = truststoreType;
    }

    /** Runs a {@link ProbeCase} and returns the observed result. */
    public ProbeResult run(ProbeCase testCase) {
        ServerEndpoint endpoint = testCase.endpoint();
        String query;
        if (testCase.isLegacy()) {
            query = testCase.legacy().toConnectionProperties().entrySet().stream()
                    .map(e -> e.getKey() + "=" + e.getValue())
                    .reduce((a, b) -> a + "&" + b)
                    .orElse("");
        } else {
            query = "sslMode=" + testCase.mode().name();
        }

        long start = System.nanoTime();
        Properties properties = new Properties();
        endpoint.baseConnectionProperties().forEach(properties::setProperty);
        if (testCase.useTruststore() && truststoreUrl != null && !truststoreUrl.isBlank()) {
            properties.setProperty("trustCertificateKeyStoreUrl", truststoreUrl);
            properties.setProperty("trustCertificateKeyStorePassword", truststorePassword);
            properties.setProperty("trustCertificateKeyStoreType", truststoreType);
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
            return new ProbeResult(endpoint.name(), endpoint.host(), endpoint.port(),
                    testCase.variant(), testCase.mode(), classifyFailure(e), null, null,
                    rootMessage(e), elapsedMillis(start));
        }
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
     * <p>The cause chain is scanned in two passes on purpose. A rejected certificate usually
     * surfaces as an {@code SSLHandshakeException} wrapping a
     * {@code CertPathValidatorException}, so a single pass that stopped at the outermost
     * exception would report every certificate problem as a generic TLS failure and lose the
     * distinction that makes this PoC worthwhile.
     */
    static ProbeOutcome classifyFailure(Throwable error) {
        List<Throwable> causes = causeChain(error);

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

        return ProbeOutcome.FAILED_OTHER;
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
