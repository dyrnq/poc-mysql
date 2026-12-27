package io.dyrnq.poc.mysql.ssl;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One verifiable scenario: a server, a way of configuring the client, and whether the CA
 * truststore is offered to the driver.
 *
 * @param label             a short human readable label used in reports
 * @param endpoint          the server to dial
 * @param mode              the {@link SslMode} that decides the expected outcome
 * @param legacy            the legacy property combination to send, {@code null} when none
 * @param useTruststore     whether the CA truststore is passed to the driver
 * @param clientCertificate the client certificate the driver is asked to present, which is what
 *                          decides the outcome against a server that demands one
 * @param sslModeExplicit   whether the {@code sslMode} property itself is sent. It is for every
 *                          probe that drives the driver through the mode, and it is what makes the
 *                          deprecated properties irrelevant: the documentation says they are
 *                          ignored when {@code sslMode} is set explicitly.
 */
public record ProbeCase(String label,
                         ServerEndpoint endpoint,
                         SslMode mode,
                         LegacySslProperties legacy,
                         boolean useTruststore,
                         ClientCertificate clientCertificate,
                         boolean sslModeExplicit) {

    /** A probe that drives the driver through the {@code sslMode} property. */
    public static ProbeCase ofSslMode(ServerEndpoint endpoint, SslMode mode) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name(),
                endpoint, mode, null, true, ClientCertificate.NONE, true);
    }

    /** A probe that drives the driver through the deprecated legacy properties. */
    public static ProbeCase ofLegacy(ServerEndpoint endpoint, LegacySslProperties legacy) {
        return new ProbeCase(endpoint.name() + " / " + legacy.describe(),
                endpoint, legacy.toSslMode(), legacy, true, ClientCertificate.NONE, false);
    }

    /**
     * A probe that sends the deprecated properties <em>and</em> an explicit {@code sslMode}.
     *
     * <p>The documentation says the deprecated properties are ignored when {@code sslMode} is set
     * explicitly, so the outcome has to be the one the mode alone produces. The case exists to
     * make that statement a test rather than a sentence.
     */
    public static ProbeCase ofPrecedence(ServerEndpoint endpoint,
                                         SslMode mode,
                                         LegacySslProperties legacy) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name() + " + " + legacy.describe(),
                endpoint, mode, legacy, true, ClientCertificate.NONE, true);
    }

    /**
     * A probe that deliberately withholds the CA truststore, to show what happens when a
     * certificate-verifying mode has nothing to verify against.
     */
    public static ProbeCase withoutTruststore(ServerEndpoint endpoint, SslMode mode) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name() + " (no truststore)",
                endpoint, mode, null, false, ClientCertificate.NONE, true);
    }

    /**
     * A probe that presents a client certificate, for the servers that demand one.
     */
    public static ProbeCase withClientCertificate(ServerEndpoint endpoint,
                                                  SslMode mode,
                                                  ClientCertificate clientCertificate) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name()
                        + " / client certificate: " + clientCertificate.describe(),
                endpoint, mode, null, true, clientCertificate, true);
    }

    /**
     * The connection properties the driver is configured with.
     *
     * <p>The {@code sslMode} property is only sent when it is explicit, so that a probe that
     * drives the driver through the deprecated properties really does leave {@code sslMode} unset.
     */
    public Map<String, String> connectionProperties() {
        Map<String, String> props = new LinkedHashMap<>();
        if (sslModeExplicit && mode != null) {
            props.put("sslMode", mode.name());
        }
        if (legacy != null) {
            props.putAll(legacy.toConnectionProperties());
        }
        return props;
    }

    /** How the client was configured, for example {@code sslMode=VERIFY_CA}. */
    public String variant() {
        if (legacy != null && sslModeExplicit) {
            return "sslMode=" + mode.name() + " + " + legacy.describe();
        }
        if (legacy != null) {
            return legacy.describe();
        }
        if (clientCertificate.presentsCertificate()) {
            return "sslMode=" + mode.name() + " / client certificate: "
                    + clientCertificate.describe();
        }
        if (!useTruststore) {
            return "sslMode=" + mode.name() + " (no truststore)";
        }
        return "sslMode=" + mode.name();
    }
}
