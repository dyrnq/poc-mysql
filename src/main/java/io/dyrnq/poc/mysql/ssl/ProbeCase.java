package io.dyrnq.poc.mysql.ssl;

/**
 * One verifiable scenario: a server, a way of configuring the client, and whether the CA
 * truststore is offered to the driver.
 *
 * @param label             a short human readable label used in reports
 * @param endpoint          the server to dial
 * @param mode              the {@link SslMode} under test, {@code null} for legacy combinations
 * @param legacy            the legacy property combination under test, {@code null} for
 *                          {@code sslMode} probes
 * @param useTruststore     whether the CA truststore is passed to the driver
 * @param clientCertificate the client certificate the driver is asked to present, which is what
 *                          decides the outcome against a server that demands one
 */
public record ProbeCase(String label,
                         ServerEndpoint endpoint,
                         SslMode mode,
                         LegacySslProperties legacy,
                         boolean useTruststore,
                         ClientCertificate clientCertificate) {

    /** A probe that drives the driver through the {@code sslMode} property. */
    public static ProbeCase ofSslMode(ServerEndpoint endpoint, SslMode mode) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name(),
                endpoint, mode, null, true, ClientCertificate.NONE);
    }

    /** A probe that drives the driver through the deprecated legacy properties. */
    public static ProbeCase ofLegacy(ServerEndpoint endpoint, LegacySslProperties legacy) {
        return new ProbeCase(endpoint.name() + " / " + legacy.describe(),
                endpoint, legacy.toSslMode(), legacy, true, ClientCertificate.NONE);
    }

    /**
     * A probe that deliberately withholds the CA truststore, to show what happens when a
     * certificate-verifying mode has nothing to verify against.
     */
    public static ProbeCase withoutTruststore(ServerEndpoint endpoint, SslMode mode) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name() + " (no truststore)",
                endpoint, mode, null, false, ClientCertificate.NONE);
    }

    /**
     * A probe that presents a client certificate, for the servers that demand one.
     */
    public static ProbeCase withClientCertificate(ServerEndpoint endpoint,
                                                  SslMode mode,
                                                  ClientCertificate clientCertificate) {
        return new ProbeCase(endpoint.name() + " / sslMode=" + mode.name()
                        + " / client certificate: " + clientCertificate.describe(),
                endpoint, mode, null, true, clientCertificate);
    }

    /** Whether this case drives the driver through the legacy properties. */
    public boolean isLegacy() {
        return legacy != null;
    }

    /** How the client was configured, for example {@code sslMode=VERIFY_CA}. */
    public String variant() {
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
