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
            if (profile.requiresClientCertificate()) {
                // What decides the outcome against this server is the client certificate, not the
                // mode, so it belongs to the mutual TLS matrix rather than to this one.
                continue;
            }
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
                if (profile.requiresClientCertificate()) {
                    continue;
                }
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
            if (!profile.tlsSupported() || !profile.certTrusted() || profile.requiresClientCertificate()) {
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
     * The expectations for the cases that send the deprecated properties alongside an explicit
     * {@code sslMode}.
     *
     * <p>The documentation is explicit: "the legacy properties are ignored if {@code sslMode} is
     * set explicitly". The expectation is therefore the one the mode alone produces - the same
     * derivation, with the deprecated properties added as a shadow that must not change anything.
     * A driver that let the deprecated properties win would show up here as a failure against a
     * server where the two disagree.
     */
    public static List<ProbeExpectation> forPrecedence(ProbeConfig config) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        for (ServerProfile profile : config.servers()) {
            if (profile.requiresClientCertificate()) {
                // What decides the outcome against this server is the client certificate, not
                // the way the client is configured, so it belongs to the other matrix.
                continue;
            }
            for (SslMode mode : SslMode.values()) {
                for (LegacySslProperties legacy : LegacySslProperties.DOCUMENTED_COMBINATIONS) {
                    ProbeCase testCase = ProbeCase.ofPrecedence(profile.endpoint(), mode, legacy);
                    expectations.add(expectationFor(profile, mode, testCase));
                }
            }
        }
        return expectations;
    }

    /**
     * The expectations for the servers whose account demands a client certificate.
     *
     * <p>This is the half of TLS that {@code sslMode} does not describe. The mode still decides
     * whether the client validates the server, but the server now also decides whether it accepts
     * the client, and that is what these cases vary.
     */
    public static List<ProbeExpectation> forClientCertificates(ProbeConfig config) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        for (ServerProfile profile : config.servers()) {
            if (!profile.requiresClientCertificate()) {
                continue;
            }
            for (SslMode mode : SslMode.values()) {
                for (ClientCertificate clientCertificate : ClientCertificate.values()) {
                    ProbeCase testCase = ProbeCase.withClientCertificate(
                            profile.endpoint(), mode, clientCertificate);
                    expectations.add(clientCertificateExpectation(
                            profile, mode, clientCertificate, testCase));
                }
            }
        }
        return expectations;
    }

    /**
     * The rules for a server that demands a client certificate.
     *
     * <p>The two sides are checked in the order they happen. The client first decides whether it
     * is willing to proceed at all, which is what the mode describes; only if it is does the
     * server get a say about the certificate.
     */
    private static ProbeExpectation clientCertificateExpectation(ServerProfile profile,
                                                                 SslMode mode,
                                                                 ClientCertificate clientCertificate,
                                                                 ProbeCase testCase) {
        // A client certificate only travels over TLS, so a mode that does not use TLS cannot
        // satisfy an account that demands one.
        boolean tlsWillBeUsed = mode != SslMode.DISABLED && profile.tlsSupported();
        if (!tlsWillBeUsed) {
            return ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CLIENT_CERTIFICATE);
        }

        ProbeExpectation clientSide = expectationFor(profile, mode, testCase);
        if (!Boolean.TRUE.equals(clientSide.expectConnected())) {
            return clientSide;
        }

        return switch (clientCertificate) {
            // The certificate says it may authenticate a server and nothing else. The server
            // verifies it against the "ssl_client" purpose and finds nothing that serves that
            // purpose, so it refuses the certificate during the handshake - before the account
            // is consulted at all, which is why this holds for the lax account too.
            case TRUSTED_WITH_SERVER_EKU -> ProbeExpectation.reject(testCase,
                    ProbeOutcome.FAILED_CLIENT_CERTIFICATE);
            // The subject is the one the account calls for, so the server lets the client in.
            // The alternative name of the certificate makes no difference: the account compares
            // the subject and nothing else, so a certificate that carries a misleading
            // alternative name is as good as the plain one. The same goes for a certificate with
            // no extended key usage, which is restricted to no purpose and so serves every one.
            case TRUSTED, TRUSTED_WITH_MISLEADING_SAN, TRUSTED_WITHOUT_EKU -> clientSide;
            // Nothing was offered, so the account that demands a certificate turns the client away.
            case NONE -> ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CLIENT_CERTIFICATE);
            // The certificate belongs to somebody else. Whether that matters depends on the
            // account: REQUIRE X509 only checks that the certificate was signed by the CA, so
            // unless the account also binds the subject, this certificate is good enough.
            // Carrying the account's own alternative name does not make it the account's: the
            // subject is still the one that is compared.
            case IMPOSTOR, IMPOSTOR_WITH_ACCOUNT_SAN -> profile.requiresClientCertificateSubject()
                    ? ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_CLIENT_CERTIFICATE)
                    : clientSide;
        };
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
        ProbeExpectation clientSide = switch (mode) {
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

        // The account may demand an encrypted connection of its own, whatever the server as a
        // whole allows. A connection that ends up unencrypted is refused by the account, so the
        // rule sits above the client side: the client decides, and then the account has the last
        // word about the result.
        if (Boolean.TRUE.equals(clientSide.expectConnected())
                && !Boolean.TRUE.equals(clientSide.expectEncrypted())
                && profile.accountRequiresTls()) {
            return ProbeExpectation.reject(testCase, ProbeOutcome.FAILED_ACCOUNT_REQUIRES_TLS);
        }
        return clientSide;
    }
}
