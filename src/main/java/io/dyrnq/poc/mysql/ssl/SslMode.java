package io.dyrnq.poc.mysql.ssl;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * The {@code sslMode} connection property of MySQL Connector/J 8.0.13+.
 *
 * <p>This enum is a faithful, self-contained mirror of the documented semantics. It deliberately
 * does <em>not</em> reuse {@code com.mysql.cj.conf.PropertyDefinitions.SslMode} so that the PoC
 * can state the expected behaviour in one readable place and then check the driver against it.
 *
 * <p>Semantics, verbatim from the Connector/J documentation:
 *
 * <ul>
 *   <li>{@code DISABLED} - Establish unencrypted connections.</li>
 *   <li>{@code PREFERRED} - Establish encrypted connections if the server enabled them, otherwise
 *       fall back to unencrypted connections.</li>
 *   <li>{@code REQUIRED} - Establish secure connections if the server enabled them, fail
 *       otherwise.</li>
 *   <li>{@code VERIFY_CA} - Like {@code REQUIRED} but additionally verify the server TLS
 *       certificate against the configured Certificate Authority (CA) certificates.</li>
 *   <li>{@code VERIFY_IDENTITY} - Like {@code VERIFY_CA}, but additionally verify that the server
 *       certificate matches the host to which the connection is attempted.</li>
 * </ul>
 *
 * <p>The default for all server versions is {@code PREFERRED}.
 */
public enum SslMode {

    /** Establish unencrypted connections. */
    DISABLED(
            "Establish unencrypted connections",
            /* prefersEncryption = */ false,
            /* requiresEncryption = */ false,
            /* verifiesCertificate  = */ false,
            /* verifiesIdentity     = */ false),

    /** Establish encrypted connections if the server enabled them, otherwise fall back to unencrypted. */
    PREFERRED(
            "Establish encrypted connections if the server enabled them, "
                    + "otherwise fall back to unencrypted connections",
            true,
            false,
            false,
            false),

    /** Establish secure connections if the server enabled them, fail otherwise. */
    REQUIRED(
            "Establish secure connections if the server enabled them, fail otherwise",
            true,
            true,
            false,
            false),

    /** Like {@link #REQUIRED}, but additionally verify the server certificate against the CA. */
    VERIFY_CA(
            "Like REQUIRED but additionally verify the server TLS certificate "
                    + "against the configured Certificate Authority (CA) certificates",
            true,
            true,
            true,
            false),

    /** Like {@link #VERIFY_CA}, but additionally verify the certificate matches the host. */
    VERIFY_IDENTITY(
            "Like VERIFY_CA, but additionally verify that the server certificate "
                    + "matches the host to which the connection is attempted",
            true,
            true,
            true,
            true);

    private final String description;
    private final boolean prefersEncryption;
    private final boolean requiresEncryption;
    private final boolean verifiesCertificate;
    private final boolean verifiesIdentity;

    SslMode(String description,
            boolean prefersEncryption,
            boolean requiresEncryption,
            boolean verifiesCertificate,
            boolean verifiesIdentity) {
        this.description = description;
        this.prefersEncryption = prefersEncryption;
        this.requiresEncryption = requiresEncryption;
        this.verifiesCertificate = verifiesCertificate;
        this.verifiesIdentity = verifiesIdentity;
    }

    /** The documented one-line description of this mode. */
    public String description() {
        return description;
    }

    /**
     * Whether the client tries to establish an encrypted connection. {@code PREFERRED} does, but
     * tolerates falling back to an unencrypted connection; only {@link #DISABLED} never tries.
     */
    public boolean prefersEncryption() {
        return prefersEncryption;
    }

    /**
     * Whether the connection must be encrypted or the attempt must fail. This is the difference
     * between {@code PREFERRED} (best effort) and {@code REQUIRED} (mandatory).
     */
    public boolean requiresEncryption() {
        return requiresEncryption;
    }

    /** Whether the server certificate is validated against a CA. */
    public boolean verifiesCertificate() {
        return verifiesCertificate;
    }

    /** Whether the server certificate must additionally match the host we dialled. */
    public boolean verifiesIdentity() {
        return verifiesIdentity;
    }

    /**
     * Whether a failure of this mode is expected to surface as a rejected certificate rather
     * than as a missing TLS capability on the server.
     */
    public boolean authenticatesServer() {
        return verifiesCertificate;
    }

    /**
     * Parses a mode name, ignoring case and surrounding whitespace.
     *
     * @throws IllegalArgumentException if the value is not one of the five documented modes
     */
    public static SslMode from(String value) {
        if (value == null) {
            throw new IllegalArgumentException("sslMode must not be null, valid values: " + names());
        }
        String normalised = value.trim().toUpperCase(Locale.ROOT);
        for (SslMode mode : values()) {
            if (mode.name().equals(normalised)) {
                return mode;
            }
        }
        throw new IllegalArgumentException(
                "Unknown sslMode '" + value + "', valid values: " + names());
    }

    /** The five valid mode names, comma separated. */
    public static String names() {
        return Arrays.stream(values()).map(Enum::name).collect(Collectors.joining(", "));
    }
}
