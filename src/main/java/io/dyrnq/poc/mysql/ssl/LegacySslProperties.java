package io.dyrnq.poc.mysql.ssl;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The deprecated {@code useSSL} / {@code requireSSL} / {@code verifyServerCertificate} connection
 * properties, together with the translation into {@link SslMode} that the Connector/J
 * documentation prescribes.
 *
 * <p>Documented rules:
 *
 * <ul>
 *   <li>{@code useSSL=false} is translated to {@code sslMode=DISABLED}</li>
 *   <li>{@code {useSSL=true, requireSSL=false, verifyServerCertificate=false}} is translated to
 *       {@code sslMode=PREFERRED}</li>
 *   <li>{@code {useSSL=true, requireSSL=true, verifyServerCertificate=false}} is translated to
 *       {@code sslMode=REQUIRED}</li>
 *   <li>{@code {useSSL=true, verifyServerCertificate=true}} is translated to {@code sslMode=VERIFY_CA}</li>
 *   <li>There is no equivalent legacy setting for {@code sslMode=VERIFY_IDENTITY}</li>
 *   <li>The legacy properties are ignored if {@code sslMode} is set explicitly.</li>
 *   <li>If neither {@code sslMode} nor {@code useSSL} is set explicitly, the default
 *       {@code sslMode=PREFERRED} applies.</li>
 * </ul>
 *
 * <p>Note the asymmetry that the last three rules create: {@code verifyServerCertificate=true}
 * wins over {@code requireSSL=false}, because verifying the certificate implies requiring an
 * encrypted connection. {@link #toSslMode()} implements the documented order, and the PoC checks
 * the running driver against it.
 *
 * @param useSSL                 whether TLS should be attempted, {@code null} when unset
 * @param requireSSL             whether the connection must be encrypted, {@code null} when unset
 * @param verifyServerCertificate whether the server certificate must be validated,
 *                                {@code null} when unset
 */
public record LegacySslProperties(Boolean useSSL,
                                   Boolean requireSSL,
                                   Boolean verifyServerCertificate) {

    /** The four legacy combinations the documentation translates explicitly. */
    public static final List<LegacySslProperties> DOCUMENTED_COMBINATIONS = List.of(
            new LegacySslProperties(Boolean.FALSE, null, null),
            new LegacySslProperties(Boolean.TRUE, Boolean.FALSE, Boolean.FALSE),
            new LegacySslProperties(Boolean.TRUE, Boolean.TRUE, Boolean.FALSE),
            new LegacySslProperties(Boolean.TRUE, null, Boolean.TRUE));

    /**
     * Translates the legacy properties into the {@link SslMode} the documentation says they
     * stand for.
     *
     * @return the equivalent mode, or {@code null} when {@code useSSL} is unset and the
     *         properties therefore carry no information beyond the {@code PREFERRED} default
     */
    public SslMode toSslMode() {
        if (useSSL == null) {
            // Nothing set: the documented default of sslMode=PREFERRED applies.
            return null;
        }
        if (!useSSL) {
            return SslMode.DISABLED;
        }
        if (Boolean.TRUE.equals(verifyServerCertificate)) {
            return SslMode.VERIFY_CA;
        }
        if (Boolean.TRUE.equals(requireSSL)) {
            return SslMode.REQUIRED;
        }
        return SslMode.PREFERRED;
    }

    /**
     * The connection properties for this combination, in the order the documentation names them.
     * Unset properties are omitted so that the driver applies its own defaults.
     */
    public Map<String, String> toConnectionProperties() {
        Map<String, String> props = new LinkedHashMap<>();
        if (useSSL != null) {
            props.put("useSSL", String.valueOf(useSSL));
        }
        if (requireSSL != null) {
            props.put("requireSSL", String.valueOf(requireSSL));
        }
        if (verifyServerCertificate != null) {
            props.put("verifyServerCertificate", String.valueOf(verifyServerCertificate));
        }
        return props;
    }

    /** A short, human readable rendering such as {@code useSSL=true, requireSSL=false}. */
    public String describe() {
        return toConnectionProperties().entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue())
                .reduce((a, b) -> a + ", " + b)
                .orElse("(none set)");
    }
}
