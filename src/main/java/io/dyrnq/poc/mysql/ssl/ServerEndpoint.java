package io.dyrnq.poc.mysql.ssl;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A MySQL server the probe can connect to.
 *
 * @param name     a short label used in reports, for example {@code tls-ca}
 * @param host     the host to dial
 * @param port     the port to dial
 * @param user     the user to authenticate as
 * @param password the password for that user
 * @param database the schema to select
 */
public record ServerEndpoint(String name,
                              String host,
                              int port,
                              String user,
                              String password,
                              String database) {

    /**
     * Builds a JDBC URL with the given query parameters.
     *
     * @param query the query string, without a leading {@code ?}
     */
    public String jdbcUrl(String query) {
        StringBuilder url = new StringBuilder("jdbc:mysql://")
                .append(host).append(':').append(port).append('/').append(database);
        if (query != null && !query.isBlank()) {
            url.append('?').append(query);
        }
        return url.toString();
    }

    /** A JDBC URL that selects the given {@link SslMode}. */
    public String jdbcUrl(SslMode mode) {
        return jdbcUrl("sslMode=" + mode.name());
    }

    /**
     * The connection properties that are common to every attempt: credentials, timeouts and the
     * RSA public key retrieval flag.
     *
     * <p>{@code allowPublicKeyRetrieval=true} is required for {@code caching_sha2_password}
     * accounts over a plaintext channel, which is exactly the {@code DISABLED} and
     * {@code PREFERRED}-fallback cases. It has no effect once TLS is in place.
     */
    public Map<String, String> baseConnectionProperties() {
        Map<String, String> props = new LinkedHashMap<>();
        props.put("user", user);
        props.put("password", password);
        props.put("connectTimeout", "10000");
        props.put("socketTimeout", "10000");
        props.put("allowPublicKeyRetrieval", "true");
        return props;
    }

    /** A short label such as {@code tls-ca@127.0.0.1:3307}. */
    public String describe() {
        return name + "@" + host + ":" + port;
    }
}
