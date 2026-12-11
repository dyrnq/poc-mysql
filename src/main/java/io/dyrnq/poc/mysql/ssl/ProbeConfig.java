package io.dyrnq.poc.mysql.ssl;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * The servers to probe and the credentials to use, read from {@code poc.properties} on the
 * classpath, overridable by system properties, environment variables and command line flags.
 *
 * <p>Precedence, lowest to highest: {@code poc.properties}, {@code -Dpoc.*} system properties,
 * {@code POC_*} environment variables, command line flags.
 */
public final class ProbeConfig {

    private static final String DEFAULT_RESOURCE = "poc.properties";

    /**
     * Environment variable overrides. The mapping is explicit because property names contain both
     * dots and hyphens, so no mechanical conversion can recover them.
     */
    private static final Map<String, String> ENV_TO_PROPERTY = Map.ofEntries(
            Map.entry("POC_DB_USER", "db.user"),
            Map.entry("POC_DB_PASSWORD", "db.password"),
            Map.entry("POC_DB_DATABASE", "db.database"),
            Map.entry("POC_TRUSTSTORE_PATH", "truststore.path"),
            Map.entry("POC_TRUSTSTORE_PASSWORD", "truststore.password"),
            Map.entry("POC_TLS_CA_HOST", "server.tls-ca.host"),
            Map.entry("POC_TLS_CA_PORT", "server.tls-ca.port"),
            Map.entry("POC_TLS_CA_ALIAS_HOST", "server.tls-ca-alias.host"),
            Map.entry("POC_TLS_CA_ALIAS_PORT", "server.tls-ca-alias.port"),
            Map.entry("POC_SELF_SIGNED_HOST", "server.selfsigned.host"),
            Map.entry("POC_SELF_SIGNED_PORT", "server.selfsigned.port"),
            Map.entry("POC_NOTLS_HOST", "server.notls.host"),
            Map.entry("POC_NOTLS_PORT", "server.notls.port"),
            Map.entry("POC_REQUIRE_TLS_HOST", "server.require-tls.host"),
            Map.entry("POC_REQUIRE_TLS_PORT", "server.require-tls.port"));

    private final Map<String, ServerProfile> servers;
    private final String truststorePath;
    private final String truststorePassword;
    private final String truststoreType;

    private ProbeConfig(Map<String, ServerProfile> servers,
                        String truststorePath,
                        String truststorePassword,
                        String truststoreType) {
        this.servers = servers;
        this.truststorePath = truststorePath;
        this.truststorePassword = truststorePassword;
        this.truststoreType = truststoreType;
    }

    /** Loads the configuration from the classpath resource, system properties and environment. */
    public static ProbeConfig load() {
        Properties props = new Properties();
        try (InputStream in = ProbeConfig.class.getClassLoader().getResourceAsStream(DEFAULT_RESOURCE)) {
            if (in != null) {
                props.load(in);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Unable to read " + DEFAULT_RESOURCE, e);
        }

        // System properties win over the packaged defaults.
        for (String name : props.stringPropertyNames()) {
            String override = System.getProperty(name);
            if (override != null) {
                props.setProperty(name, override);
            }
        }

        // Environment variables win over system properties.
        for (Map.Entry<String, String> entry : ENV_TO_PROPERTY.entrySet()) {
            String value = System.getenv(entry.getKey());
            if (value != null && !value.isBlank()) {
                props.setProperty(entry.getValue(), value);
            }
        }
        return from(props);
    }

    /** Builds a configuration from an already merged property set. */
    public static ProbeConfig from(Properties props) {
        String user = props.getProperty("db.user", "poc");
        String password = props.getProperty("db.password", "pocpass");
        String database = props.getProperty("db.database", "pocdb");

        Map<String, ServerProfile> servers = new LinkedHashMap<>();
        for (String name : new String[]{"tls-ca", "tls-ca-alias", "selfsigned", "notls", "require-tls"}) {
            String prefix = "server." + name + ".";
            String host = props.getProperty(prefix + "host", "127.0.0.1");
            int port = Integer.parseInt(props.getProperty(prefix + "port", "0"));
            ServerEndpoint endpoint = new ServerEndpoint(name, host, port, user, password, database);
            servers.put(name, new ServerProfile(
                    name,
                    endpoint,
                    Boolean.parseBoolean(props.getProperty(prefix + "tls", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "trusted", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "hostname", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "forcesTls", "false"))));
        }

        String truststore = props.getProperty("truststore.path", "truststore.p12");
        if (!truststore.isBlank() && !truststore.startsWith("file:") && !truststore.startsWith("/")) {
            truststore = "file:" + truststore;
        }
        return new ProbeConfig(
                servers,
                truststore,
                props.getProperty("truststore.password", "changeit"),
                props.getProperty("truststore.type", "PKCS12"));
    }

    /** The configured servers, in the order they should be probed. */
    public List<ServerProfile> servers() {
        return new ArrayList<>(servers.values());
    }

    /** The server with the given name, or {@code null}. */
    public ServerProfile server(String name) {
        return servers.get(name);
    }

    /** The truststore to hand to the driver, as a URL, or {@code null} when there is none. */
    public String truststoreUrl() {
        return truststorePath;
    }

    public String truststorePassword() {
        return truststorePassword;
    }

    public String truststoreType() {
        return truststoreType;
    }

    /** Returns a copy with every server dialled at the given host and port. */
    public ProbeConfig withOverride(String host, Integer port) {
        Map<String, ServerProfile> overridden = new LinkedHashMap<>();
        for (ServerProfile profile : servers.values()) {
            ServerEndpoint endpoint = profile.endpoint();
            ServerEndpoint moved = new ServerEndpoint(
                    endpoint.name(),
                    host != null ? host : endpoint.host(),
                    port != null ? port : endpoint.port(),
                    endpoint.user(),
                    endpoint.password(),
                    endpoint.database());
            overridden.put(profile.name(), new ServerProfile(profile.name(), moved,
                    profile.tlsSupported(), profile.certTrusted(), profile.hostnameMatches(),
                    profile.serverForcesTls()));
        }
        return new ProbeConfig(overridden, truststorePath, truststorePassword, truststoreType);
    }

    /** Returns a copy that authenticates with the given credentials. */
    public ProbeConfig withCredentials(String user, String password, String database) {
        Map<String, ServerProfile> updated = new LinkedHashMap<>();
        for (ServerProfile profile : servers.values()) {
            ServerEndpoint endpoint = profile.endpoint();
            ServerEndpoint withCredentials = new ServerEndpoint(
                    endpoint.name(),
                    endpoint.host(),
                    endpoint.port(),
                    user != null ? user : endpoint.user(),
                    password != null ? password : endpoint.password(),
                    database != null ? database : endpoint.database());
            updated.put(profile.name(), new ServerProfile(profile.name(), withCredentials,
                    profile.tlsSupported(), profile.certTrusted(), profile.hostnameMatches(),
                    profile.serverForcesTls()));
        }
        return new ProbeConfig(updated, truststorePath, truststorePassword, truststoreType);
    }

    /** Returns a copy that uses the given truststore. */
    public ProbeConfig withTruststore(String path, String password) {
        String normalised = path;
        if (normalised != null && !normalised.isBlank()
                && !normalised.startsWith("file:") && !normalised.startsWith("/")) {
            normalised = "file:" + normalised;
        }
        return new ProbeConfig(servers, normalised,
                password != null ? password : truststorePassword, truststoreType);
    }
}
