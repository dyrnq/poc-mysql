package io.dyrnq.poc.mysql.ssl;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.EnumMap;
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

    /** The servers the probe knows about, in the order they should be probed. */
    private static final List<String> SERVER_NAMES = List.of(
            "tls-ca", "tls-ca-alias", "selfsigned", "notls", "require-tls",
            "account-ssl", "account-ssl-notls", "mtls", "mtls-any");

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
            Map.entry("POC_CLIENT_KEYSTORE_PATH", "client.keystore.path"),
            Map.entry("POC_CLIENT_KEYSTORE_PASSWORD", "client.keystore.password"),
            Map.entry("POC_CLIENT_MISLEADING_SAN_KEYSTORE_PATH", "client-misleading-san.keystore.path"),
            Map.entry("POC_CLIENT_MISLEADING_SAN_KEYSTORE_PASSWORD", "client-misleading-san.keystore.password"),
            Map.entry("POC_CLIENT_SERVER_EKU_KEYSTORE_PATH", "client-server-eku.keystore.path"),
            Map.entry("POC_CLIENT_SERVER_EKU_KEYSTORE_PASSWORD", "client-server-eku.keystore.password"),
            Map.entry("POC_CLIENT_NO_EKU_KEYSTORE_PATH", "client-no-eku.keystore.path"),
            Map.entry("POC_CLIENT_NO_EKU_KEYSTORE_PASSWORD", "client-no-eku.keystore.password"),
            Map.entry("POC_IMPOSTOR_KEYSTORE_PATH", "impostor.keystore.path"),
            Map.entry("POC_IMPOSTOR_KEYSTORE_PASSWORD", "impostor.keystore.password"),
            Map.entry("POC_IMPOSTOR_POC_SAN_KEYSTORE_PATH", "impostor-poc-san.keystore.path"),
            Map.entry("POC_IMPOSTOR_POC_SAN_KEYSTORE_PASSWORD", "impostor-poc-san.keystore.password"),
            Map.entry("POC_TLS_CA_HOST", "server.tls-ca.host"),
            Map.entry("POC_TLS_CA_PORT", "server.tls-ca.port"),
            Map.entry("POC_TLS_CA_ALIAS_HOST", "server.tls-ca-alias.host"),
            Map.entry("POC_TLS_CA_ALIAS_PORT", "server.tls-ca-alias.port"),
            Map.entry("POC_SELF_SIGNED_HOST", "server.selfsigned.host"),
            Map.entry("POC_SELF_SIGNED_PORT", "server.selfsigned.port"),
            Map.entry("POC_NOTLS_HOST", "server.notls.host"),
            Map.entry("POC_NOTLS_PORT", "server.notls.port"),
            Map.entry("POC_REQUIRE_TLS_HOST", "server.require-tls.host"),
            Map.entry("POC_REQUIRE_TLS_PORT", "server.require-tls.port"),
            Map.entry("POC_MTLS_HOST", "server.mtls.host"),
            Map.entry("POC_MTLS_PORT", "server.mtls.port"));

    private final Map<String, ServerProfile> servers;
    private final KeyStoreSettings truststore;
    private final Map<ClientCertificate, KeyStoreSettings> clientKeyStores;

    private ProbeConfig(Map<String, ServerProfile> servers,
                        KeyStoreSettings truststore,
                        Map<ClientCertificate, KeyStoreSettings> clientKeyStores) {
        this.servers = servers;
        this.truststore = truststore;
        this.clientKeyStores = clientKeyStores;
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
        for (String name : SERVER_NAMES) {
            String prefix = "server." + name + ".";
            String host = props.getProperty(prefix + "host", "127.0.0.1");
            int port = Integer.parseInt(props.getProperty(prefix + "port", "0"));
            // A server may need an account of its own: the mutual TLS fixture authenticates as a
            // different user, because that is the account that demands the client certificate.
            ServerEndpoint endpoint = new ServerEndpoint(
                    name,
                    host,
                    port,
                    props.getProperty(prefix + "user", user),
                    props.getProperty(prefix + "password", password),
                    props.getProperty(prefix + "database", database));
            servers.put(name, new ServerProfile(
                    name,
                    endpoint,
                    Boolean.parseBoolean(props.getProperty(prefix + "tls", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "trusted", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "hostname", "true")),
                    Boolean.parseBoolean(props.getProperty(prefix + "forcesTls", "false")),
                    Boolean.parseBoolean(props.getProperty(prefix + "accountRequiresTls", "false")),
                    Boolean.parseBoolean(props.getProperty(prefix + "requiresClientCertificate", "false")),
                    Boolean.parseBoolean(props.getProperty(prefix + "requiresClientCertificateSubject", "false"))));
        }

        Map<ClientCertificate, KeyStoreSettings> clientKeyStores = new EnumMap<>(ClientCertificate.class);
        clientKeyStores.put(ClientCertificate.TRUSTED, keyStore(props, "client.keystore."));
        clientKeyStores.put(ClientCertificate.TRUSTED_WITH_MISLEADING_SAN,
                keyStore(props, "client-misleading-san.keystore."));
        clientKeyStores.put(ClientCertificate.TRUSTED_WITH_SERVER_EKU,
                keyStore(props, "client-server-eku.keystore."));
        clientKeyStores.put(ClientCertificate.TRUSTED_WITHOUT_EKU,
                keyStore(props, "client-no-eku.keystore."));
        clientKeyStores.put(ClientCertificate.IMPOSTOR, keyStore(props, "impostor.keystore."));
        clientKeyStores.put(ClientCertificate.IMPOSTOR_WITH_ACCOUNT_SAN,
                keyStore(props, "impostor-poc-san.keystore."));

        return new ProbeConfig(servers, keyStore(props, "truststore."), clientKeyStores);
    }

    /** Reads a key store from a property prefix, for example {@code truststore.}. */
    private static KeyStoreSettings keyStore(Properties props, String prefix) {
        String path = props.getProperty(prefix + "path", "");
        return new KeyStoreSettings(
                asUrl(path),
                props.getProperty(prefix + "password", "changeit"),
                props.getProperty(prefix + "type", "PKCS12"));
    }

    /** Turns a file path into a URL that the driver understands. */
    private static String asUrl(String path) {
        if (path == null || path.isBlank()) {
            return path;
        }
        if (path.startsWith("file:") || path.startsWith("/")) {
            return path;
        }
        return "file:" + path;
    }

    /** The configured servers, in the order they should be probed. */
    public List<ServerProfile> servers() {
        return new ArrayList<>(servers.values());
    }

    /** The server with the given name, or {@code null}. */
    public ServerProfile server(String name) {
        return servers.get(name);
    }

    /** The truststore to hand to the driver. */
    public KeyStoreSettings truststore() {
        return truststore;
    }

    /** The key store to hand to the driver for the given client certificate, or {@code null}. */
    public KeyStoreSettings clientKeyStore(ClientCertificate clientCertificate) {
        return clientKeyStores.get(clientCertificate);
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
                    profile.serverForcesTls(), profile.accountRequiresTls(),
                    profile.requiresClientCertificate(),
                    profile.requiresClientCertificateSubject()));
        }
        return new ProbeConfig(overridden, truststore, clientKeyStores);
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
                    profile.serverForcesTls(), profile.accountRequiresTls(),
                    profile.requiresClientCertificate(),
                    profile.requiresClientCertificateSubject()));
        }
        return new ProbeConfig(updated, truststore, clientKeyStores);
    }

    /** Returns a copy that uses the given truststore. */
    public ProbeConfig withTruststore(String path, String password) {
        return new ProbeConfig(servers,
                new KeyStoreSettings(asUrl(path),
                        password != null ? password : truststore.password(),
                        truststore.type()),
                clientKeyStores);
    }

    /** Returns a copy that uses the given key store for the given client certificate. */
    public ProbeConfig withClientKeyStore(ClientCertificate clientCertificate,
                                          String path,
                                          String password) {
        Map<ClientCertificate, KeyStoreSettings> updated = new EnumMap<>(clientKeyStores);
        KeyStoreSettings existing = updated.get(clientCertificate);
        updated.put(clientCertificate, new KeyStoreSettings(
                asUrl(path),
                password != null ? password : (existing == null ? "changeit" : existing.password()),
                existing == null ? "PKCS12" : existing.type()));
        return new ProbeConfig(servers, truststore, updated);
    }
}
