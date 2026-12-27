package io.dyrnq.poc.mysql.ssl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Runs the sslMode matrix against the configured MySQL servers and checks that the driver
 * behaves the way the documentation says it should.
 *
 * <p>Exit code {@code 0} means every expectation held, {@code 1} means at least one case did not
 * behave as documented, and {@code 2} means the run could not be set up at all.
 */
public final class TlsProbeRunner {

    /** One checked scenario together with what happened. */
    public record Check(ProbeExpectation expectation, ProbeResult result, boolean passed) {

        public String server() {
            return expectation.testCase().endpoint().name();
        }

        public String variant() {
            return expectation.testCase().variant();
        }
    }

    private TlsProbeRunner() {
    }

    public static void main(String[] args) {
        Options options;
        try {
            options = Options.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println("error: " + e.getMessage());
            Options.printUsage();
            System.exit(2);
            return;
        }

        ProbeConfig config = ProbeConfig.load();
        if (options.truststore != null) {
            config = config.withTruststore(options.truststore, options.truststorePassword);
        }
        if (options.clientKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.TRUSTED,
                    options.clientKeystore, options.clientKeystorePassword);
        }
        if (options.misleadingSanKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.TRUSTED_WITH_MISLEADING_SAN,
                    options.misleadingSanKeystore, options.misleadingSanKeystorePassword);
        }
        if (options.serverEkuKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.TRUSTED_WITH_SERVER_EKU,
                    options.serverEkuKeystore, options.serverEkuKeystorePassword);
        }
        if (options.noEkuKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.TRUSTED_WITHOUT_EKU,
                    options.noEkuKeystore, options.noEkuKeystorePassword);
        }
        if (options.impostorKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.IMPOSTOR,
                    options.impostorKeystore, options.impostorKeystorePassword);
        }
        if (options.impostorPocSanKeystore != null) {
            config = config.withClientKeyStore(ClientCertificate.IMPOSTOR_WITH_ACCOUNT_SAN,
                    options.impostorPocSanKeystore, options.impostorPocSanKeystorePassword);
        }
        if (options.user != null || options.password != null || options.database != null) {
            config = config.withCredentials(options.user, options.password, options.database);
        }
        if (options.host != null || options.port != null) {
            config = config.withOverride(options.host, options.port);
        }

        if (options.list) {
            for (ProbeExpectation expectation : collect(config, options)) {
                System.out.printf("%-16s %-38s %s%n",
                        expectation.testCase().endpoint().name(),
                        expectation.testCase().variant(),
                        expectation.describe());
            }
            return;
        }

        List<ProbeExpectation> expectations = collect(config, options);
        if (expectations.isEmpty()) {
            System.err.println("error: no cases selected");
            System.exit(2);
            return;
        }

        System.out.println("MySQL Connector/J sslMode matrix");
        System.out.println("  driver      : " + driverVersion());
        System.out.println("  java        : " + System.getProperty("java.version"));
        System.out.println("  truststore  : " + config.truststore().url());
        System.out.println("  cases       : " + expectations.size());
        System.out.println();

        TlsProbe probe = new TlsProbe(config);

        List<Check> checks = new ArrayList<>(expectations.size());
        for (ProbeExpectation expectation : expectations) {
            ProbeResult result = probe.run(expectation.testCase());
            boolean passed = expectation.matches(result);
            checks.add(new Check(expectation, result, passed));
            System.out.printf("%-16s %-40s %-4s %s%n",
                    expectation.testCase().endpoint().name(),
                    expectation.testCase().variant(),
                    passed ? "PASS" : "FAIL",
                    describe(result));
        }

        long failed = checks.stream().filter(c -> !c.passed()).count();
        System.out.println();
        System.out.printf("%d/%d cases behave as documented.%n", checks.size() - failed, checks.size());

        if (failed > 0) {
            System.out.println();
            System.out.println("Failures:");
            for (Check check : checks) {
                if (check.passed()) {
                    continue;
                }
                System.out.printf("  %s / %s%n", check.server(), check.variant());
                System.out.printf("    expected: %s%n", check.expectation().describe());
                System.out.printf("    actual  : %s%n", describe(check.result()));
                if (check.result().errorMessage() != null) {
                    System.out.printf("    driver  : %s%n", check.result().errorMessage());
                }
            }
        }

        if (options.markdown != null) {
            writeMarkdown(Path.of(options.markdown), checks, options);
            System.out.println();
            System.out.println("Markdown report written to " + options.markdown);
        }

        System.exit(failed == 0 ? 0 : 1);
    }

    /** The cases to run, after applying the mode and server filters. */
    private static List<ProbeExpectation> collect(ProbeConfig config, Options options) {
        List<ProbeExpectation> expectations = new ArrayList<>();
        Set<String> serverFilter = new LinkedHashSet<>(options.servers);

        if (options.sslModeCases) {
            for (SslMode mode : SslMode.values()) {
                if (!options.modes.isEmpty() && !options.modes.contains(mode.name())) {
                    continue;
                }
                for (ProbeExpectation expectation : ProbeMatrix.forMode(config, mode)) {
                    if (serverFilter.isEmpty() || serverFilter.contains(expectation.testCase().endpoint().name())) {
                        expectations.add(expectation);
                    }
                }
            }
            for (ProbeExpectation expectation : ProbeMatrix.withoutTruststore(config)) {
                if (!options.modes.isEmpty()
                        && !options.modes.contains(expectation.testCase().mode().name())) {
                    continue;
                }
                if (serverFilter.isEmpty() || serverFilter.contains(expectation.testCase().endpoint().name())) {
                    expectations.add(expectation);
                }
            }
        }

        if (options.includeLegacy) {
            for (ProbeExpectation expectation : ProbeMatrix.forLegacyProperties(config)) {
                if (serverFilter.isEmpty() || serverFilter.contains(expectation.testCase().endpoint().name())) {
                    expectations.add(expectation);
                }
            }
        }

        if (options.clientCertificateCases) {
            for (ProbeExpectation expectation : ProbeMatrix.forClientCertificates(config)) {
                if (!options.modes.isEmpty()
                        && !options.modes.contains(expectation.testCase().mode().name())) {
                    continue;
                }
                if (serverFilter.isEmpty() || serverFilter.contains(expectation.testCase().endpoint().name())) {
                    expectations.add(expectation);
                }
            }
        }

        if (options.precedenceCases) {
            for (ProbeExpectation expectation : ProbeMatrix.forPrecedence(config)) {
                if (!options.modes.isEmpty()
                        && !options.modes.contains(expectation.testCase().mode().name())) {
                    continue;
                }
                if (serverFilter.isEmpty() || serverFilter.contains(expectation.testCase().endpoint().name())) {
                    expectations.add(expectation);
                }
            }
        }

        return expectations;
    }

    private static String describe(ProbeResult result) {
        StringBuilder text = new StringBuilder(result.describeOutcome());
        if (!result.connected() && result.errorMessage() != null) {
            text.append(" - ").append(firstLine(result.errorMessage()));
        }
        return text.toString();
    }

    private static String firstLine(String text) {
        int newline = text.indexOf('\n');
        return newline < 0 ? text : text.substring(0, newline);
    }

    private static String driverVersion() {
        try {
            return com.mysql.cj.Constants.CJ_VERSION;
        } catch (Throwable t) {
            return "unknown";
        }
    }

    private static void writeMarkdown(Path path, List<Check> checks, Options options) {
        StringBuilder md = new StringBuilder();
        md.append("## MySQL Connector/J sslMode matrix\n\n");
        md.append("Driver: `").append(driverVersion()).append("` | Java: `")
                .append(System.getProperty("java.version")).append("`\n\n");
        md.append("| Server | Client configuration | Expected | Observed | Result |\n");
        md.append("|---|---|---|---|---|\n");
        for (Check check : checks) {
            md.append("| ").append(check.server())
                    .append(" | `").append(check.variant()).append('`')
                    .append(" | ").append(check.expectation().describe())
                    .append(" | ").append(escape(describe(check.result())))
                    .append(" | ").append(check.passed() ? "PASS" : "**FAIL**")
                    .append(" |\n");
        }
        long failed = checks.stream().filter(c -> !c.passed()).count();
        md.append("\n**").append(checks.size() - failed).append('/').append(checks.size())
                .append("** cases behave as documented.\n");
        try {
            Files.writeString(path, md.toString(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Unable to write " + path, e);
        }
    }

    private static String escape(String text) {
        return text.replace("|", "\\|");
    }

    /** Command line options. */
    private static final class Options {
        final Set<String> modes = new LinkedHashSet<>();
        final Set<String> servers = new LinkedHashSet<>();
        boolean sslModeCases = true;
        boolean includeLegacy = true;
        boolean clientCertificateCases;
        boolean precedenceCases;
        boolean list;
        String host;
        Integer port;
        String user;
        String password;
        String database;
        String truststore;
        String truststorePassword;
        String clientKeystore;
        String clientKeystorePassword;
        String misleadingSanKeystore;
        String misleadingSanKeystorePassword;
        String serverEkuKeystore;
        String serverEkuKeystorePassword;
        String noEkuKeystore;
        String noEkuKeystorePassword;
        String impostorKeystore;
        String impostorKeystorePassword;
        String impostorPocSanKeystore;
        String impostorPocSanKeystorePassword;
        String markdown;

        static Options parse(String[] args) {
            Options options = new Options();
            for (String arg : args) {
                if (!arg.startsWith("--")) {
                    throw new IllegalArgumentException("unexpected argument: " + arg);
                }
                String body = arg.substring(2);
                int eq = body.indexOf('=');
                String key = eq < 0 ? body : body.substring(0, eq);
                String value = eq < 0 ? "true" : body.substring(eq + 1);
                switch (key) {
                    case "mode" -> options.modes.addAll(split(value));
                    case "server" -> options.servers.addAll(split(value));
                    case "legacy-only" -> {
                        options.sslModeCases = false;
                        options.includeLegacy = true;
                    }
                    case "no-legacy" -> options.includeLegacy = false;
                    case "client-certs-only" -> {
                        options.sslModeCases = false;
                        options.includeLegacy = false;
                        options.clientCertificateCases = true;
                    }
                    case "precedence-only" -> {
                        options.sslModeCases = false;
                        options.includeLegacy = false;
                        options.clientCertificateCases = false;
                        options.precedenceCases = true;
                    }
                    case "list" -> options.list = true;
                    case "host" -> options.host = value;
                    case "port" -> options.port = Integer.valueOf(value);
                    case "user" -> options.user = value;
                    case "password" -> options.password = value;
                    case "database" -> options.database = value;
                    case "truststore" -> options.truststore = value;
                    case "truststore-password" -> options.truststorePassword = value;
                    case "client-keystore" -> options.clientKeystore = value;
                    case "client-keystore-password" -> options.clientKeystorePassword = value;
                    case "client-misleading-san-keystore" -> options.misleadingSanKeystore = value;
                    case "client-misleading-san-keystore-password" ->
                            options.misleadingSanKeystorePassword = value;
                    case "client-server-eku-keystore" -> options.serverEkuKeystore = value;
                    case "client-server-eku-keystore-password" -> options.serverEkuKeystorePassword = value;
                    case "client-no-eku-keystore" -> options.noEkuKeystore = value;
                    case "client-no-eku-keystore-password" -> options.noEkuKeystorePassword = value;
                    case "impostor-keystore" -> options.impostorKeystore = value;
                    case "impostor-keystore-password" -> options.impostorKeystorePassword = value;
                    case "impostor-poc-san-keystore" -> options.impostorPocSanKeystore = value;
                    case "impostor-poc-san-keystore-password" -> options.impostorPocSanKeystorePassword = value;
                    case "markdown" -> options.markdown = value;
                    case "help" -> {
                        printUsage();
                        System.exit(0);
                    }
                    default -> throw new IllegalArgumentException("unknown option: --" + key);
                }
            }
            return options;
        }

        private static List<String> split(String value) {
            return Arrays.stream(value.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .map(s -> s.toUpperCase(java.util.Locale.ROOT))
                    .toList();
        }

        static void printUsage() {
            System.out.println("""
                    Usage: java -jar poc-mysql.jar [options]

                      --mode=<MODE[,MODE]>   Only run these sslMode values
                                              (DISABLED, PREFERRED, REQUIRED, VERIFY_CA, VERIFY_IDENTITY)
                      --server=<NAME[,NAME]> Only run against these servers
                                              (tls-ca, tls-ca-alias, selfsigned, notls, require-tls,
                                              mtls, mtls-any)
                      --legacy-only          Only run the deprecated useSSL/requireSSL cases
                      --no-legacy            Skip the deprecated useSSL/requireSSL cases
                      --client-certs-only    Only run the mutual TLS cases, against the server
                                              whose account demands a client certificate
                      --precedence-only      Only run the cases that send the deprecated
                                              properties alongside an explicit sslMode
                      --host=<host>          Override the host of every server
                      --port=<port>          Override the port of every server
                      --user=<user>          Override the database user
                      --password=<password>  Override the database password
                      --database=<name>      Override the database name
                      --truststore=<path>    PKCS12 truststore holding the CA certificate
                      --truststore-password=<pw>
                      --client-keystore=<path>
                                              PKCS12 key store holding the client certificate
                      --client-keystore-password=<pw>
                      --client-misleading-san-keystore=<path>
                                              PKCS12 key store holding the client certificate
                                              whose subjectAltName names somebody else
                      --client-misleading-san-keystore-password=<pw>
                      --client-server-eku-keystore=<path>
                                              PKCS12 key store holding the client certificate
                                              whose extendedKeyUsage allows a server only
                      --client-server-eku-keystore-password=<pw>
                      --client-no-eku-keystore=<path>
                                              PKCS12 key store holding the client certificate
                                              that carries no extendedKeyUsage at all
                      --client-no-eku-keystore-password=<pw>
                      --impostor-keystore=<path>
                                              PKCS12 key store holding the client certificate
                                              whose subject does not match the account
                      --impostor-keystore-password=<pw>
                      --impostor-poc-san-keystore=<path>
                                              PKCS12 key store holding the client certificate
                                              whose subjectAltName names the account
                      --impostor-poc-san-keystore-password=<pw>
                      --markdown=<path>      Write a Markdown report
                      --list                 Print the expectations and exit
                      --help                 Print this help
                    """);
        }
    }
}
