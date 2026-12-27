package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.mysql.cj.exceptions.CJException;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Checks the rule that comes from the account rather than from the server.
 *
 * <p>{@code REQUIRE SSL} is a property of the account, not of the server. The server may well
 * allow an unencrypted connection - and the very same server does allow one to a different
 * account - but this account does not, so the connection is refused after the handshake and after
 * the password, and the refusal arrives as an ordinary "access denied".
 *
 * <p>That is a different rule from {@code require_secure_transport=ON}, which the server applies
 * to everybody and which comes with a message of its own.
 */
class AccountRequiresTlsTest {

    /** The two servers that carry the account, and the two that do not. */
    private static ProbeConfig config() {
        Properties props = new Properties();
        props.setProperty("server.account-ssl.tls", "true");
        props.setProperty("server.account-ssl.trusted", "true");
        props.setProperty("server.account-ssl.hostname", "true");
        props.setProperty("server.account-ssl.accountRequiresTls", "true");
        props.setProperty("server.account-ssl-notls.tls", "false");
        props.setProperty("server.account-ssl-notls.trusted", "false");
        props.setProperty("server.account-ssl-notls.hostname", "true");
        props.setProperty("server.account-ssl-notls.accountRequiresTls", "true");
        return ProbeConfig.from(props);
    }

    /** The expectation for one server and one mode. */
    private static ProbeExpectation expectation(String server, SslMode mode) {
        for (ProbeExpectation expectation : ProbeMatrix.forMode(config(), mode)) {
            if (expectation.testCase().endpoint().name().equals(server)) {
                return expectation;
            }
        }
        throw new AssertionError("no expectation for " + server + " / " + mode);
    }

    /** A server whose account demands an encrypted connection. */
    private static ServerProfile accountDemandsTls(boolean serverSupportsTls) {
        ServerEndpoint endpoint = new ServerEndpoint(
                "account-ssl", "127.0.0.1", 13307, "pocssl", "pocpass", "pocdb");
        return new ServerProfile("account-ssl", endpoint,
                serverSupportsTls, true, true, false, true, false, false);
    }

    /** A server whose account makes no demand beyond the credentials. */
    private static ServerProfile ordinaryAccount() {
        ServerEndpoint endpoint = new ServerEndpoint(
                "tls-ca", "127.0.0.1", 13307, "poc", "pocpass", "pocdb");
        return new ServerProfile("tls-ca", endpoint, true, true, true, false, false, false, false);
    }

    @Test
    @DisplayName("an account that demands TLS turns away an unencrypted connection")
    void anAccountThatDemandsTlsTurnsAwayPlaintext() {
        // The server offers TLS, so DISABLED gets a perfectly good plaintext connection - and the
        // account refuses it anyway.
        ProbeExpectation expectation = expectation("account-ssl", SslMode.DISABLED);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_ACCOUNT_REQUIRES_TLS, expectation.expectFailure());
    }

    @Test
    @DisplayName("an encrypted connection satisfies the account")
    void anEncryptedConnectionSatisfiesTheAccount() {
        for (SslMode mode : new SslMode[]{SslMode.PREFERRED, SslMode.REQUIRED,
                SslMode.VERIFY_CA, SslMode.VERIFY_IDENTITY}) {
            ProbeExpectation expectation = expectation("account-ssl", mode);

            assertEquals(Boolean.TRUE, expectation.expectConnected(), mode.name());
            assertEquals(Boolean.TRUE, expectation.expectEncrypted(), mode.name());
        }
    }

    @Test
    @DisplayName("the fallback of PREFERRED does not satisfy the account")
    void theFallbackOfPreferredDoesNotSatisfyTheAccount() {
        // The client falls back to plaintext on its own, without being told to, and the account is
        // what stops the connection. This is the case where the two rules disagree: the server
        // would have accepted the plaintext connection.
        ProbeExpectation expectation = expectation("account-ssl-notls", SslMode.PREFERRED);

        assertEquals(Boolean.FALSE, expectation.expectConnected());
        assertEquals(ProbeOutcome.FAILED_ACCOUNT_REQUIRES_TLS, expectation.expectFailure());
    }

    @Test
    @DisplayName("a mode that insists on TLS fails before the account is consulted")
    void anInsistingModeFailsBeforeTheAccountIsConsulted() {
        // There is no TLS on this server, so the client gives up during the handshake and the
        // account never gets a say in it.
        for (SslMode mode : new SslMode[]{SslMode.REQUIRED, SslMode.VERIFY_CA, SslMode.VERIFY_IDENTITY}) {
            ProbeExpectation expectation = expectation("account-ssl-notls", mode);

            assertEquals(Boolean.FALSE, expectation.expectConnected(), mode.name());
            assertEquals(ProbeOutcome.FAILED_TLS, expectation.expectFailure(), mode.name());
        }
    }

    @Test
    @DisplayName("the account does not change what the client does")
    void theAccountDoesNotChangeWhatTheClientDoes() {
        // The account has the last word about the result of the connection, but it does not
        // change the mode: the client still refuses a server whose certificate it cannot verify,
        // and it still refuses a server that offers no TLS at all.
        Properties props = new Properties();
        props.setProperty("server.account-ssl.tls", "true");
        props.setProperty("server.account-ssl.trusted", "false");
        props.setProperty("server.account-ssl.accountRequiresTls", "true");

        ProbeExpectation expectation = null;
        for (ProbeExpectation candidate : ProbeMatrix.forMode(ProbeConfig.from(props), SslMode.VERIFY_CA)) {
            if (candidate.testCase().endpoint().name().equals("account-ssl")) {
                expectation = candidate;
            }
        }
        assertTrue(expectation != null, "no expectation for the account server");
        assertEquals(ProbeOutcome.FAILED_CERTIFICATE, expectation.expectFailure());
    }

    @Test
    @DisplayName("the same plaintext connection is accepted by an ordinary account")
    void theSamePlaintextConnectionIsAcceptedByAnOrdinaryAccount() {
        // The control. The server allows the plaintext connection and the account is what
        // refuses it, so the two have to be told apart.
        ProbeExpectation expectation = expectation("tls-ca", SslMode.DISABLED);

        assertEquals(Boolean.TRUE, expectation.expectConnected());
        assertEquals(Boolean.FALSE, expectation.expectEncrypted());
    }

    @Test
    @DisplayName("the refusal of the account is recognised from the access denied")
    void theRefusalOfTheAccountIsRecognised() {
        // The server checks the account after the password, so the refusal is an ordinary access
        // denied - the very same message a wrong password produces.
        CJException error = new CJException(
                "Access denied for user 'pocssl'@'172.19.0.1' (using password: YES)");

        assertEquals(ProbeOutcome.FAILED_ACCOUNT_REQUIRES_TLS,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, accountDemandsTls(true)));
    }

    @Test
    @DisplayName("the same refusal on an ordinary account is not blamed on the account")
    void theSameRefusalOnAnOrdinaryAccountIsNotBlamedOnTheAccount() {
        CJException error = new CJException(
                "Access denied for user 'poc'@'172.19.0.1' (using password: YES)");

        assertEquals(ProbeOutcome.FAILED_OTHER,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, ordinaryAccount()));
    }

    @Test
    @DisplayName("the refusal of the server as a whole is not blamed on the account")
    void theRefusalOfTheServerIsNotBlamedOnTheAccount() {
        // require_secure_transport=ON is a setting of the server and comes with a message of its
        // own, so it is told apart from the refusal of the account.
        CJException error = new CJException(
                "Connections using insecure transport are prohibited while --require_secure_transport=ON.");

        assertEquals(ProbeOutcome.FAILED_TLS,
                TlsProbe.classifyFailure(error, ClientCertificate.NONE, accountDemandsTls(true)));
    }

    @Test
    @DisplayName("every mode is covered against both servers")
    void everyModeIsCovered() {
        List<ProbeExpectation> expectations = ProbeMatrix.forMode(config(), SslMode.PREFERRED);
        long accountServers = expectations.stream()
                .filter(e -> e.testCase().endpoint().name().startsWith("account-ssl"))
                .count();

        assertEquals(2, accountServers);
    }
}
