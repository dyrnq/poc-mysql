package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SslModeTest {

    @Test
    @DisplayName("the five documented modes exist, in the documented order")
    void fiveDocumentedModes() {
        assertEquals(5, SslMode.values().length);
        assertEquals(SslMode.DISABLED, SslMode.values()[0]);
        assertEquals(SslMode.PREFERRED, SslMode.values()[1]);
        assertEquals(SslMode.REQUIRED, SslMode.values()[2]);
        assertEquals(SslMode.VERIFY_CA, SslMode.values()[3]);
        assertEquals(SslMode.VERIFY_IDENTITY, SslMode.values()[4]);
    }

    @Test
    @DisplayName("DISABLED is the only mode that never tries to encrypt")
    void disabledNeverEncrypts() {
        assertFalse(SslMode.DISABLED.prefersEncryption());
        assertFalse(SslMode.DISABLED.requiresEncryption());
        assertFalse(SslMode.DISABLED.verifiesCertificate());
        assertFalse(SslMode.DISABLED.verifiesIdentity());
    }

    @Test
    @DisplayName("PREFERRED tries to encrypt but does not insist on it")
    void preferredIsBestEffort() {
        assertTrue(SslMode.PREFERRED.prefersEncryption());
        assertFalse(SslMode.PREFERRED.requiresEncryption());
        assertFalse(SslMode.PREFERRED.verifiesCertificate());
        assertFalse(SslMode.PREFERRED.verifiesIdentity());
    }

    @Test
    @DisplayName("REQUIRED insists on encryption but does not authenticate the server")
    void requiredEncryptsWithoutAuthenticating() {
        assertTrue(SslMode.REQUIRED.prefersEncryption());
        assertTrue(SslMode.REQUIRED.requiresEncryption());
        assertFalse(SslMode.REQUIRED.verifiesCertificate());
        assertFalse(SslMode.REQUIRED.verifiesIdentity());
    }

    @Test
    @DisplayName("VERIFY_CA authenticates the certificate but not the host")
    void verifyCaChecksTheChainOnly() {
        assertTrue(SslMode.VERIFY_CA.requiresEncryption());
        assertTrue(SslMode.VERIFY_CA.verifiesCertificate());
        assertFalse(SslMode.VERIFY_CA.verifiesIdentity());
    }

    @Test
    @DisplayName("VERIFY_IDENTITY is the strictest mode")
    void verifyIdentityChecksEverything() {
        assertTrue(SslMode.VERIFY_IDENTITY.requiresEncryption());
        assertTrue(SslMode.VERIFY_IDENTITY.verifiesCertificate());
        assertTrue(SslMode.VERIFY_IDENTITY.verifiesIdentity());
    }

    @ParameterizedTest
    @ValueSource(strings = {"DISABLED", "disabled", "  PREFERRED  ", "Verify_Ca", "verify_identity"})
    @DisplayName("mode names parse case insensitively and ignore surrounding whitespace")
    void parsesLoosely(String value) {
        assertEquals(SslMode.from(value), SslMode.from(value.trim().toUpperCase(java.util.Locale.ROOT)));
    }

    @Test
    @DisplayName("an unknown mode is rejected with the list of valid values")
    void rejectsUnknownMode() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> SslMode.from("VERIFY_SOMETHING"));
        assertTrue(error.getMessage().contains("VERIFY_IDENTITY"), error.getMessage());
    }
}
