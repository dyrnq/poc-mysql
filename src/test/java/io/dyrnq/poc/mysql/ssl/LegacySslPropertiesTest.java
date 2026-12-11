package io.dyrnq.poc.mysql.ssl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LegacySslPropertiesTest {

    @Test
    @DisplayName("useSSL=false translates to DISABLED")
    void useSslFalseBecomesDisabled() {
        assertEquals(SslMode.DISABLED,
                new LegacySslProperties(false, null, null).toSslMode());
    }

    @Test
    @DisplayName("useSSL=true with no verification translates to PREFERRED")
    void unverifiedBecomesPreferred() {
        assertEquals(SslMode.PREFERRED,
                new LegacySslProperties(true, false, false).toSslMode());
    }

    @Test
    @DisplayName("useSSL=true with requireSSL=true translates to REQUIRED")
    void requiredBecomesRequired() {
        assertEquals(SslMode.REQUIRED,
                new LegacySslProperties(true, true, false).toSslMode());
    }

    @Test
    @DisplayName("useSSL=true with verifyServerCertificate=true translates to VERIFY_CA")
    void verifiedBecomesVerifyCa() {
        assertEquals(SslMode.VERIFY_CA,
                new LegacySslProperties(true, null, true).toSslMode());
    }

    @Test
    @DisplayName("there is no legacy combination that translates to VERIFY_IDENTITY")
    void noLegacyVerifyIdentity() {
        for (LegacySslProperties legacy : LegacySslProperties.DOCUMENTED_COMBINATIONS) {
            assertTrue(legacy.toSslMode() != SslMode.VERIFY_IDENTITY,
                    legacy.describe() + " must not translate to VERIFY_IDENTITY");
        }
    }

    @Test
    @DisplayName("unset legacy properties carry no information")
    void unsetPropertiesHaveNoTranslation() {
        assertNull(new LegacySslProperties(null, null, null).toSslMode());
        assertNull(new LegacySslProperties(null, true, true).toSslMode());
    }

    @Test
    @DisplayName("verifyServerCertificate wins over requireSSL, because verifying implies requiring")
    void verificationBeatsRequirement() {
        assertEquals(SslMode.VERIFY_CA,
                new LegacySslProperties(true, false, true).toSslMode());
    }

    @Test
    @DisplayName("unset legacy properties are omitted so the driver applies its own defaults")
    void omitsUnsetProperties() {
        Map<String, String> props = new LegacySslProperties(false, null, null).toConnectionProperties();
        assertEquals(Map.of("useSSL", "false"), props);
    }

    @Test
    @DisplayName("the documented table covers all four documented combinations")
    void documentedCombinations() {
        assertEquals(4, LegacySslProperties.DOCUMENTED_COMBINATIONS.size());
    }
}
