package io.dyrnq.poc.mysql.ssl;

/**
 * A key store the driver is pointed at.
 *
 * <p>Connector/J reads key stores through {@code java.security.KeyStore}, so these are always
 * JKS or PKCS12 files and never PEM.
 *
 * @param url      the location of the key store, as a URL
 * @param password the password of the key store
 * @param type     the key store type, for example {@code PKCS12}
 */
public record KeyStoreSettings(String url, String password, String type) {
}
