package org.civicmesh.trustca.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.KeyPairs;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The checks on a CA key and its chain, with software keys. Opening a real token is covered by IssuingCaStartupIT. */
class IssuingCaLoaderTest {

    private static final Instant CREATED = Instant.parse("2026-12-06T09:00:00Z");
    private static final Instant NOW = CREATED.plus(Duration.ofDays(10));

    private static TestPki pki;
    private static PrivateKey key;

    @BeforeAll
    static void createPki() {
        pki = TestPki.createdAt(CREATED);
        key = pki.issuingKeys.getPrivate();
    }

    @Test
    void acceptsAValidIssuingCa() {
        IssuingCa issuingCa = validate(NOW, key, pki.issuing, pki.root);

        assertThat(issuingCa.privateKey()).isEqualTo(key);
        assertThat(issuingCa.chain()).containsExactly(pki.issuing, pki.root);
        assertThat(issuingCa.toString()).contains("CN=Test Issuing CA").doesNotContain(key.toString());
    }

    @Test
    void refusesAKeyWithoutItsFullChain() {
        assertRefused("issuing-install", NOW, key, pki.issuing);
    }

    @Test
    void refusesACertificateSignedByTheRootThatIsNotAnIssuingCa() {
        KeyPair keys = KeyPairs.generate(EcCurve.P384, new SecureRandom());

        assertRefused("not an issuing CA", NOW, keys.getPrivate(), pki.endEntitySignedByRoot(keys), pki.root);
    }

    @Test
    void refusesTheRootItselfAsAnIssuingCa() {
        assertRefused("not an issuing CA", NOW, pki.rootKeys.getPrivate(), pki.root, pki.root);
    }

    @Test
    void refusesARootWithTheSameNameThatDidNotSignTheIssuingCa() {
        TestPki impostor = TestPki.createdAt(CREATED);

        assertRefused("does not validate against its root", NOW, key, pki.issuing, impostor.root);
    }

    @Test
    void refusesAPrivateKeyThatDoesNotMatchTheCertificate() {
        KeyPair stranger = KeyPairs.generate(EcCurve.P384, new SecureRandom());

        assertRefused("does not match", NOW, stranger.getPrivate(), pki.issuing, pki.root);
    }

    @Test
    void refusesAnExpiredIssuingCa() {
        assertRefused("does not validate", justAfterExpiryOf(pki.issuing), key, pki.issuing, pki.root);
    }

    @Test
    void refusesAnExpiredRoot() {
        assertRefused("root CA certificate is not valid", justAfterExpiryOf(pki.root), key, pki.issuing, pki.root);
    }

    @Test
    void propertiesNeverPrintThePin() {
        var properties = new IssuingCaProperties(Path.of("/lib/hsm.so"), 7L, "super-secret-pin");

        assertThat(properties.toString()).doesNotContain("super-secret").contains("***");
    }

    private static IssuingCa validate(Instant now, PrivateKey key, X509Certificate... chain) {
        return IssuingCaLoader.validate(key, chain, now);
    }

    private static void assertRefused(String message, Instant now, PrivateKey key, X509Certificate... chain) {
        assertThatThrownBy(() -> validate(now, key, chain))
                .isInstanceOf(InvalidIssuingCaException.class)
                .hasMessageContaining(message);
    }

    private static Instant justAfterExpiryOf(X509Certificate certificate) {
        return certificate.getNotAfter().toInstant().plusSeconds(1);
    }
}
