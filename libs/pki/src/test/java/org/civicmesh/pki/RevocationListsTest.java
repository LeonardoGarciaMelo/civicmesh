package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CRLReason;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Read back with the JDK's own CRL classes, independent of the BouncyCastle code that builds the list. */
class RevocationListsTest {

    private static final Instant NOW = Instant.parse("2026-12-31T10:00:00Z");
    private static final Duration LIFETIME = Duration.ofHours(2);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final KeyPair keys = KeyPairs.generate(EcCurve.P384, RANDOM);
    private final X509Certificate ca = RootCaCertificates.selfSign(keys, "Test CA", NOW, RANDOM);

    @Test
    void listsRevokedCertificatesWithDateAndReason() throws Exception {
        BigInteger revoked = SerialNumbers.random(RANDOM);
        Instant revokedAt = NOW.minusSeconds(60);

        X509CRL crl = sign(keys, List.of(new RevocationLists.Entry(revoked, revokedAt, 1)));

        crl.verify(ca.getPublicKey());
        assertThat(crl.getIssuerX500Principal()).isEqualTo(ca.getSubjectX500Principal());
        assertThat(crl.getSigAlgName()).isEqualTo("SHA384withECDSA");
        assertThat(crl.getRevokedCertificates()).hasSize(1);
        var entry = crl.getRevokedCertificate(revoked);
        assertThat(entry.getRevocationDate().toInstant()).isEqualTo(revokedAt);
        assertThat(entry.getRevocationReason()).isEqualTo(CRLReason.KEY_COMPROMISE);
        assertThat(crl.getNextUpdate().toInstant()).isEqualTo(NOW.plus(LIFETIME));
        assertThat(crl.getThisUpdate().toInstant()).as("tolerates clock skew").isBefore(NOW);
        assertThat(crl.getNonCriticalExtensionOIDs()).contains("2.5.29.20", "2.5.29.35"); // number, authority key id
        assertThat(crl.hasUnsupportedCriticalExtension()).isFalse();
    }

    @Test
    void anEmptyListIsValidToo() {
        assertThat(sign(keys, List.of()).getRevokedCertificates()).isNullOrEmpty();
    }

    @Test
    void refusesAKeyThatIsNotTheIssuers() {
        KeyPair other = KeyPairs.generate(EcCurve.P384, RANDOM);

        assertThatThrownBy(() -> sign(other, List.of())).isInstanceOf(PkiException.class);
    }

    @Test
    void whatIsReadBackIsWhatWasSigned() {
        var entries = List.of(
                new RevocationLists.Entry(BigInteger.TEN, NOW, 2), new RevocationLists.Entry(BigInteger.TWO, NOW, 9));

        X509CRL read = RevocationLists.read(
                RevocationLists.toPem(sign(keys, entries)).getBytes(StandardCharsets.US_ASCII), ca);

        assertThat(RevocationLists.entries(read)).containsExactlyInAnyOrderElementsOf(entries);
        assertThat(RevocationLists.number(read)).isEqualTo(7);
        assertThat(RevocationLists.entries(sign(keys, List.of()))).isEmpty();
    }

    @Test
    void aListFromAnImpostorWithTheSameNameIsRefused() throws Exception {
        KeyPair other = KeyPairs.generate(EcCurve.P384, RANDOM);
        X509Certificate impostor = RootCaCertificates.selfSign(other, "Test CA", NOW, RANDOM);
        byte[] forged = RevocationLists.sign(impostor, other.getPrivate(), 8, List.of(), NOW, LIFETIME, RANDOM)
                .getEncoded();

        assertThatThrownBy(() -> RevocationLists.read(forged, ca))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not signed by");
        assertThatThrownBy(() -> RevocationLists.read("junk".getBytes(StandardCharsets.US_ASCII), ca))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private X509CRL sign(KeyPair signer, List<RevocationLists.Entry> entries) {
        return RevocationLists.sign(ca, signer.getPrivate(), 7, entries, NOW, LIFETIME, RANDOM);
    }
}
