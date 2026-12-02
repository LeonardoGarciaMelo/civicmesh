package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class RootCaCertificatesTest {

    private static final Instant NOW = Instant.parse("2026-12-01T10:15:30.123Z");
    private static final String BASIC_CONSTRAINTS = "2.5.29.19";
    private static final String KEY_USAGE = "2.5.29.15";
    private static final String SUBJECT_KEY_IDENTIFIER = "2.5.29.14";
    private static final String AUTHORITY_KEY_IDENTIFIER = "2.5.29.35";
    private static final String EXTENDED_KEY_USAGE = "2.5.29.37";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static KeyPair keyPair;
    private static X509Certificate root;

    @BeforeAll
    static void createRoot() {
        keyPair = KeyPairs.generate(EcCurve.P384, RANDOM);
        root = RootCaCertificates.selfSign(keyPair, "CivicMesh Root CA R1", NOW, RANDOM);
    }

    @Test
    void isSelfSignedAndItsSignatureVerifiesWithItsOwnKey() throws Exception {
        assertThat(root.getIssuerX500Principal()).isEqualTo(root.getSubjectX500Principal());
        root.verify(keyPair.getPublic()); // throws if the signature is invalid
    }

    @Test
    void certifiesTheGivenPublicKey() {
        assertThat(root.getPublicKey()).isEqualTo(keyPair.getPublic());
    }

    @Test
    void subjectFollowsTheProfileWithoutACountryAttribute() {
        assertThat(root.getSubjectX500Principal().getName())
                .isEqualTo("CN=CivicMesh Root CA R1,OU=Root CA,O=CivicMesh")
                .doesNotContain("C=");
    }

    @Test
    void isAnX509Version3CertificateSignedWithEcdsaSha384() {
        assertThat(root.getVersion()).isEqualTo(3);
        assertThat(root.getSigAlgName()).isEqualTo("SHA384withECDSA");
        assertThat(EcCurve.of(root.getPublicKey())).isEqualTo(EcCurve.P384);
    }

    @Test
    void isValidForTenYearsFromNowBackdatedByFiveMinutes() {
        assertThat(root.getNotBefore().toInstant()).isEqualTo(Instant.parse("2026-12-01T10:10:30Z"));
        assertThat(root.getNotAfter().toInstant()).isEqualTo(Instant.parse("2036-12-01T10:15:30Z"));
    }

    @Test
    void isACaThatAllowsExactlyOneLevelOfCaBelowIt() {
        assertThat(root.getBasicConstraints()).isEqualTo(1);
    }

    @Test
    void mayOnlySignCertificatesAndCrls() {
        boolean[] keyUsage = root.getKeyUsage();
        // RFC 5280 §4.2.1.3 bit positions: 0 digitalSignature ... 5 keyCertSign, 6 cRLSign
        assertThat(keyUsage[5]).as("keyCertSign").isTrue();
        assertThat(keyUsage[6]).as("cRLSign").isTrue();
        for (int bit = 0; bit < keyUsage.length; bit++) {
            if (bit != 5 && bit != 6) {
                assertThat(keyUsage[bit]).as("key usage bit %d", bit).isFalse();
            }
        }
    }

    @Test
    void basicConstraintsAndKeyUsageAreCritical() {
        assertThat(root.getCriticalExtensionOIDs()).containsExactlyInAnyOrder(BASIC_CONSTRAINTS, KEY_USAGE);
    }

    @Test
    void carriesASubjectKeyIdentifierDerivedFromItsKey() throws Exception {
        byte[] extension = root.getExtensionValue(SUBJECT_KEY_IDENTIFIER);
        SubjectKeyIdentifier expected = new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic());

        assertThat(extension).isNotNull();
        assertThat(SubjectKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(extension))
                        .getKeyIdentifier())
                .isEqualTo(expected.getKeyIdentifier());
    }

    @Test
    void hasNoExtensionsOutsideTheProfile() {
        assertThat(root.getNonCriticalExtensionOIDs()).containsExactly(SUBJECT_KEY_IDENTIFIER);
        assertThat(root.getExtensionValue(AUTHORITY_KEY_IDENTIFIER)).isNull();
        assertThat(root.getExtensionValue(EXTENDED_KEY_USAGE)).isNull();
    }

    @Test
    void serialNumberIsPositiveAndDifferentForEveryCertificate() {
        X509Certificate other = RootCaCertificates.selfSign(keyPair, "CivicMesh Root CA R1", NOW, RANDOM);

        assertThat(root.getSerialNumber().signum()).isPositive();
        assertThat(other.getSerialNumber()).isNotEqualTo(root.getSerialNumber());
    }

    @Test
    void isAcceptedByTheJdkPkixValidatorAsATrustAnchor() throws Exception {
        // An empty path validated against the root: proves the JDK accepts it as an anchor at a time within validity.
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of());
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        parameters.setDate(Date.from(NOW));

        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    @Test
    void rejectsAKeyThatIsNotOnP384() {
        KeyPair p256 = KeyPairs.generate(EcCurve.P256, RANDOM);

        assertThatThrownBy(() -> RootCaCertificates.selfSign(p256, "CivicMesh Root CA R1", NOW, RANDOM))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("secp384r1");
    }

    @Test
    void rejectsAPrivateKeyThatDoesNotMatchThePublicKey() {
        KeyPair other = KeyPairs.generate(EcCurve.P384, RANDOM);
        KeyPair mismatched = new KeyPair(keyPair.getPublic(), other.getPrivate());

        assertThatThrownBy(() -> RootCaCertificates.selfSign(mismatched, "CivicMesh Root CA R1", NOW, RANDOM))
                .isInstanceOf(PkiException.class);
    }

    @Test
    void rejectsABlankCommonName() {
        assertThatThrownBy(() -> RootCaCertificates.selfSign(keyPair, "  ", NOW, RANDOM))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
