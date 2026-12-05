package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class IssuingCaCertificatesTest {

    private static final Instant ROOT_CREATED = Instant.parse("2026-12-01T10:00:00Z");
    private static final Instant NOW = Instant.parse("2027-03-15T09:30:00Z");
    private static final URI ROOT_CRL = URI.create("http://pki.civicmesh.test/crl/root-ca-r1.crl");

    private static final SecureRandom RANDOM = new SecureRandom();
    private static KeyPair rootKeys;
    private static X509Certificate root;
    private static KeyPair issuingKeys;
    private static X509Certificate issuing;

    @BeforeAll
    static void createChain() {
        rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        root = RootCaCertificates.selfSign(rootKeys, "CivicMesh Root CA R1", ROOT_CREATED, RANDOM);
        issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        issuing = sign(issuingKeys, NOW);
    }

    private static X509Certificate sign(KeyPair keys, Instant now) {
        return IssuingCaCertificates.sign(
                root, rootKeys.getPrivate(), keys.getPublic(), "CivicMesh Issuing CA 1", ROOT_CRL, now, RANDOM);
    }

    @Test
    void chainValidatesAgainstTheRootWithTheJdkPkixValidator() throws Exception {
        // The same algorithm TLS uses to decide whether to trust a certificate (RFC 5280 §6).
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false); // revocation arrives in step 1.7
        parameters.setDate(Date.from(NOW));

        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    @Test
    void chainDoesNotValidateAgainstAnotherRoot() {
        KeyPair otherKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        X509Certificate otherRoot =
                RootCaCertificates.selfSign(otherKeys, "CivicMesh Root CA R1", ROOT_CREATED, RANDOM);

        assertThatThrownBy(() -> {
                    var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(issuing));
                    var parameters = new PKIXParameters(Set.of(new TrustAnchor(otherRoot, null)));
                    parameters.setRevocationEnabled(false);
                    parameters.setDate(Date.from(NOW));
                    CertPathValidator.getInstance("PKIX").validate(path, parameters);
                })
                .as("same name, different key: the signature must not verify")
                .isInstanceOf(CertPathValidatorException.class);
    }

    @Test
    void issuerIsTheRootAndSubjectFollowsTheProfile() {
        assertThat(issuing.getIssuerX500Principal()).isEqualTo(root.getSubjectX500Principal());
        assertThat(issuing.getSubjectX500Principal().getName())
                .isEqualTo("CN=CivicMesh Issuing CA 1,OU=Issuing CA,O=CivicMesh");
        assertThat(issuing.getPublicKey()).isEqualTo(issuingKeys.getPublic());
    }

    @Test
    void isSignedByTheRootWithEcdsaSha384() throws Exception {
        issuing.verify(rootKeys.getPublic());
        assertThat(issuing.getSigAlgName()).isEqualTo("SHA384withECDSA");
    }

    @Test
    void isValidForOneYearBackdatedByFiveMinutes() {
        assertThat(issuing.getNotBefore().toInstant()).isEqualTo(Instant.parse("2027-03-15T09:25:00Z"));
        assertThat(issuing.getNotAfter().toInstant()).isEqualTo(Instant.parse("2028-03-15T09:30:00Z"));
    }

    @Test
    void isACaThatCannotCreateFurtherCas() {
        assertThat(issuing.getBasicConstraints()).isZero();
        boolean[] keyUsage = issuing.getKeyUsage();
        assertThat(keyUsage[5]).as("keyCertSign").isTrue();
        assertThat(keyUsage[6]).as("cRLSign").isTrue();
        assertThat(issuing.getCriticalExtensionOIDs())
                .containsExactlyInAnyOrder(Extension.basicConstraints.getId(), Extension.keyUsage.getId());
    }

    @Test
    void authorityKeyIdentifierIsTheRootsSubjectKeyIdentifier() throws Exception {
        var aki = AuthorityKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(
                issuing.getExtensionValue(Extension.authorityKeyIdentifier.getId())));
        var rootSki = SubjectKeyIdentifier.getInstance(JcaX509ExtensionUtils.parseExtensionValue(
                root.getExtensionValue(Extension.subjectKeyIdentifier.getId())));

        assertThat(aki.getKeyIdentifierOctets()).isEqualTo(rootSki.getKeyIdentifier());
        assertThat(aki.getAuthorityCertIssuer()).as("key identifier only").isNull();
    }

    @Test
    void pointsToTheRootCrl() throws Exception {
        var crlDp = CRLDistPoint.getInstance(JcaX509ExtensionUtils.parseExtensionValue(
                issuing.getExtensionValue(Extension.cRLDistributionPoints.getId())));

        GeneralName[] names = GeneralNames.getInstance(
                        crlDp.getDistributionPoints()[0].getDistributionPoint().getName())
                .getNames();
        assertThat(names).hasSize(1);
        assertThat(names[0].getTagNo()).isEqualTo(GeneralName.uniformResourceIdentifier);
        assertThat(names[0].getName().toString()).isEqualTo(ROOT_CRL.toString());
    }

    @Test
    void refusesAnIssuingKeyThatIsNotOnP384() {
        KeyPair p256 = KeyPairs.generate(EcCurve.P256, RANDOM);

        assertThatThrownBy(() -> sign(p256, NOW))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("issuing CA key");
    }

    @Test
    void refusesARootPrivateKeyThatDoesNotMatchTheRootCertificate() {
        KeyPair impostor = KeyPairs.generate(EcCurve.P384, RANDOM);

        assertThatThrownBy(() -> IssuingCaCertificates.sign(
                        root,
                        impostor.getPrivate(),
                        issuingKeys.getPublic(),
                        "CivicMesh Issuing CA 1",
                        ROOT_CRL,
                        NOW,
                        RANDOM))
                .isInstanceOf(PkiException.class);
    }

    @Test
    void refusesToOutliveTheRoot() {
        // The root expires on 2036-12-01; a one-year certificate signed in 2036 would outlive it.
        Instant lateInTheRootsLife = Instant.parse("2036-06-01T00:00:00Z");

        assertThatThrownBy(() -> sign(issuingKeys, lateInTheRootsLife))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("new root generation");
    }

    @Test
    void refusesWhenTheRootIsNotYetValid() {
        assertThatThrownBy(() -> sign(issuingKeys, ROOT_CREATED.minusSeconds(3_600)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void refusesAnIssuerThatIsNotAllowedToCreateCas() {
        // The issuing CA itself has pathLen 0: it must not be able to sign another CA.
        KeyPair anotherKeys = KeyPairs.generate(EcCurve.P384, RANDOM);

        assertThatThrownBy(() -> IssuingCaCertificates.sign(
                        issuing, issuingKeys.getPrivate(), anotherKeys.getPublic(), "Rogue CA", ROOT_CRL, NOW, RANDOM))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not allowed to issue CA certificates");
    }
}
