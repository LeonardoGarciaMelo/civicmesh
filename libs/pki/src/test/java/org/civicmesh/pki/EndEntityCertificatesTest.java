package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class EndEntityCertificatesTest {

    private static final Instant ROOT_CREATED = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");
    private static final PkiEndpoints ENDPOINTS = new PkiEndpoints(
            URI.create("http://pki.civicmesh.test/crl/issuing-ca.crl"),
            URI.create("http://pki.civicmesh.test/ocsp"),
            URI.create("http://pki.civicmesh.test/ca/issuing-ca.crt"));
    private static final String SERVER_AUTH = KeyPurposeId.id_kp_serverAuth.getId();
    private static final String CLIENT_AUTH = KeyPurposeId.id_kp_clientAuth.getId();

    private static final SecureRandom RANDOM = new SecureRandom();
    private static X509Certificate root;
    private static KeyPair issuingKeys;
    private static X509Certificate issuing;
    private static KeyPair agencyKeys;
    private static X509Certificate agency;

    @BeforeAll
    static void createChain() {
        KeyPair rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        root = RootCaCertificates.selfSign(rootKeys, "Test Root CA", ROOT_CREATED, RANDOM);
        issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        issuing = IssuingCaCertificates.sign(
                root,
                rootKeys.getPrivate(),
                issuingKeys.getPublic(),
                "Test Issuing CA",
                URI.create("http://pki.civicmesh.test/crl/root-ca.crl"),
                NOW.minusSeconds(86_400),
                RANDOM);
        agencyKeys = KeyPairs.generate(EcCurve.P256, RANDOM);
        agency = issueAgency(agencyKeys, "traffic-department");
    }

    private static X509Certificate issueAgency(KeyPair keys, String code) {
        return EndEntityCertificates.agency(
                issuing, issuingKeys.getPrivate(), keys.getPublic(), code, ENDPOINTS, NOW, RANDOM);
    }

    // --- the chain, as relying parties check it ----------------------------------------------------------------

    @Test
    void agencyCertificateValidatesUpToTheRootForBothTlsRoles() throws Exception {
        assertValidFor(agency, SERVER_AUTH);
        assertValidFor(agency, CLIENT_AUTH);
    }

    @Test
    void operatorCertificateValidatesForClientAuthenticationOnly() throws Exception {
        X509Certificate operator = EndEntityCertificates.operator(
                issuing,
                issuingKeys.getPrivate(),
                KeyPairs.generate(EcCurve.P256, RANDOM).getPublic(),
                "alice",
                ENDPOINTS,
                NOW,
                RANDOM);

        assertValidFor(operator, CLIENT_AUTH);
        assertThatThrownBy(() -> assertValidFor(operator, SERVER_AUTH))
                .as("a person's certificate must not be usable to impersonate a server")
                .isInstanceOf(java.security.cert.CertPathValidatorException.class);
        assertThat(operator.getExtendedKeyUsage()).containsExactly(CLIENT_AUTH);
        assertThat(operator.getSubjectX500Principal().getName()).isEqualTo("CN=alice,OU=Operators,O=CivicMesh");
        assertThat(operator.getSubjectAlternativeNames())
                .as("a person has no DNS name")
                .isNull();
        assertThat(operator.getNotAfter().toInstant()).isEqualTo(NOW.plusSeconds(7 * 86_400));
    }

    @Test
    void serviceCertificateValidatesForServerAuthenticationOnlyUnderAllItsNames() throws Exception {
        X509Certificate service = EndEntityCertificates.service(
                issuing,
                issuingKeys.getPrivate(),
                KeyPairs.generate(EcCurve.P256, RANDOM).getPublic(),
                "trust-ca",
                List.of("ca.civicmesh.test", "localhost"),
                ENDPOINTS,
                NOW,
                RANDOM);

        assertValidFor(service, SERVER_AUTH);
        assertThatThrownBy(() -> assertValidFor(service, CLIENT_AUTH))
                .isInstanceOf(java.security.cert.CertPathValidatorException.class);
        assertThat(service.getSubjectAlternativeNames())
                .containsExactly(List.of(2, "ca.civicmesh.test"), List.of(2, "localhost"));
        assertThat(service.getSubjectX500Principal().getName()).isEqualTo("CN=trust-ca,OU=Services,O=CivicMesh");
    }

    // --- the agency profile, field by field (ADR-0007) ---------------------------------------------------------

    @Test
    void subjectAndDnsNameComeFromTheAgencyCode() throws Exception {
        assertThat(agency.getSubjectX500Principal().getName())
                .isEqualTo("CN=traffic-department,OU=Agencies,O=CivicMesh");
        assertThat(agency.getSubjectAlternativeNames())
                .containsExactly(List.of(2, "traffic-department.agencies.civicmesh.test")); // 2 = dNSName
        assertThat(agency.getIssuerX500Principal()).isEqualTo(issuing.getSubjectX500Principal());
    }

    @Test
    void isAShortLivedP256CertificateSignedWithEcdsaSha384() {
        assertThat(EcCurve.of(agency.getPublicKey())).isEqualTo(EcCurve.P256);
        assertThat(agency.getSigAlgName())
                .as("follows the issuing CA's P-384 key")
                .isEqualTo("SHA384withECDSA");
        assertThat(agency.getNotBefore().toInstant()).isEqualTo(NOW.minusSeconds(300));
        assertThat(agency.getNotAfter().toInstant()).isEqualTo(NOW.plusSeconds(86_400));
    }

    @Test
    void isNotACaAndMayOnlySignForTlsAsServerAndClient() throws Exception {
        assertThat(agency.getBasicConstraints()).isEqualTo(-1);
        boolean[] keyUsage = agency.getKeyUsage();
        assertThat(keyUsage[0]).as("digitalSignature").isTrue();
        for (int bit = 1; bit < keyUsage.length; bit++) {
            assertThat(keyUsage[bit]).as("key usage bit %d", bit).isFalse();
        }
        assertThat(agency.getExtendedKeyUsage()).containsExactlyInAnyOrder(SERVER_AUTH, CLIENT_AUTH);
        assertThat(agency.getCriticalExtensionOIDs())
                .containsExactlyInAnyOrder(Extension.basicConstraints.getId(), Extension.keyUsage.getId());
    }

    @Test
    void pointsRelyingPartiesToTheCrlOcspAndIssuerCertificate() throws Exception {
        var crl = CRLDistPoint.getInstance(extension(agency, Extension.cRLDistributionPoints));
        String crlUrl = GeneralNames.getInstance(
                        crl.getDistributionPoints()[0].getDistributionPoint().getName())
                .getNames()[0]
                .getName()
                .toString();
        assertThat(crlUrl).isEqualTo("http://pki.civicmesh.test/crl/issuing-ca.crl");

        var aia = AuthorityInformationAccess.getInstance(extension(agency, Extension.authorityInfoAccess));
        assertThat(aia.getAccessDescriptions())
                .extracting(
                        AccessDescription::getAccessMethod,
                        d -> d.getAccessLocation().getName().toString())
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(
                                AccessDescription.id_ad_ocsp, "http://pki.civicmesh.test/ocsp"),
                        org.assertj.core.groups.Tuple.tuple(
                                AccessDescription.id_ad_caIssuers, "http://pki.civicmesh.test/ca/issuing-ca.crt"));
    }

    @Test
    void authorityKeyIdentifierIsTheIssuingCasSubjectKeyIdentifier() throws Exception {
        var aki = AuthorityKeyIdentifier.getInstance(extension(agency, Extension.authorityKeyIdentifier));
        var issuingSki = SubjectKeyIdentifier.getInstance(extension(issuing, Extension.subjectKeyIdentifier));

        assertThat(aki.getKeyIdentifierOctets()).isEqualTo(issuingSki.getKeyIdentifier());
    }

    // --- refusals ----------------------------------------------------------------------------------------------

    @Test
    void refusesAKeyThatIsNotOnP256() {
        KeyPair p384 = KeyPairs.generate(EcCurve.P384, RANDOM);

        assertThatThrownBy(() -> issueAgency(p384, "traffic-department"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("secp256r1");
    }

    @Test
    void refusesAnAgencyCodeThatIsNotADnsLabel() {
        assertThatThrownBy(() -> issueAgency(agencyKeys, "Traffic Department"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("DNS label");
        assertThatThrownBy(() -> issueAgency(agencyKeys, "evil.example.com"))
                .as("a dot would let a code impersonate another domain")
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void anEndEntityCannotIssueCertificates() {
        KeyPair victimKeys = KeyPairs.generate(EcCurve.P256, RANDOM);

        assertThatThrownBy(() -> EndEntityCertificates.agency(
                        agency,
                        agencyKeys.getPrivate(),
                        victimKeys.getPublic(),
                        "civil-registry",
                        ENDPOINTS,
                        NOW,
                        RANDOM))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not a CA");
    }

    @Test
    void refusesToOutliveTheIssuingCa() {
        Instant hoursBeforeIssuingExpiry = issuing.getNotAfter().toInstant().minusSeconds(3_600);

        assertThatThrownBy(() -> EndEntityCertificates.agency(
                        issuing,
                        issuingKeys.getPrivate(),
                        agencyKeys.getPublic(),
                        "traffic-department",
                        ENDPOINTS,
                        hoursBeforeIssuingExpiry,
                        RANDOM))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Rotate the issuing CA");
    }

    @Test
    void refusesAnIssuerKeyThatDoesNotMatchTheIssuerCertificate() {
        KeyPair impostor = KeyPairs.generate(EcCurve.P384, RANDOM);

        assertThatThrownBy(() -> EndEntityCertificates.agency(
                        issuing,
                        impostor.getPrivate(),
                        agencyKeys.getPublic(),
                        "traffic-department",
                        ENDPOINTS,
                        NOW,
                        RANDOM))
                .isInstanceOf(PkiException.class);
    }

    @Test
    void endpointsMustBeAbsoluteHttpUrls() {
        URI ok = URI.create("http://pki.civicmesh.test/x");

        assertThatThrownBy(() -> new PkiEndpoints(URI.create("https://pki.civicmesh.test/crl"), ok, ok))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PkiEndpoints(ok, URI.create("/ocsp"), ok))
                .isInstanceOf(IllegalArgumentException.class);
    }

    // --- helpers -------------------------------------------------------------------------------------------------

    /** Validates leaf → issuing CA → root as TLS does: signatures, dates, CA constraints and the required purpose. */
    private static void assertValidFor(X509Certificate leaf, String extendedKeyUsage) throws Exception {
        var path = CertificateFactory.getInstance("X.509").generateCertPath(List.of(leaf, issuing));
        var parameters = new PKIXParameters(Set.of(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false); // revocation arrives in step 1.7
        parameters.setDate(Date.from(NOW));
        X509CertSelector purpose = new X509CertSelector();
        purpose.setExtendedKeyUsage(Set.of(extendedKeyUsage));
        parameters.setTargetCertConstraints(purpose);

        CertPathValidator.getInstance("PKIX").validate(path, parameters);
    }

    private static org.bouncycastle.asn1.ASN1Primitive extension(
            X509Certificate certificate, org.bouncycastle.asn1.ASN1ObjectIdentifier oid) throws Exception {
        return JcaX509ExtensionUtils.parseExtensionValue(certificate.getExtensionValue(oid.getId()));
    }
}
