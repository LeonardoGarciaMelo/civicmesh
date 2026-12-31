package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CertificateSubjectTest {

    private static final KeyPair KEYS = KeyPairs.generate(EcCurve.P256, new SecureRandom());

    @Test
    void readsBackWhatTheProfileWrites() throws Exception {
        X509Certificate agency = certificate(DistinguishedNames.agency("traffic-department"));
        X509Certificate operator = certificate(DistinguishedNames.operator("alice"));

        assertThat(CertificateSubject.agencyCode(agency)).hasValue("traffic-department");
        assertThat(CertificateSubject.of(operator)).hasValue(new CertificateSubject("Operators", "alice"));
        assertThat(CertificateSubject.agencyCode(operator)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "CN=traffic-department",
                "O=Another,OU=Agencies,CN=traffic-department",
                "O=CivicMesh,OU=Operators,OU=Agencies,CN=traffic-department",
                "O=CivicMesh,OU=Agencies,CN=civil-registry,CN=traffic-department",
                "O=CivicMesh,OU=Agencies+CN=traffic-department"
            })
    void anyOtherSubjectNamesNobody(String subject) throws Exception {
        assertThat(CertificateSubject.of(certificate(new X500Name(subject)))).isEmpty();
    }

    private static X509Certificate certificate(X500Name subject) throws Exception {
        Date now = Date.from(Instant.now());
        return new JcaX509CertificateConverter()
                .getCertificate(
                        new JcaX509v3CertificateBuilder(subject, BigInteger.ONE, now, now, subject, KEYS.getPublic())
                                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(KEYS.getPrivate())));
    }
}
