package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class CertificateEncodingTest {

    private static X509Certificate certificate;

    @BeforeAll
    static void createCertificate() {
        SecureRandom random = new SecureRandom();
        certificate = RootCaCertificates.selfSign(
                KeyPairs.generate(EcCurve.P384, random), "Encoding Test CA", Instant.now(), random);
    }

    @Test
    void pemRoundTripsThroughTheJdkCertificateParser() throws Exception {
        String pem = CertificateEncoding.toPem(certificate);

        assertThat(pem).startsWith("-----BEGIN CERTIFICATE-----").contains("-----END CERTIFICATE-----");
        var parsed = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
        assertThat(parsed).isEqualTo(certificate);
    }

    @Test
    void pemContainsNoPrivateKey() {
        assertThat(CertificateEncoding.toPem(certificate)).doesNotContain("PRIVATE KEY");
    }

    @Test
    void cmsRoundTrips() {
        byte[] cms = CertificateEncoding.toCertsOnlyCms(List.of(certificate));

        assertThat(CertificateEncoding.fromCertsOnlyCms(cms)).containsExactly(certificate);
        assertThatIllegalArgumentException()
                .isThrownBy(() -> CertificateEncoding.fromCertsOnlyCms(new byte[] {0x30, 1, 2}));
    }

    @Test
    void fingerprintIsTheColonSeparatedSha256OfTheDerEncoding() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());

        String fingerprint = CertificateEncoding.sha256Fingerprint(certificate);

        assertThat(fingerprint).matches("([0-9A-F]{2}:){31}[0-9A-F]{2}");
        assertThat(fingerprint.replace(":", ""))
                .isEqualTo(HexFormat.of().withUpperCase().formatHex(digest));
    }
}
