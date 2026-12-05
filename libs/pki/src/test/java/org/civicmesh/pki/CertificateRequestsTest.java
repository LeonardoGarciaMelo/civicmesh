package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.SecureRandom;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.Test;

class CertificateRequestsTest {

    private static final X500Name SUBJECT = new X500Name("CN=requested name");

    private final SecureRandom random = new SecureRandom();

    @Test
    void validRequestYieldsItsPublicKey() {
        KeyPair keys = KeyPairs.generate(EcCurve.P384, random);
        PKCS10CertificationRequest request = CertificateRequests.create(keys, SUBJECT, random);

        assertThat(CertificateRequests.verifiedPublicKey(request, EcCurve.P384)).isEqualTo(keys.getPublic());
    }

    @Test
    void requestSignedWithAnotherKeyIsRejected() throws Exception {
        // An attacker copies someone's public key into a request but cannot sign it with the matching private key.
        KeyPair victim = KeyPairs.generate(EcCurve.P384, random);
        KeyPair attacker = KeyPairs.generate(EcCurve.P384, random);
        CertificationRequest attackerRequest =
                CertificateRequests.create(attacker, SUBJECT, random).toASN1Structure();
        CertificationRequest victimRequest =
                CertificateRequests.create(victim, SUBJECT, random).toASN1Structure();
        // Victim's key and attributes, attacker's signature.
        var forged = new PKCS10CertificationRequest(new CertificationRequest(
                victimRequest.getCertificationRequestInfo(),
                attackerRequest.getSignatureAlgorithm(),
                attackerRequest.getSignature()));

        assertThatThrownBy(() -> CertificateRequests.verifiedPublicKey(forged, EcCurve.P384))
                .isInstanceOf(InvalidCertificateRequestException.class)
                .hasMessageContaining("possession");
    }

    @Test
    void requestOnTheWrongCurveIsRejected() {
        PKCS10CertificationRequest request =
                CertificateRequests.create(KeyPairs.generate(EcCurve.P256, random), SUBJECT, random);

        assertThatThrownBy(() -> CertificateRequests.verifiedPublicKey(request, EcCurve.P384))
                .isInstanceOf(InvalidCertificateRequestException.class)
                .hasMessageContaining("secp384r1");
    }

    @Test
    void pemRoundTrips() {
        PKCS10CertificationRequest request =
                CertificateRequests.create(KeyPairs.generate(EcCurve.P256, random), SUBJECT, random);

        String pem = CertificateRequests.toPem(request);

        assertThat(pem).startsWith("-----BEGIN CERTIFICATE REQUEST-----");
        assertThat(CertificateRequests.fromPem(pem)).isEqualTo(request);
    }

    @Test
    void pemThatIsNotARequestIsRejected() {
        KeyPair keys = KeyPairs.generate(EcCurve.P384, random);
        String certificatePem = CertificateEncoding.toPem(
                RootCaCertificates.selfSign(keys, "Not a request", java.time.Instant.now(), random));

        assertThatThrownBy(() -> CertificateRequests.fromPem(certificatePem))
                .isInstanceOf(InvalidCertificateRequestException.class);
        assertThatThrownBy(() -> CertificateRequests.fromPem("garbage"))
                .isInstanceOf(InvalidCertificateRequestException.class);
    }
}
