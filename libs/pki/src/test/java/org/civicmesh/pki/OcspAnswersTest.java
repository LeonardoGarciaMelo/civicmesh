package org.civicmesh.pki;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import java.net.URI;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Test;

/** The rules of the protocol. That real clients accept the answers is proven by OcspIT in trust-ca. */
class OcspAnswersTest {

    private static final Instant NOW = Instant.parse("2026-12-31T10:00:00Z");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final BigInteger GOOD = BigInteger.ONE;
    private static final BigInteger REVOKED = BigInteger.TWO;

    private final Ca ca = new Ca();
    private final KeyPair responderKeys = KeyPairs.generate(EcCurve.P256, RANDOM);
    private final X509Certificate responder = EndEntityCertificates.ocspResponder(
            ca.issuing, ca.issuingKeys.getPrivate(), responderKeys.getPublic(), NOW, RANDOM);

    @Test
    void reportsGoodRevokedAndUnknownCertificatesInOneSignedAnswer() throws Exception {
        BasicOCSPResp answer = ask(request(ca.issuing, null, GOOD, REVOKED, BigInteger.TEN));

        assertThat(answer.isSignatureValid(new JcaContentVerifierProviderBuilder().build(responder.getPublicKey())))
                .isTrue();
        assertThat(answer.getResponses()[0].getCertStatus()).isEqualTo(CertificateStatus.GOOD);
        var revoked = (RevokedStatus) answer.getResponses()[1].getCertStatus();
        assertThat(revoked.getRevocationTime().toInstant()).isEqualTo(NOW.minusSeconds(60));
        assertThat(revoked.getRevocationReason()).isEqualTo(1);
        assertThat(answer.getResponses()[2].getCertStatus()).isInstanceOf(UnknownStatus.class);
        assertThat(answer.getResponses()[0].getNextUpdate().toInstant()).isEqualTo(NOW.plusSeconds(600));
    }

    @Test
    void doesNotSpeakForAnotherCaEvenWithTheSameName() throws Exception {
        assertThat(ask(request(new Ca().issuing, null, GOOD)).getResponses()[0].getCertStatus())
                .isInstanceOf(UnknownStatus.class);
    }

    @Test
    void repeatsTheNonceSoThatAnAnswerCannotBeReplayed() throws Exception {
        byte[] nonce = {1, 2, 3, 4};

        Extension repeated =
                ask(request(ca.issuing, nonce, GOOD)).getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);

        assertThat(repeated.getParsedValue()).isEqualTo(new DEROctetString(nonce));
    }

    @Test
    void refusesWhatIsNotAProperRequest() throws Exception {
        for (byte[] bad : List.of(
                new byte[0],
                new byte[] {1, 2, 3},
                request(ca.issuing, null),
                request(ca.issuing, new byte[0], GOOD),
                request(ca.issuing, new byte[129], GOOD))) {
            assertThat(new OCSPResp(answer(bad)).getStatus()).isEqualTo(OCSPResp.MALFORMED_REQUEST);
        }
    }

    @Test
    void theResponderCertificateIsOnlyGoodForSigningAnswers() throws Exception {
        assertThat(responder.getExtendedKeyUsage()).containsExactly("1.3.6.1.5.5.7.3.9");
        assertThat(responder.getBasicConstraints()).isEqualTo(-1);
        assertThat(responder.getNonCriticalExtensionOIDs())
                .contains("1.3.6.1.5.5.7.48.1.5") // ocsp-nocheck
                .doesNotContain("2.5.29.31", "1.3.6.1.5.5.7.1.1"); // no CRL or OCSP address
        assertThat(Duration.between(NOW, responder.getNotAfter().toInstant())).isEqualTo(Duration.ofHours(24));
    }

    private BasicOCSPResp ask(byte[] request) throws Exception {
        OCSPResp response = new OCSPResp(answer(request));
        assertThat(response.getStatus()).isEqualTo(OCSPResp.SUCCESSFUL);
        return (BasicOCSPResp) response.getResponseObject();
    }

    private byte[] answer(byte[] request) {
        Map<BigInteger, OcspAnswers.Status> known = Map.of(
                GOOD, new OcspAnswers.Status.Good(),
                REVOKED, new OcspAnswers.Status.Revoked(NOW.minusSeconds(60), 1));
        return OcspAnswers.answer(
                request,
                ca.issuing,
                new OcspAnswers.Responder(responder, responderKeys.getPrivate()),
                serial -> known.getOrDefault(serial, new OcspAnswers.Status.Unknown()),
                NOW,
                Duration.ofMinutes(10),
                RANDOM);
    }

    private static byte[] request(X509Certificate issuer, byte[] nonce, BigInteger... serials) throws Exception {
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        OCSPReqBuilder builder = new OCSPReqBuilder();
        for (int i = 0; i < serials.length; i++) {
            // Clients still use SHA-1 here by default; newer ones SHA-256. Alternate.
            var algorithm =
                    i % 2 == 0 ? CertificateID.HASH_SHA1 : new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            builder.addRequest(
                    new CertificateID(digests.get(algorithm), new JcaX509CertificateHolder(issuer), serials[i]));
        }
        if (nonce != null) {
            builder.setRequestExtensions(new Extensions(new Extension(
                    OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false, new DEROctetString(nonce).getEncoded())));
        }
        return builder.build().getEncoded();
    }

    private static final class Ca {
        final KeyPair issuingKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
        final X509Certificate issuing;

        Ca() {
            KeyPair rootKeys = KeyPairs.generate(EcCurve.P384, RANDOM);
            X509Certificate root = RootCaCertificates.selfSign(rootKeys, "Test Root", NOW, RANDOM);
            issuing = IssuingCaCertificates.sign(
                    root,
                    rootKeys.getPrivate(),
                    issuingKeys.getPublic(),
                    "Test Issuing",
                    URI.create("http://pki.civicmesh.test/crl/root-ca.crl"),
                    NOW,
                    RANDOM);
        }
    }
}
