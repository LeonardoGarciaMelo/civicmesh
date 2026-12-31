package org.civicmesh.pki;

import java.io.IOException;
import java.math.BigInteger;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** Answers "is this certificate still good?" with a signed statement: OCSP, RFC 6960. */
public final class OcspAnswers {

    /** What is known about a certificate. */
    public sealed interface Status {
        /** Issued by this CA and not revoked. */
        record Good() implements Status {}

        /** @param reasonCode RFC 5280 §5.3.1 */
        record Revoked(Instant at, int reasonCode) implements Status {}

        /** This CA has no record of it. */
        record Unknown() implements Status {}
    }

    /** @param certificate from {@link EndEntityCertificates#ocspResponder}; sent along with every answer */
    public record Responder(X509Certificate certificate, PrivateKey privateKey) {

        @Override
        public String toString() {
            return "Responder[privateKey=***]";
        }
    }

    /** RFC 9654 §2.1: a nonce longer than this must be refused. */
    private static final int MAX_NONCE_BYTES = 128;

    private OcspAnswers() {}

    /**
     * Answers a DER-encoded request. Always returns a DER-encoded response: a request that makes no sense gets the
     * protocol's own (unsigned) error.
     *
     * @param issuer the CA this responder speaks for; certificates of any other are reported unknown
     * @param statusOf looks a certificate up by its serial number
     * @param lifetime how long the asker may rely on the answer
     */
    public static byte[] answer(
            byte[] request,
            X509Certificate issuer,
            Responder responder,
            Function<BigInteger, Status> statusOf,
            Instant now,
            Duration lifetime,
            SecureRandom random) {
        OCSPReq parsed;
        Extension nonce;
        try {
            parsed = new OCSPReq(request);
            nonce = parsed.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
            if (parsed.getRequestList().length == 0 || !isAcceptable(nonce)) {
                return error(OCSPRespBuilder.MALFORMED_REQUEST);
            }
        } catch (IOException | RuntimeException malformed) { // BouncyCastle throws several kinds for bad input
            return error(OCSPRespBuilder.MALFORMED_REQUEST);
        }

        try {
            DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().build();
            X509CertificateHolder ca = new JcaX509CertificateHolder(issuer);
            X509CertificateHolder signer = new JcaX509CertificateHolder(responder.certificate());
            // Identified by the SHA-1 of its key, as RFC 6960 §4.2.1 prescribes. An identifier, not a protection.
            BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(
                    new RespID(signer.getSubjectPublicKeyInfo(), digests.get(RespID.HASH_SHA1)));
            for (Req question : parsed.getRequestList()) {
                CertificateID id = question.getCertID();
                Status status = isAbout(ca, id, digests) ? statusOf.apply(id.getSerialNumber()) : new Status.Unknown();
                builder.addResponse(id, encode(status), Date.from(now), Date.from(now.plus(lifetime)), null);
            }
            if (nonce != null) {
                builder.setResponseExtensions(new Extensions(nonce)); // proves the answer is not an old one replayed
            }
            var contentSigner = new JcaContentSignerBuilder(
                            EcCurve.of(responder.certificate().getPublicKey()).signatureAlgorithm())
                    .setSecureRandom(random)
                    .build(responder.privateKey());
            var basic = builder.build(contentSigner, new X509CertificateHolder[] {signer}, Date.from(now));
            return new OCSPRespBuilder()
                    .build(OCSPRespBuilder.SUCCESSFUL, basic)
                    .getEncoded();
        } catch (OCSPException | OperatorCreationException | CertificateEncodingException | IOException e) {
            throw new PkiException("Could not sign the OCSP response", e);
        }
    }

    private static boolean isAcceptable(Extension nonce) {
        if (nonce == null) {
            return true;
        }
        int length = ASN1OctetString.getInstance(nonce.getParsedValue()).getOctets().length;
        return length >= 1 && length <= MAX_NONCE_BYTES;
    }

    /** A request names the issuer by hashes of its name and key, computed with an algorithm the asker chose. */
    private static boolean isAbout(X509CertificateHolder ca, CertificateID id, DigestCalculatorProvider digests) {
        try {
            return id.matchesIssuer(ca, digests);
        } catch (OCSPException unsupportedAlgorithm) {
            return false;
        }
    }

    private static CertificateStatus encode(Status status) {
        return switch (status) {
            case Status.Good() -> CertificateStatus.GOOD;
            case Status.Revoked(Instant at, int reasonCode) -> new RevokedStatus(Date.from(at), reasonCode);
            case Status.Unknown() -> new UnknownStatus();
        };
    }

    private static byte[] error(int code) {
        try {
            return new OCSPRespBuilder().build(code, null).getEncoded();
        } catch (OCSPException | IOException e) {
            throw new PkiException("Could not encode the OCSP error", e);
        }
    }
}
