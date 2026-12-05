package org.civicmesh.pki;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SecureRandom;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCSException;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

/**
 * Certificate signing requests — PKCS #10, RFC 2986.
 *
 * <p>A CSR carries a public key and is signed with the matching private key. The CA learns two things from it: the
 * key to certify, and that the requester really holds the private key (<em>proof of possession</em>). It does NOT
 * learn who the requester is — that comes from a separate check (ADR-0008) — so the names inside a CSR are ignored
 * and the CA sets the subject itself (ADR-0007).
 */
public final class CertificateRequests {

    private CertificateRequests() {}

    /** Creates a CSR for {@code keyPair}, signed with its private key. */
    public static PKCS10CertificationRequest create(KeyPair keyPair, X500Name subject, SecureRandom random) {
        try {
            var signer = new JcaContentSignerBuilder(
                            EcCurve.of(keyPair.getPublic()).signatureAlgorithm())
                    .setSecureRandom(random)
                    .build(keyPair.getPrivate());
            return new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic()).build(signer);
        } catch (OperatorCreationException e) {
            throw new PkiException("Could not create the certificate signing request", e);
        }
    }

    /**
     * Checks a received CSR and returns the public key it carries.
     *
     * @param expectedCurve the curve the profile requires for this kind of certificate
     * @throws InvalidCertificateRequestException if the signature does not prove possession of the private key, or the
     *     key is not on {@code expectedCurve}
     */
    public static PublicKey verifiedPublicKey(PKCS10CertificationRequest request, EcCurve expectedCurve) {
        PublicKey publicKey;
        try {
            publicKey = new JcaPKCS10CertificationRequest(request).getPublicKey();
        } catch (GeneralSecurityException e) {
            throw new InvalidCertificateRequestException("The request does not contain a usable public key.", e);
        }

        EcCurve curve;
        try {
            curve = EcCurve.of(publicKey);
        } catch (IllegalArgumentException e) {
            throw new InvalidCertificateRequestException("The request key is not allowed: " + e.getMessage(), e);
        }
        if (curve != expectedCurve) {
            throw new InvalidCertificateRequestException("The request key must be on " + expectedCurve.standardName()
                    + ", but is on " + curve.standardName() + ".");
        }

        try {
            if (!request.isSignatureValid(new JcaContentVerifierProviderBuilder().build(publicKey))) {
                throw new InvalidCertificateRequestException(
                        "The request signature is invalid: possession of the private key is not proven.");
            }
        } catch (OperatorCreationException | PKCSException e) {
            throw new InvalidCertificateRequestException("The request signature cannot be checked.", e);
        }
        return publicKey;
    }

    public static String toPem(PKCS10CertificationRequest request) {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(out)) {
            pem.writeObject(request);
        } catch (IOException e) {
            throw new PkiException("Could not PEM-encode the certificate signing request", e);
        }
        return out.toString();
    }

    /** @throws InvalidCertificateRequestException if the text is not exactly one PEM certificate request */
    public static PKCS10CertificationRequest fromPem(String pem) {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            Object first = parser.readObject();
            if (!(first instanceof PKCS10CertificationRequest request)) {
                throw new InvalidCertificateRequestException("Expected a PEM 'CERTIFICATE REQUEST'.", null);
            }
            if (parser.readObject() != null) {
                throw new InvalidCertificateRequestException("Expected exactly one certificate request.", null);
            }
            return request;
        } catch (IOException e) {
            throw new InvalidCertificateRequestException("The certificate request is not valid PEM.", e);
        }
    }
}
