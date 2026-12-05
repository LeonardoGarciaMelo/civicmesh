package org.civicmesh.pki;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** The last step shared by every certificate the profile builds: sign, then verify the result. */
final class CertificateSigning {

    private CertificateSigning() {}

    /**
     * Signs the certificate with the issuer's private key and checks the signature with the issuer's public key.
     *
     * <p>The signature algorithm follows the <em>issuer's</em> curve (ADR-0007): a P-384 CA signs with SHA-384. The
     * final verification fails if {@code issuerPrivateKey} does not belong to {@code issuerPublicKey}, so a mismatched
     * key pair is caught at issuance instead of when a relying party rejects the certificate.
     */
    static X509Certificate signAndVerify(
            X509v3CertificateBuilder builder,
            PrivateKey issuerPrivateKey,
            PublicKey issuerPublicKey,
            SecureRandom random)
            throws GeneralSecurityException, OperatorCreationException {
        ContentSigner signer = new JcaContentSignerBuilder(
                        EcCurve.of(issuerPublicKey).signatureAlgorithm())
                .setSecureRandom(random)
                .build(issuerPrivateKey);
        X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        certificate.verify(issuerPublicKey);
        return certificate;
    }
}
