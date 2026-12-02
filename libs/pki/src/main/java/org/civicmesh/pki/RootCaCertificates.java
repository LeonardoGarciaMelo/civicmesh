package org.civicmesh.pki;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.Period;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * Builds the self-signed root CA certificate of the CivicMesh profile (ADR-0007).
 *
 * <p>The root is the trust anchor: every relying party trusts it directly, and it is only ever used, offline, to
 * sign issuing CA certificates and the root CRL.
 */
public final class RootCaCertificates {

    public static final EcCurve KEY_CURVE = EcCurve.P384;
    public static final Period LIFETIME = Period.ofYears(10);

    /** The root may have exactly one level of CA below it (the issuing CA), which itself may have none. */
    public static final int PATH_LENGTH = 1;

    private RootCaCertificates() {}

    /**
     * Creates the self-signed root certificate for {@code keyPair}.
     *
     * @param keyPair a P-384 key pair; the private key signs the certificate, the public key is certified
     * @param commonName e.g. {@code CivicMesh Root CA R1}
     * @param now the issuance time
     * @throws IllegalArgumentException if the key is not on P-384
     */
    public static X509Certificate selfSign(KeyPair keyPair, String commonName, Instant now, SecureRandom random) {
        if (EcCurve.of(keyPair.getPublic()) != KEY_CURVE) {
            throw new IllegalArgumentException("The root CA key must be on " + KEY_CURVE.standardName());
        }
        X500Name name = DistinguishedNames.rootCa(commonName);
        Validity validity = Validity.startingAt(now, LIFETIME);

        try {
            JcaX509ExtensionUtils extensionUtils = new JcaX509ExtensionUtils();
            // Self-signed: subject and issuer are the same name.
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                            name,
                            SerialNumbers.random(random),
                            Date.from(validity.notBefore()),
                            Date.from(validity.notAfter()),
                            name,
                            keyPair.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(PATH_LENGTH))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                    .addExtension(
                            Extension.subjectKeyIdentifier,
                            false,
                            extensionUtils.createSubjectKeyIdentifier(keyPair.getPublic()));

            ContentSigner signer = new JcaContentSignerBuilder(KEY_CURVE.signatureAlgorithm())
                    .setSecureRandom(random)
                    .build(keyPair.getPrivate());
            X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(builder.build(signer));

            // Self-check: fails if the private key does not belong to the public key being certified.
            certificate.verify(keyPair.getPublic());
            return certificate;
        } catch (GeneralSecurityException | OperatorCreationException | IOException e) {
            throw new PkiException("Could not create the root CA certificate", e);
        }
    }
}
