package org.civicmesh.pki;

import java.io.IOException;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.Period;
import java.util.Date;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;

/**
 * Builds issuing CA certificates, signed by the root CA (ADR-0007).
 *
 * <p>The issuing CA is the online CA inside trust-ca. Its certificate is what links it to the trust anchor: relying
 * parties trust the root, and the root vouches for this key.
 */
public final class IssuingCaCertificates {

    public static final EcCurve KEY_CURVE = EcCurve.P384;
    public static final Period LIFETIME = Period.ofYears(1);

    /** The issuing CA may sign end-entity certificates but not further CAs. */
    public static final int PATH_LENGTH = 0;

    private IssuingCaCertificates() {}

    /**
     * Signs a certificate for an issuing CA key.
     *
     * @param root the root CA certificate (the issuer)
     * @param rootPrivateKey the root CA private key; must belong to {@code root}
     * @param issuingPublicKey the key to certify, normally taken from a verified CSR
     * @param commonName e.g. {@code CivicMesh Issuing CA 1}
     * @param rootCrlUrl where relying parties download the root's CRL, to check that this certificate is not revoked
     * @throws IllegalArgumentException if a key is on the wrong curve or {@code root} cannot issue CA certificates
     * @throws IllegalStateException if the root is not valid now, or expires before the new certificate would
     */
    public static X509Certificate sign(
            X509Certificate root,
            PrivateKey rootPrivateKey,
            PublicKey issuingPublicKey,
            String commonName,
            URI rootCrlUrl,
            Instant now,
            SecureRandom random) {
        requireCurve(issuingPublicKey, "issuing CA");
        requireCurve(root.getPublicKey(), "root CA");
        requireCanIssueCaCertificates(root);
        Validity validity = Validity.startingAt(now, LIFETIME);
        requireWithinIssuerValidity(root, now, validity);

        try {
            // The issuer name is copied byte for byte from the root's subject. Chain building matches these names, and
            // re-encoding them (e.g. as a different string type) could make the match fail.
            X500Name issuer = new JcaX509CertificateHolder(root).getSubject();
            X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                            issuer,
                            SerialNumbers.random(random),
                            Date.from(validity.notBefore()),
                            Date.from(validity.notAfter()),
                            DistinguishedNames.issuingCa(commonName),
                            issuingPublicKey)
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(PATH_LENGTH))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                    .addExtension(
                            Extension.subjectKeyIdentifier,
                            false,
                            new JcaX509ExtensionUtils().createSubjectKeyIdentifier(issuingPublicKey))
                    .addExtension(Extension.authorityKeyIdentifier, false, authorityKeyIdentifier(root))
                    .addExtension(Extension.cRLDistributionPoints, false, crlDistributionPoint(rootCrlUrl));

            return CertificateSigning.signAndVerify(builder, rootPrivateKey, root.getPublicKey(), random);
        } catch (GeneralSecurityException | OperatorCreationException | IOException e) {
            throw new PkiException("Could not create the issuing CA certificate", e);
        }
    }

    private static void requireCurve(PublicKey key, String role) {
        if (EcCurve.of(key) != KEY_CURVE) {
            throw new IllegalArgumentException("The " + role + " key must be on " + KEY_CURVE.standardName());
        }
    }

    /** {@code getBasicConstraints()} is -1 for a non-CA, else the path length (Integer.MAX_VALUE when unlimited). */
    private static void requireCanIssueCaCertificates(X509Certificate root) {
        boolean[] keyUsage = root.getKeyUsage();
        boolean canSignCertificates = keyUsage != null && keyUsage[5];
        if (root.getBasicConstraints() < 1 || !canSignCertificates) {
            throw new IllegalArgumentException("The issuer certificate is not allowed to issue CA certificates.");
        }
    }

    /**
     * A certificate is only valid while its issuer is: one that outlives its issuer would be rejected by relying
     * parties after the issuer expires, despite its own dates. Refusing is clearer than silently shortening it.
     */
    private static void requireWithinIssuerValidity(X509Certificate root, Instant now, Validity validity) {
        if (now.isBefore(root.getNotBefore().toInstant())
                || now.isAfter(root.getNotAfter().toInstant())) {
            throw new IllegalStateException("The root CA certificate is not valid at " + now + ".");
        }
        if (validity.notAfter().isAfter(root.getNotAfter().toInstant())) {
            throw new IllegalStateException(
                    "The root CA expires on " + root.getNotAfter().toInstant() + ", before the issuing CA would ("
                            + validity.notAfter() + "). Create a new root generation.");
        }
    }

    /** RFC 5280 §4.2.1.1: the key identifier MUST be the issuer's subject key identifier. */
    private static AuthorityKeyIdentifier authorityKeyIdentifier(X509Certificate issuer) {
        byte[] subjectKeyIdentifier = issuer.getExtensionValue(Extension.subjectKeyIdentifier.getId());
        if (subjectKeyIdentifier == null) {
            throw new IllegalArgumentException("The issuer certificate has no subject key identifier.");
        }
        byte[] keyIdentifier = ASN1OctetString.getInstance(
                        ASN1OctetString.getInstance(subjectKeyIdentifier).getOctets())
                .getOctets();
        return new AuthorityKeyIdentifier(keyIdentifier);
    }

    private static CRLDistPoint crlDistributionPoint(URI url) {
        GeneralName location = new GeneralName(GeneralName.uniformResourceIdentifier, url.toString());
        DistributionPoint point =
                new DistributionPoint(new DistributionPointName(new GeneralNames(location)), null, null);
        return new CRLDistPoint(new DistributionPoint[] {point});
    }
}
