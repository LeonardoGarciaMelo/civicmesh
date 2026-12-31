package org.civicmesh.pki;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CRLException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Signs certificate revocation lists: which certificates of a CA must no longer be accepted (RFC 5280 §5). */
public final class RevocationLists {

    /** @param reasonCode RFC 5280 §5.3.1 */
    public record Entry(BigInteger serialNumber, Instant revokedAt, int reasonCode) {}

    private RevocationLists() {}

    /**
     * @param issuer the CA whose certificates are listed; it must be allowed to sign CRLs
     * @param issuerKey its private key
     * @param number must be greater than that of every earlier CRL of this CA
     * @param lifetime how long relying parties may use the list before they must fetch a newer one
     */
    public static X509CRL sign(
            X509Certificate issuer,
            PrivateKey issuerKey,
            long number,
            Collection<Entry> entries,
            Instant now,
            Duration lifetime,
            SecureRandom random) {
        boolean[] keyUsage = issuer.getKeyUsage();
        if (keyUsage == null || !keyUsage[6]) {
            throw new IllegalArgumentException("The issuer certificate is not allowed to sign CRLs.");
        }
        Validity validity = Validity.startingAt(now, lifetime);
        try {
            // The issuer name is copied byte for byte, as in certificates: relying parties match it.
            X509v2CRLBuilder builder = new X509v2CRLBuilder(
                    new JcaX509CertificateHolder(issuer).getSubject(), Date.from(validity.notBefore()));
            builder.setNextUpdate(Date.from(validity.notAfter()));
            for (Entry entry : entries) {
                builder.addCRLEntry(entry.serialNumber(), Date.from(entry.revokedAt()), entry.reasonCode());
            }
            builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(number)));
            builder.addExtension(
                    Extension.authorityKeyIdentifier, false, ProfileExtensions.authorityKeyIdentifier(issuer));

            var signer = new JcaContentSignerBuilder(
                            EcCurve.of(issuer.getPublicKey()).signatureAlgorithm())
                    .setSecureRandom(random)
                    .build(issuerKey);
            X509CRL crl = new JcaX509CRLConverter().getCRL(builder.build(signer));
            crl.verify(issuer.getPublicKey()); // catches a key that is not the issuer's
            return crl;
        } catch (GeneralSecurityException | OperatorCreationException | IOException e) {
            throw new PkiException("Could not sign the certificate revocation list", e);
        }
    }

    /**
     * Reads a PEM or DER list and checks that {@code issuer} signed it. Does not check whether it is still current.
     *
     * @throws IllegalArgumentException if it is not a CRL, or not one of this issuer's
     */
    public static X509CRL read(byte[] encoded, X509Certificate issuer) {
        try {
            X509CRL crl =
                    (X509CRL) CertificateFactory.getInstance("X.509").generateCRL(new ByteArrayInputStream(encoded));
            if (crl == null || !crl.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                throw new IllegalArgumentException(
                        "Not a CRL of " + issuer.getSubjectX500Principal().getName() + ".");
            }
            crl.verify(issuer.getPublicKey());
            return crl;
        } catch (CRLException e) {
            throw new IllegalArgumentException("Not a valid CRL.", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(
                    "The CRL was not signed by "
                            + issuer.getSubjectX500Principal().getName() + ".",
                    e);
        }
    }

    /** The CRL number, which grows with every list of the same issuer (RFC 5280 §5.2.3). */
    public static long number(X509CRL crl) {
        byte[] extension = crl.getExtensionValue(Extension.cRLNumber.getId());
        if (extension == null) {
            throw new IllegalArgumentException("The CRL has no number.");
        }
        return ASN1Integer.getInstance(ASN1OctetString.getInstance(extension).getOctets())
                .longValueExact();
    }

    /** The certificates listed, to carry over to the next list. */
    public static List<Entry> entries(X509CRL crl) {
        if (crl.getRevokedCertificates() == null) {
            return List.of();
        }
        return crl.getRevokedCertificates().stream()
                .map(entry -> new Entry(
                        entry.getSerialNumber(),
                        entry.getRevocationDate().toInstant(),
                        // The JDK declares the reasons in the order of their RFC 5280 codes; none means unspecified.
                        entry.getRevocationReason() == null
                                ? 0
                                : entry.getRevocationReason().ordinal()))
                .toList();
    }

    public static String toPem(X509CRL crl) {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(out)) {
            pem.writeObject(crl);
        } catch (IOException e) {
            throw new PkiException("Could not PEM-encode the CRL", e);
        }
        return out.toString();
    }
}
