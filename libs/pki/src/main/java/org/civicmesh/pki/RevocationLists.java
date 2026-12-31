package org.civicmesh.pki;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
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
}
