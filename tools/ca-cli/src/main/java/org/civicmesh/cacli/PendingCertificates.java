package org.civicmesh.cacli;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.civicmesh.pki.EcCurve;
import org.civicmesh.pki.SerialNumbers;

/**
 * Placeholder certificates for keys that are waiting to be certified.
 *
 * <p>A Java keystore, PKCS #11 tokens included, cannot hold a private key without a certificate. Until the root signs
 * the real one, the key is stored with this self-signed stand-in — the same thing {@code keytool -genkeypair} does. It
 * is explicitly <em>not</em> a CA, chains to nothing, and is replaced by {@code issuing-install}.
 */
final class PendingCertificates {

    private static final Duration LIFETIME = Duration.ofDays(30);

    private PendingCertificates() {}

    static X509Certificate selfSigned(KeyPair keyPair, X500Name subject, Instant now, SecureRandom random)
            throws GeneralSecurityException, IOException, OperatorCreationException {
        var builder = new JcaX509v3CertificateBuilder(
                        subject,
                        SerialNumbers.random(random),
                        Date.from(now),
                        Date.from(now.plus(LIFETIME)),
                        subject,
                        keyPair.getPublic())
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        var signer = new JcaContentSignerBuilder(EcCurve.of(keyPair.getPublic()).signatureAlgorithm())
                .setSecureRandom(random)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }
}
