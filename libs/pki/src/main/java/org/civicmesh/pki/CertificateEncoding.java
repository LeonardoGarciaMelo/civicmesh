package org.civicmesh.pki;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.List;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.CMSAbsentContent;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;

/** Textual forms of a certificate: PEM for files, SHA-256 fingerprint for humans to compare. */
public final class CertificateEncoding {

    private CertificateEncoding() {}

    /** PEM ({@code -----BEGIN CERTIFICATE-----}), the format expected by OpenSSL, curl and most tooling. */
    public static String toPem(X509Certificate certificate) {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter pem = new JcaPEMWriter(out)) {
            pem.writeObject(certificate);
        } catch (IOException e) {
            throw new PkiException("Could not PEM-encode the certificate", e);
        }
        return out.toString();
    }

    /**
     * Parses exactly one PEM certificate.
     *
     * @throws IllegalArgumentException if the text is not one valid X.509 certificate
     */
    public static X509Certificate fromPem(String pem) {
        try {
            var certificates = CertificateFactory.getInstance("X.509")
                    .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
            if (certificates.size() != 1 || !(certificates.iterator().next() instanceof X509Certificate certificate)) {
                throw new IllegalArgumentException("Expected exactly one X.509 certificate.");
            }
            return certificate;
        } catch (CertificateException e) {
            throw new IllegalArgumentException("Not a valid PEM certificate.", e);
        }
    }

    /**
     * A "certs-only" CMS message (PKCS #7): a bag of certificates with no content and no signature, the format EST uses
     * to deliver certificates (RFC 7030 §4.1.3, §4.2.3).
     */
    public static byte[] toCertsOnlyCms(List<X509Certificate> certificates) {
        try {
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addCertificates(new JcaCertStore(certificates));
            return generator.generate(new CMSAbsentContent()).getEncoded("DER");
        } catch (CertificateException | CMSException | IOException e) {
            throw new PkiException("Could not encode the certificates as CMS", e);
        }
    }

    /**
     * The certificates of such a message, in no particular order: it is a set.
     *
     * @throws IllegalArgumentException if it is not one
     */
    public static List<X509Certificate> fromCertsOnlyCms(byte[] der) {
        try {
            return CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(der)).stream()
                    .map(X509Certificate.class::cast)
                    .toList();
        } catch (CertificateException e) {
            throw new IllegalArgumentException("Not a set of certificates in CMS format.", e);
        }
    }

    /**
     * SHA-256 over the DER encoding, as {@code AB:CD:...} — the same value {@code openssl x509 -fingerprint -sha256}
     * prints. Whoever installs the root certificate compares this value with the one recorded at the key ceremony.
     */
    public static String sha256Fingerprint(X509Certificate certificate) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded());
            return HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest);
        } catch (GeneralSecurityException e) {
            throw new PkiException("Could not compute the certificate fingerprint", e);
        }
    }
}
