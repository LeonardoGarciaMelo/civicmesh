package org.civicmesh.pki;

import java.io.IOException;
import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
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
