package org.civicmesh.cacli;

import java.io.PrintWriter;
import java.security.cert.X509Certificate;
import java.util.Locale;
import org.civicmesh.pki.CertificateEncoding;

/** Human-readable certificate summaries, for the key ceremony log. */
final class Summaries {

    private Summaries() {}

    static void certificate(PrintWriter out, X509Certificate certificate) {
        out.println("  Subject:      " + certificate.getSubjectX500Principal().getName());
        out.println("  Issuer:       " + certificate.getIssuerX500Principal().getName());
        out.println(
                "  Serial:       " + certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT));
        out.println("  Valid from:   " + certificate.getNotBefore().toInstant());
        out.println("  Valid until:  " + certificate.getNotAfter().toInstant());
        out.println("  SHA-256:      " + CertificateEncoding.sha256Fingerprint(certificate));
    }
}
