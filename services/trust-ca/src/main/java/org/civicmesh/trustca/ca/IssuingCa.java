package org.civicmesh.trustca.ca;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;

/**
 * The online issuing CA: its private key and its certificate chain, already validated by {@link IssuingCaLoader}.
 *
 * <p>A plain class rather than a record, so that {@link #toString()} can never print the private key.
 */
public final class IssuingCa {

    private final PrivateKey privateKey;
    private final X509Certificate certificate;
    private final X509Certificate rootCertificate;

    IssuingCa(PrivateKey privateKey, X509Certificate certificate, X509Certificate rootCertificate) {
        this.privateKey = privateKey;
        this.certificate = certificate;
        this.rootCertificate = rootCertificate;
    }

    /** Signs end-entity certificates. Never leaves this process. */
    public PrivateKey privateKey() {
        return privateKey;
    }

    public X509Certificate certificate() {
        return certificate;
    }

    /** The trust anchor every relying party is configured with. */
    public X509Certificate rootCertificate() {
        return rootCertificate;
    }

    /** {@code [issuing CA, root CA]}: what a TLS peer sends after its own certificate. */
    public List<X509Certificate> chain() {
        return List.of(certificate, rootCertificate);
    }

    @Override
    public String toString() {
        return "IssuingCa[subject=" + certificate.getSubjectX500Principal().getName() + ", serial="
                + certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT) + ", notAfter="
                + certificate.getNotAfter().toInstant() + "]";
    }
}
