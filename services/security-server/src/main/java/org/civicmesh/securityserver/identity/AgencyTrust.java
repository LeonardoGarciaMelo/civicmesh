package org.civicmesh.securityserver.identity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathValidator;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.civicmesh.pki.CertificateEncoding;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

/**
 * Decides whether another party's certificate can be trusted <em>now</em>: it chains to the CivicMesh root and neither it
 * nor the issuing CA was revoked (ADR-0017).
 *
 * <p>The JDK does the checking. Its revocation checker asks the OCSP responder named in the certificate, turns to the CRL
 * if that gives no answer, and refuses the certificate if neither does.
 */
@Component
public class AgencyTrust {

    private static final String PKIX = "PKIX";

    private final X509Certificate root;

    AgencyTrust(IdentityProperties properties) {
        Path file = properties.rootCertificateFile();
        try {
            this.root = CertificateEncoding.fromPem(Files.readString(file));
        } catch (IOException | IllegalArgumentException e) {
            throw new InvalidIdentityException("Could not read the root CA certificate in " + file + ".", e);
        }
    }

    X509Certificate root() {
        return root;
    }

    /**
     * Arranges a certificate and the CA certificates that came with it, in any order, into the chain to present to others:
     * from the certificate up to, but not including, the root.
     *
     * @throws GeneralSecurityException if they do not lead to the CivicMesh root
     */
    List<X509Certificate> chainOf(X509Certificate certificate, List<X509Certificate> others)
            throws GeneralSecurityException {
        X509CertSelector target = new X509CertSelector();
        target.setCertificate(certificate);
        PKIXBuilderParameters parameters = new PKIXBuilderParameters(Set.of(new TrustAnchor(root, null)), target);
        parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(others)));
        parameters.setRevocationEnabled(false); // it was issued a moment ago
        return CertPathBuilder.getInstance(PKIX).build(parameters).getCertPath().getCertificates().stream()
                .map(X509Certificate.class::cast)
                .toList();
    }

    /**
     * @param chain the certificates the other party presented, its own first
     * @throws GeneralSecurityException if they cannot be trusted, or if there is no way to know
     */
    public void verify(X509Certificate... chain) throws GeneralSecurityException {
        List<X509Certificate> withoutRoot = Arrays.stream(chain)
                .filter(certificate ->
                        !certificate.getIssuerX500Principal().equals(certificate.getSubjectX500Principal()))
                .toList(); // the root we trust is our own copy, never one received
        CertPathValidator.getInstance(PKIX)
                .validate(CertificateFactory.getInstance("X.509").generateCertPath(withoutRoot), parameters());
    }

    /**
     * For calling others: verifies their certificate before any data is sent.
     *
     * @param own this agency's key and certificate, or null if it has none yet
     */
    public SSLContext clientContext(KeyManager @Nullable [] own) {
        try {
            TrustManagerFactory trust = TrustManagerFactory.getInstance(PKIX);
            trust.init(new CertPathTrustManagerParameters(parameters()));
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(own, trust.getTrustManagers(), null);
            // A resumed TLS session skips the verification, and the JDK would allow that for a day. One second is the
            // shortest it accepts (zero means forever), so practically every new connection verifies again.
            context.getClientSessionContext().setSessionTimeout(1);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not prepare TLS for calling others.", e);
        }
    }

    private PKIXBuilderParameters parameters() throws GeneralSecurityException {
        PKIXBuilderParameters parameters =
                new PKIXBuilderParameters(Set.of(new TrustAnchor(root, null)), new X509CertSelector());
        // With no options set: OCSP first, then the CRL, for the whole chain, and no answer means no.
        parameters.addCertPathChecker(
                (PKIXRevocationChecker) CertPathValidator.getInstance(PKIX).getRevocationChecker());
        return parameters;
    }
}
