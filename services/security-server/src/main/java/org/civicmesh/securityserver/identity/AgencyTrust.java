package org.civicmesh.securityserver.identity;

import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.CertPathTrustManagerParameters;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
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

    private final SslBundle bundle;

    AgencyTrust(SslBundles bundles) {
        this.bundle = bundles.getBundle(LocalAgency.SSL_BUNDLE);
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

    /** For calling others: presents this agency's certificate and verifies theirs before any data is sent. */
    public SSLContext clientContext() {
        try {
            TrustManagerFactory trust = TrustManagerFactory.getInstance(PKIX);
            trust.init(new CertPathTrustManagerParameters(parameters()));
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(bundle.getManagers().getKeyManagers(), trust.getTrustManagers(), null);
            // A resumed TLS session skips the verification, and the JDK would allow that for a day. One second is the
            // shortest it accepts (zero means forever), so practically every new connection verifies again.
            context.getClientSessionContext().setSessionTimeout(1);
            return context;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not prepare TLS for calling other agencies.", e);
        }
    }

    private PKIXBuilderParameters parameters() throws GeneralSecurityException {
        KeyStore root = bundle.getStores().getTrustStore();
        PKIXBuilderParameters parameters = new PKIXBuilderParameters(root, new X509CertSelector());
        // With no options set: OCSP first, then the CRL, for the whole chain, and no answer means no.
        parameters.addCertPathChecker(
                (PKIXRevocationChecker) CertPathValidator.getInstance(PKIX).getRevocationChecker());
        return parameters;
    }
}
