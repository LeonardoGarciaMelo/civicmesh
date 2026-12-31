package org.civicmesh.securityserver.identity;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.civicmesh.pki.CertificateSubject;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleKey;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.boot.ssl.SslStoreBundle;

/**
 * What an agency proves its identity with.
 *
 * @param chain its certificate, followed by the issuing CA's
 */
record AgencyCredentials(PrivateKey privateKey, List<X509Certificate> chain) {

    private static final String KEY_ALIAS = "agency";

    /** @throws InvalidIdentityException if these certificates cannot identify an agency */
    AgencyCredentials {
        if (CertificateSubject.agencyCode(chain.getFirst()).isEmpty()) {
            throw new InvalidIdentityException(
                    "The certificate is not an agency's: " + chain.getFirst().getSubjectX500Principal() + ".");
        }
        if (chain.size() < 2) {
            // Other agencies only know the root. Without the link in between they would refuse every connection.
            throw new InvalidIdentityException("The agency's certificate must be followed by the issuing CA's.");
        }
        chain = List.copyOf(chain);
    }

    X509Certificate certificate() {
        return chain.getFirst();
    }

    String agencyCode() {
        return CertificateSubject.agencyCode(certificate()).orElseThrow();
    }

    Instant expiry() {
        return certificate().getNotAfter().toInstant();
    }

    /** Due once two thirds of the lifetime have passed (ADR-0007), which leaves the last third for retrying. */
    boolean isRenewalDue(Instant now) {
        Duration lifetime = Duration.between(certificate().getNotBefore().toInstant(), expiry());
        return !now.isBefore(expiry().minus(lifetime.dividedBy(3)));
    }

    /** In the form the web server and the clients use, trusting only {@code root}. */
    SslBundle toSslBundle(X509Certificate root) {
        char[] password = new char[0]; // in memory only
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry(KEY_ALIAS, privateKey, password, chain.toArray(Certificate[]::new));
            KeyStore trustStore = KeyStore.getInstance("PKCS12");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("root-ca", root);
            return SslBundle.of(
                    SslStoreBundle.of(keyStore, new String(password), trustStore),
                    SslBundleKey.of(new String(password), KEY_ALIAS),
                    SslOptions.of(null, Set.of("TLSv1.3")));
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Could not prepare the agency's certificate for TLS.", e);
        }
    }

    @Override
    public String toString() {
        return "AgencyCredentials[" + certificate().getSubjectX500Principal() + ", privateKey=***]";
    }
}
