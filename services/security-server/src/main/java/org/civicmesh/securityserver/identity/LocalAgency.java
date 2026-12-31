package org.civicmesh.securityserver.identity;

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collections;
import org.civicmesh.pki.CertificateSubject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.stereotype.Component;

/**
 * The agency this server speaks for. Read from its certificate rather than configured, so that the two can never
 * disagree.
 */
@Component
public class LocalAgency {

    /** The SSL bundle in application.yaml. */
    public static final String SSL_BUNDLE = "agency";

    private static final Logger LOG = LoggerFactory.getLogger(LocalAgency.class);

    private final String code;

    LocalAgency(SslBundles bundles) throws KeyStoreException {
        Certificate[] chain = chain(bundles.getBundle(SSL_BUNDLE).getStores().getKeyStore());
        X509Certificate certificate = (X509Certificate) chain[0];
        this.code = CertificateSubject.agencyCode(certificate)
                .orElseThrow(() -> new IllegalStateException("The configured certificate is not an agency's: "
                        + certificate.getSubjectX500Principal() + "."));
        if (chain.length < 2) {
            // Other agencies only know the root. Without the link in between they would refuse every connection.
            throw new IllegalStateException(
                    "The certificate file must contain the agency's certificate followed by the issuing CA's.");
        }
        LOG.info(
                "Speaking for agency {}, with a certificate valid until {}",
                code,
                certificate.getNotAfter().toInstant());
    }

    public String code() {
        return code;
    }

    private static Certificate[] chain(KeyStore keyStore) throws KeyStoreException {
        for (String alias : Collections.list(keyStore.aliases())) {
            if (keyStore.isKeyEntry(alias)) {
                return keyStore.getCertificateChain(alias);
            }
        }
        throw new IllegalStateException("No private key configured.");
    }
}
