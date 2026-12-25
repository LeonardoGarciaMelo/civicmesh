package org.civicmesh.trustca.tls;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.PkiEndpoints;
import org.civicmesh.trustca.ca.IssuingCa;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.ssl.SslBundleRegistrar;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundleKey;
import org.springframework.boot.ssl.SslBundleRegistry;
import org.springframework.boot.ssl.SslOptions;
import org.springframework.boot.ssl.SslStoreBundle;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * trust-ca's own HTTPS certificate, issued by its issuing CA at startup and renewed in process (ADR-0011, ADR-0014), as
 * dedicated CA servers such as step-ca do. The key is new each time and lives only in memory.
 *
 * <p>Published as the Spring Boot SSL bundle {@value #BUNDLE}, which the web server uses: updating the bundle makes
 * Tomcat serve the new certificate to new connections, without a restart.
 */
@Component
class ServerCertificate implements SslBundleRegistrar {

    static final String BUNDLE = "trust-ca";

    private static final Logger LOG = LoggerFactory.getLogger(ServerCertificate.class);
    private static final String KEY_ALIAS = "server";

    private final IssuingCa issuingCa;
    private final PkiEndpoints endpoints;
    private final List<String> dnsNames;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    private SslBundleRegistry registry;
    private volatile Instant renewAt;

    ServerCertificate(
            IssuingCa issuingCa,
            PkiEndpoints endpoints,
            @Value("${civicmesh.trust-ca.server-names}") List<String> dnsNames,
            Clock clock) {
        this.issuingCa = issuingCa;
        this.endpoints = endpoints;
        this.dnsNames = dnsNames;
        this.clock = clock;
    }

    @Override
    public void registerBundles(SslBundleRegistry registry) {
        this.registry = registry;
        registry.registerBundle(BUNDLE, newBundle());
    }

    /** Checked often, so that a failed renewal is retried well before the current certificate expires. */
    @Scheduled(initialDelayString = "PT5M", fixedDelayString = "PT5M")
    void renewIfDue() {
        if (isDue(clock.instant())) {
            renew();
        }
    }

    /** Due once two thirds of the lifetime have passed, as for every end-entity certificate (ADR-0007). */
    boolean isDue(Instant now) {
        return !now.isBefore(renewAt);
    }

    void renew() {
        registry.updateBundle(BUNDLE, newBundle());
    }

    private SslBundle newBundle() {
        Instant now = clock.instant();
        KeyPair keys = KeyPairs.generate(EndEntityCertificates.KEY_CURVE, random);
        X509Certificate certificate = EndEntityCertificates.service(
                issuingCa.certificate(),
                issuingCa.privateKey(),
                keys.getPublic(),
                "trust-ca",
                dnsNames,
                endpoints,
                now,
                random);
        char[] password = new char[0]; // in memory only
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            // The root is left out: clients must already have it, and would not trust one received here.
            keyStore.setKeyEntry(
                    KEY_ALIAS, keys.getPrivate(), password, new Certificate[] {certificate, issuingCa.certificate()});
            // Client certificates must chain to the CivicMesh root: nothing else is trusted, not even the JDK's list.
            KeyStore trustStore = KeyStore.getInstance("PKCS12");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("root-ca", issuingCa.rootCertificate());

            Duration lifetime = Duration.between(now, certificate.getNotAfter().toInstant());
            renewAt = now.plus(lifetime.multipliedBy(2).dividedBy(3));
            LOG.info(
                    "Serving HTTPS as {} with certificate {}, valid until {}",
                    dnsNames,
                    certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT),
                    certificate.getNotAfter().toInstant());
            return SslBundle.of(
                    SslStoreBundle.of(keyStore, new String(password), trustStore),
                    SslBundleKey.of(new String(password), KEY_ALIAS),
                    SslOptions.of(null, Set.of("TLSv1.3")));
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Could not prepare the HTTPS certificate.", e);
        }
    }
}
