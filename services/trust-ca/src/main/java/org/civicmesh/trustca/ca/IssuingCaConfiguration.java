package org.civicmesh.trustca.ca;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.civicmesh.pki.CertificateEncoding;
import org.civicmesh.pki.PkiEndpoints;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Loads the issuing CA at startup. If it is not valid, the application context fails and the service does not start. */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(IssuingCaProperties.class)
class IssuingCaConfiguration {

    /** Warn this long before the issuing CA expires: time to schedule the yearly key ceremony. */
    static final Duration EXPIRY_WARNING = Duration.ofDays(30);

    private static final Logger LOG = LoggerFactory.getLogger(IssuingCaConfiguration.class);

    /** A single clock for the whole service, replaceable in tests. Certificates are always stamped in UTC. */
    @Bean
    @ConditionalOnMissingBean
    Clock clock() {
        return Clock.systemUTC();
    }

    /** Written into every certificate this service issues. */
    @Bean
    PkiEndpoints pkiEndpoints(@Value("${civicmesh.trust-ca.pki-base-url}") URI baseUrl) {
        return PkiEndpoints.under(baseUrl);
    }

    @Bean
    IssuingCa issuingCa(IssuingCaProperties properties, Clock clock) {
        Instant now = clock.instant();
        IssuingCa issuingCa = IssuingCaLoader.load(
                properties.pkcs11Library(), properties.slot(), properties.pin().toCharArray(), now);

        // Only public facts are logged: subject, serial, dates and the root fingerprint (rule 7).
        LOG.info(
                "Loaded {} under root {} (SHA-256 {})",
                issuingCa,
                issuingCa.rootCertificate().getSubjectX500Principal().getName(),
                CertificateEncoding.sha256Fingerprint(issuingCa.rootCertificate()));
        Instant notAfter = issuingCa.certificate().getNotAfter().toInstant();
        if (Duration.between(now, notAfter).compareTo(EXPIRY_WARNING) < 0) {
            LOG.warn(
                    "The issuing CA certificate expires on {}. Run the issuing CA key ceremony "
                            + "(tools/ca-cli/README.md) before then.",
                    notAfter);
        }
        return issuingCa;
    }
}
