package org.civicmesh.trustca.ca;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509CRL;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import org.civicmesh.pki.RevocationLists;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * The root CA's revocation list, signed at a key ceremony and only published here (ADR-0016). Relying parties need it to
 * check the issuing CA's own certificate.
 *
 * <p>A list that is wrong stops the service from starting. One that is missing or has expired does not: relying parties
 * will refuse connections, but agencies must still be able to renew, and operators to revoke.
 */
@Component
public class RootRevocationList {

    /** Warn this long before the list expires: time to schedule a ceremony. */
    static final Duration EXPIRY_WARNING = Duration.ofDays(30);

    private static final Logger LOG = LoggerFactory.getLogger(RootRevocationList.class);

    private final Optional<X509CRL> crl;
    private final Clock clock;

    RootRevocationList(@Value("${civicmesh.trust-ca.root-crl:}") String file, IssuingCa issuingCa, Clock clock) {
        this.crl = file.isBlank() ? Optional.empty() : Optional.of(load(Path.of(file), issuingCa));
        this.clock = clock;
    }

    public Optional<X509CRL> crl() {
        return crl;
    }

    private static X509CRL load(Path file, IssuingCa issuingCa) {
        X509CRL crl;
        try {
            crl = RevocationLists.read(Files.readAllBytes(file), issuingCa.rootCertificate());
        } catch (IOException e) {
            throw new InvalidRootCrlException("The root CRL " + file + " cannot be read.", e);
        } catch (IllegalArgumentException e) {
            throw new InvalidRootCrlException("The root CRL " + file + " is not valid: " + e.getMessage(), e);
        }
        if (crl.isRevoked(issuingCa.certificate())) {
            throw new InvalidRootCrlException("The root CA has revoked this service's issuing CA.", null);
        }
        LOG.info(
                "Publishing root CRL {}, valid until {}",
                RevocationLists.number(crl),
                crl.getNextUpdate().toInstant());
        return crl;
    }

    @Scheduled(fixedDelayString = "P1D")
    void warnIfNotUsable() {
        if (crl.isEmpty()) {
            LOG.warn("No root CRL is configured (TRUST_CA_ROOT_CRL): relying parties cannot check the issuing CA.");
            return;
        }
        Instant nextUpdate = crl.get().getNextUpdate().toInstant();
        Instant now = clock.instant();
        if (now.isAfter(nextUpdate)) {
            LOG.error("The root CRL expired on {}: relying parties refuse every certificate.", nextUpdate);
        } else if (now.plus(EXPIRY_WARNING).isAfter(nextUpdate)) {
            LOG.warn("The root CRL expires on {}. Sign a new one with 'ca-cli root-crl' before then.", nextUpdate);
        }
    }
}
