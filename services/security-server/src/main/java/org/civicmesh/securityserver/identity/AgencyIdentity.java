package org.civicmesh.securityserver.identity;

import java.security.SecureRandom;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.ssl.SslBundleRegistrar;
import org.springframework.boot.ssl.SslBundleRegistry;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * The agency this server speaks for, and the care of its certificate: obtained with a one-time token at the first start,
 * then renewed every 16 hours (ADR-0017).
 *
 * <p>Published as the Spring Boot SSL bundle {@value #SSL_BUNDLE}. Updating the bundle makes the web server and
 * {@code PeerClient} use the new certificate for new connections, without a restart.
 */
@Component
public class AgencyIdentity implements SslBundleRegistrar {

    public static final String SSL_BUNDLE = "agency";

    private static final Logger LOG = LoggerFactory.getLogger(AgencyIdentity.class);

    private final IdentityProperties properties;
    private final IdentityFile file;
    private final AgencyTrust trust;
    private final EstClient est;
    private final SecureRandom random = new SecureRandom();

    private SslBundleRegistry registry;
    private volatile AgencyCredentials credentials;

    AgencyIdentity(IdentityProperties properties, AgencyTrust trust, EstClient est) {
        this.properties = properties;
        this.file = new IdentityFile(properties.identityFile());
        this.trust = trust;
        this.est = est;
        this.credentials = file.read()
                .filter(saved -> Instant.now().isBefore(saved.expiry()))
                .orElseGet(this::enroll);
        LOG.info("Speaking for agency {}, with a certificate valid until {}", code(), credentials.expiry());
    }

    /** Read from the certificate, so that it can never disagree with what other agencies see. */
    public String code() {
        return credentials.agencyCode();
    }

    @Override
    public void registerBundles(SslBundleRegistry registry) {
        this.registry = registry;
        registry.registerBundle(SSL_BUNDLE, credentials.toSslBundle(trust.root()));
    }

    /** Without a certificate there is nothing this server could do, so a failure here stops it from starting. */
    private AgencyCredentials enroll() {
        if (!properties.canEnroll()) {
            throw new InvalidIdentityException("There is no valid certificate in " + properties.file()
                    + ", and this server cannot enroll: "
                    + (StringUtils.hasText(properties.agency())
                            ? "SECURITY_SERVER_ENROLLMENT_TOKEN"
                            : "SECURITY_SERVER_AGENCY")
                    + " is empty.");
        }
        try {
            AgencyCredentials first =
                    est.enroll(properties.agency(), properties.enrollmentToken(), file.pendingKey(random));
            file.write(first);
            LOG.info("Enrolled as agency {}. The enrollment token is used up and can be removed", first.agencyCode());
            return first;
        } catch (EstException e) {
            giveUpKeyIfUseless(e);
            throw new InvalidIdentityException("Could not enroll as " + properties.agency() + ". " + e.getMessage(), e);
        }
    }

    /** Checked often, so that a failed renewal is retried many times before the current certificate expires. */
    @Scheduled(initialDelayString = "PT10S", fixedDelayString = "PT5M")
    void renewIfDue() {
        if (credentials.isRenewalDue(Instant.now())) {
            renew();
        }
    }

    void renew() {
        try {
            AgencyCredentials next = est.renew(credentials, file.pendingKey(random));
            file.write(next);
            registry.updateBundle(SSL_BUNDLE, next.toSslBundle(trust.root()));
            credentials = next;
            LOG.info("Certificate renewed, valid until {}", next.expiry());
        } catch (EstException e) {
            giveUpKeyIfUseless(e);
            LOG.warn(
                    "Could not renew the certificate, which expires at {}. Trying again in 5 minutes. {}",
                    credentials.expiry(),
                    e.getMessage());
        }
    }

    private void giveUpKeyIfUseless(EstException e) {
        if (e.isKeyAlreadyCertified()) {
            file.discardPendingKey(); // the next attempt uses a new one
        }
    }
}
