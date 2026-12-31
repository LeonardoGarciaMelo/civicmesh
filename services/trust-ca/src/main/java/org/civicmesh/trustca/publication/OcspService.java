package org.civicmesh.trustca.publication;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import org.civicmesh.pki.EndEntityCertificates;
import org.civicmesh.pki.KeyPairs;
import org.civicmesh.pki.OcspAnswers;
import org.civicmesh.pki.OcspAnswers.Responder;
import org.civicmesh.pki.OcspAnswers.Status;
import org.civicmesh.trustca.ca.IssuingCa;
import org.civicmesh.trustca.certificate.IssuedCertificateRepository;
import org.civicmesh.trustca.revocation.RevocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Tells anyone who asks whether a certificate is still good, straight from the database (ADR-0016).
 *
 * <p>Answers are signed with a key of their own, certified by the issuing CA for this purpose only. Like the HTTPS key it
 * lives in memory and is replaced every day; the CA's key in the HSM is not used at every question.
 */
@Service
public class OcspService {

    /** How long an answer may be reused, so also how long a revoked certificate may still be accepted. */
    static final Duration ANSWER_LIFETIME = Duration.ofMinutes(10);

    private static final Logger LOG = LoggerFactory.getLogger(OcspService.class);

    private final IssuingCa issuingCa;
    private final RevocationService revocation;
    private final IssuedCertificateRepository certificates;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private volatile Responder responder;

    OcspService(
            IssuingCa issuingCa, RevocationService revocation, IssuedCertificateRepository certificates, Clock clock) {
        this.issuingCa = issuingCa;
        this.revocation = revocation;
        this.certificates = certificates;
        this.clock = clock;
        this.responder = newResponder();
    }

    /** @return the DER-encoded response to a DER-encoded request */
    public byte[] answer(byte[] request) {
        return OcspAnswers.answer(
                request, issuingCa.certificate(), responder, this::statusOf, clock.instant(), ANSWER_LIFETIME, random);
    }

    private Status statusOf(BigInteger serialNumber) {
        var revoked = revocation.find(serialNumber);
        if (revoked.isPresent()) {
            return new Status.Revoked(
                    revoked.get().revokedAt(), revoked.get().reason().code());
        }
        // "Good" only for what we know we issued: a forged or mistyped serial must not get our blessing.
        return certificates.existsById(serialNumber) ? new Status.Good() : new Status.Unknown();
    }

    /** Checked often, so that a failed renewal is retried well before the current certificate expires. */
    @Scheduled(initialDelayString = "PT5M", fixedDelayString = "PT5M")
    void renewIfDue() {
        if (isDue(clock.instant())) {
            responder = newResponder();
        }
    }

    /** Due once two thirds of the lifetime have passed, as for every end-entity certificate (ADR-0007). */
    boolean isDue(Instant now) {
        Instant end = responder.certificate().getNotAfter().toInstant();
        return !now.isBefore(end.minus(EndEntityCertificates.SERVICE_LIFETIME.dividedBy(3)));
    }

    private Responder newResponder() {
        KeyPair keys = KeyPairs.generate(EndEntityCertificates.KEY_CURVE, random);
        X509Certificate certificate = EndEntityCertificates.ocspResponder(
                issuingCa.certificate(), issuingCa.privateKey(), keys.getPublic(), clock.instant(), random);
        LOG.info(
                "Answering OCSP with certificate {}, valid until {}",
                certificate.getSerialNumber().toString(16).toUpperCase(Locale.ROOT),
                certificate.getNotAfter().toInstant());
        return new Responder(certificate, keys.getPrivate());
    }
}
